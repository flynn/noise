package noise

import (
	"crypto/rand"
	"io"
	"math"
	"slices"
	"testing"
)

// countingRandom counts the bytes read from a random source.
type countingRandom struct {
	r io.Reader
	n int
}

func (c *countingRandom) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// TestHandshakeMessageLimit checks that handshake messages, including their
// keys and authentication tags, are limited to MaxMsgLen bytes.
func TestHandshakeMessageLimit(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	staticR, err := cs.GenerateKeypair(nil)
	assertNoError(t, err)

	for _, tc := range []struct {
		name     string
		configI  Config
		configR  Config
		overhead int
	}{
		// e, then an unencrypted payload.
		{"NN", Config{Pattern: HandshakeNN}, Config{Pattern: HandshakeNN}, 32},
		// e, es, then an encrypted payload.
		{"NK", Config{Pattern: HandshakeNK, PeerStatic: staticR.Public}, Config{Pattern: HandshakeNK, StaticKeypair: staticR}, 32 + 16},
		// psk, e (mixed into the key), then an encrypted payload.
		{"NNpsk0", Config{Pattern: HandshakeNN, PresharedKey: make([]byte, 32)}, Config{Pattern: HandshakeNN, PresharedKey: make([]byte, 32)}, 32 + 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rng := &countingRandom{r: rand.Reader}
			tc.configI.CipherSuite, tc.configI.Initiator, tc.configI.Random = cs, true, rng
			tc.configR.CipherSuite = cs
			hsI, err := NewHandshakeState(tc.configI)
			assertNoError(t, err)
			hsR, err := NewHandshakeState(tc.configR)
			assertNoError(t, err)

			maxPayload := MaxMsgLen - tc.overhead
			_, _, _, err = hsI.WriteMessage(nil, make([]byte, maxPayload+1))
			assertEqual(t, err, errMessageTooLong)

			// The rejected write must not have changed the handshake state
			// or generated an ephemeral key.
			assertEqual(t, rng.n, 0)
			assertLen(t, hsI.LocalEphemeral().Public, 0)
			msg, _, _, err := hsI.WriteMessage(nil, make([]byte, maxPayload))
			assertNoError(t, err)
			assertLen(t, msg, MaxMsgLen)

			_, _, _, err = hsR.ReadMessage(nil, append(msg, 0))
			assertEqual(t, err, errMessageTooLong)
			res, _, _, err := hsR.ReadMessage(nil, msg)
			assertNoError(t, err)
			assertLen(t, res, maxPayload)
		})
	}
}

// TestHandshakeMessageLimitStaticKeyLen checks that the limit counts the
// configured static public key as sent, even if its length is not DHLen.
func TestHandshakeMessageLimitStaticKeyLen(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	static, err := cs.GenerateKeypair(nil)
	assertNoError(t, err)
	static.Public = append(static.Public, 0)

	// IN: the first message is e, s, then an unencrypted payload.
	newHS := func() *HandshakeState {
		hs, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeIN, Initiator: true, StaticKeypair: static})
		assertNoError(t, err)
		return hs
	}
	maxPayload := MaxMsgLen - 32 - len(static.Public)

	_, _, _, err = newHS().WriteMessage(nil, make([]byte, maxPayload+1))
	assertEqual(t, err, errMessageTooLong)
	msg, _, _, err := newHS().WriteMessage(nil, make([]byte, maxPayload))
	assertNoError(t, err)
	assertLen(t, msg, MaxMsgLen)
}

// TestMessageLenSaturates checks that messageLen stops at MaxMsgLen+1 rather
// than overflowing, whatever the payload length.
func TestMessageLenSaturates(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	static, err := cs.GenerateKeypair(nil)
	assertNoError(t, err)
	// NK: e, es, then an encrypted payload, so every term is added.
	hs, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNK, Initiator: true, PeerStatic: static.Public})
	assertNoError(t, err)

	for _, l := range []int{MaxMsgLen - 48, MaxMsgLen - 47, MaxMsgLen, math.MaxInt - 47, math.MaxInt} {
		want := l + 48
		if l > MaxMsgLen-48 {
			want = MaxMsgLen + 1
		}
		assertEqual(t, hs.messageLen(l), want)
	}
}

// TestMessageLenMatchesWriteMessage checks the computed length of every message
// of every pattern against the message actually written.
func TestMessageLenMatchesWriteMessage(t *testing.T) {
	for _, p := range []HandshakePattern{
		HandshakeNN, HandshakeKN, HandshakeNK, HandshakeKK, HandshakeNX, HandshakeKX, HandshakeXN,
		HandshakeIN, HandshakeXK, HandshakeIK, HandshakeXX, HandshakeIX, HandshakeN, HandshakeK, HandshakeX,
		HandshakeXXfallback,
	} {
		for placement := -1; placement <= len(p.Messages); placement++ {
			cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA512)
			staticI, _ := cs.GenerateKeypair(nil)
			staticR, _ := cs.GenerateKeypair(nil)
			configI := Config{CipherSuite: cs, Pattern: p, Initiator: true, StaticKeypair: staticI, PeerStatic: staticR.Public}
			configR := Config{CipherSuite: cs, Pattern: p, StaticKeypair: staticR, PeerStatic: staticI.Public}
			if placement >= 0 {
				configI.PresharedKey, configI.PresharedKeyPlacement = make([]byte, 32), placement
				configR.PresharedKey, configR.PresharedKeyPlacement = make([]byte, 32), placement
			}
			// Keys are only known in advance when the pattern says so.
			if !slices.Contains(p.InitiatorPreMessages, MessagePatternS) {
				configR.PeerStatic = nil
			}
			if !slices.Contains(p.ResponderPreMessages, MessagePatternS) {
				configI.PeerStatic = nil
			}
			// XXfallback starts with the responder's ephemeral key from the
			// failed first handshake. Pre-message keys are not sent, so they
			// must not count toward the next message.
			if slices.Contains(p.ResponderPreMessages, MessagePatternE) {
				ephR, _ := cs.GenerateKeypair(nil)
				configR.EphemeralKeypair = ephR
				configI.PeerEphemeral = ephR.Public
			}
			hsI, err := NewHandshakeState(configI)
			assertNoError(t, err)
			hsR, err := NewHandshakeState(configR)
			assertNoError(t, err)

			for i := range p.Messages {
				writer, reader := hsI, hsR
				if i%2 != 0 {
					writer, reader = hsR, hsI
				}
				want := writer.messageLen(5)
				msg, _, _, err := writer.WriteMessage(nil, []byte("hello"))
				assertNoError(t, err)
				if len(msg) != want {
					t.Fatalf("%s psk %d message %d: messageLen %d, wrote %d", p.Name, placement, i, want, len(msg))
				}
				_, _, _, err = reader.ReadMessage(nil, msg)
				assertNoError(t, err)
			}
		}
	}
}

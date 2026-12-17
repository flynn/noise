package noise

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

type reportedDHLen struct {
	DHFunc
	width int
}

func (d reportedDHLen) DHLen() int { return d.width }

func TestClassicalHandshakeRejectsInvalidDHLen(t *testing.T) {
	for _, n := range []int{-1, 0, MaxMsgLen + 1} {
		suite := NewCipherSuite(reportedDHLen{DH25519, n}, CipherAESGCM, HashSHA256)
		if _, err := NewHandshakeState(Config{CipherSuite: suite, Pattern: HandshakeNN}); err == nil {
			t.Errorf("accepted public key length %d", n)
		}
	}
}

func TestClassicalHandshakeRejectsUnexpectedGeneratedKeyLength(t *testing.T) {
	// An incorrect reported length must not let a generated 32-byte key
	// push the message past the limit after the write preflight passed.
	suite := NewCipherSuite(reportedDHLen{DH25519, 31}, CipherAESGCM, HashSHA256)
	hs, err := NewHandshakeState(Config{CipherSuite: suite, Pattern: HandshakeNN, Initiator: true})
	if err != nil {
		t.Fatal(err)
	}
	wire, _, _, err := hs.WriteMessage(nil, make([]byte, MaxMsgLen-31))
	if err == nil || !strings.Contains(err.Error(), "ephemeral public key") || len(wire) != 0 || hs.MessageIndex() != 0 {
		t.Fatalf("write returned %d bytes and error %v at message index %d", len(wire), err, hs.MessageIndex())
	}
}

func TestClassicalHandshakeNISTPublicKeyLengthAtLimit(t *testing.T) {
	for _, tc := range []struct {
		dh        KEMDH
		publicLen int
	}{
		{P384, 48},
		{P521, 66},
	} {
		t.Run(tc.dh.DHName(), func(t *testing.T) {
			suite := NewCipherSuite(tc.dh, CipherAESGCM, HashSHA256)
			static, err := tc.dh.GenerateKeypair(nil)
			assertNoError(t, err)
			assertLen(t, static.Public, tc.publicLen)
			i, err := NewHandshakeState(Config{CipherSuite: suite, Pattern: HandshakeNX, Initiator: true})
			assertNoError(t, err)
			r, err := NewHandshakeState(Config{CipherSuite: suite, Pattern: HandshakeNX, StaticKeypair: static})
			assertNoError(t, err)
			first, _, _, err := i.WriteMessage(nil, nil)
			assertNoError(t, err)
			assertLen(t, first, tc.publicLen)
			_, _, _, err = r.ReadMessage(nil, first)
			assertNoError(t, err)

			// NX's response contains a clear ephemeral key, an encrypted static
			// key, and an encrypted payload.
			payload := bytes.Repeat([]byte{0xab}, MaxMsgLen-2*tc.publicLen-2*16)
			if _, _, _, err := r.WriteMessage(nil, append(bytes.Clone(payload), 0)); !errors.Is(err, ErrMessageTooLong) {
				t.Fatalf("oversize write: got %v, want ErrMessageTooLong", err)
			}
			wire, _, _, err := r.WriteMessage(nil, payload)
			assertNoError(t, err)
			assertLen(t, wire, MaxMsgLen)
			got, _, _, err := i.ReadMessage(nil, wire)
			assertNoError(t, err)
			if !bytes.Equal(got, payload) {
				t.Fatal("boundary read did not recover the payload")
			}
			assertBytes(t, i.PeerStatic(), static.Public)
		})
	}
}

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
			assertEqual(t, err, ErrMessageTooLong)

			// The rejected write must not have changed the handshake state
			// or generated an ephemeral key.
			assertEqual(t, rng.n, 0)
			assertLen(t, hsI.LocalEphemeral().Public, 0)
			msg, _, _, err := hsI.WriteMessage(nil, make([]byte, maxPayload))
			assertNoError(t, err)
			assertLen(t, msg, MaxMsgLen)

			_, _, _, err = hsR.ReadMessage(nil, append(msg, 0))
			assertEqual(t, err, ErrMessageTooLong)
			res, _, _, err := hsR.ReadMessage(nil, msg)
			assertNoError(t, err)
			assertLen(t, res, maxPayload)
		})
	}
}

func TestWriteMessageRejectsWrongStaticKeyLength(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	key, err := cs.GenerateKeypair(nil)
	assertNoError(t, err)
	for _, public := range [][]byte{key.Public[:31], append(bytes.Clone(key.Public), 0)} {
		hs, err := NewHandshakeState(Config{
			CipherSuite: cs, Pattern: HandshakeIN, Initiator: true,
			StaticKeypair: DHKey{Private: key.Private, Public: public},
		})
		assertNoError(t, err)
		msg, _, _, err := hs.WriteMessage(nil, nil)
		if err == nil || msg != nil {
			t.Fatalf("static key length %d: wrote %d bytes, error %v", len(public), len(msg), err)
		}
	}
}

// TestStaticKeyTooLong checks that a static public key that could never fit
// in a message is rejected up front.
func TestStaticKeyTooLong(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	static := DHKey{Private: make([]byte, 32), Public: make([]byte, MaxMsgLen+1)}
	_, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeXX, StaticKeypair: static})
	assertError(t, err)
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
				assertEqual(t, writer.MessageOverhead(), want-5)
				assertEqual(t, reader.MessageOverhead(), want-5)
				msg, _, _, err := writer.WriteMessage(nil, []byte("hello"))
				assertNoError(t, err)
				if len(msg) != want {
					t.Fatalf("%s psk %d message %d: messageLen %d, wrote %d", p.Name, placement, i, want, len(msg))
				}
				// Trim the five payload bytes plus one byte of required overhead.
				_, _, _, err = reader.ReadMessage(nil, msg[:len(msg)-6])
				assertEqual(t, err, ErrShortMessage)
				if !errors.Is(err, ErrHandshakeMessageRejected) {
					t.Fatalf("%s psk %d message %d: short read did not match ErrHandshakeMessageRejected: %v", p.Name, placement, i, err)
				}
				assertEqual(t, reader.MessageIndex(), i)
				got, _, _, err := reader.ReadMessage(nil, msg)
				assertNoError(t, err)
				assertEqual(t, string(got), "hello")
			}
			assertEqual(t, hsI.MessageOverhead(), 0)
			assertEqual(t, hsR.MessageOverhead(), 0)
		}
	}
}

func TestMessageOverheadAfterFailure(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	key, err := cs.GenerateKeypair(nil)
	assertNoError(t, err)
	hs, err := NewHandshakeState(Config{
		CipherSuite:   cs,
		Pattern:       HandshakeIN,
		Initiator:     true,
		StaticKeypair: DHKey{Private: key.Private, Public: key.Public[:31]},
	})
	assertNoError(t, err)
	assertNotEqual(t, hs.MessageOverhead(), 0)
	_, _, _, err = hs.WriteMessage(nil, nil)
	assertError(t, err)
	assertEqual(t, hs.MessageOverhead(), 0)
}

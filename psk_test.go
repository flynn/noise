package noise

import (
	"crypto/rand"
	"errors"
	"io"
	"testing"
)

// TestReadPSKUnset checks that receiving a message with a psk token fails if
// the PSK has not been set, and that the handshake can continue once it is.
func TestReadPSKUnset(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	psk := []byte("!verysecretverysecretverysecret!")

	tests := []struct {
		name      string
		pattern   HandshakePattern
		placement int
	}{
		// The initiator reads the psk token in message 2, which starts with
		// e and so reinstalls a cipher key before any other token.
		{"NNpsk2", HandshakeNN, 2},
		// The responder reads the psk token in message 3, "s, se, psk".
		// Reading s and se before the psk token changes the cipher key and
		// the peer's static key, so a retry fails unless the check comes
		// before any token is read.
		{"XXpsk3", HandshakeXX, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The party that reads the psk token does not know the PSK yet.
			hs := make([]*HandshakeState, 2)
			for i := range hs {
				initiator := i == 0
				// Message k is read by the initiator when k is even.
				reader := i == tt.placement%2
				var key []byte
				if !reader {
					key = psk
				}
				kp, err := cs.GenerateKeypair(rand.Reader)
				assertNoError(t, err)
				hs[i], err = NewHandshakeState(Config{
					CipherSuite:           cs,
					Pattern:               tt.pattern,
					Initiator:             initiator,
					StaticKeypair:         kp,
					PresharedKey:          key,
					PresharedKeyPlacement: tt.placement,
				})
				assertNoError(t, err)
			}

			var csW, csR *CipherState
			for i := range tt.pattern.Messages {
				w, r := hs[i%2], hs[1-i%2]
				msg, cs0, _, err := w.WriteMessage(nil, []byte("payload"))
				assertNoError(t, err)

				if i == tt.placement-1 {
					// Previously the empty PSK was mixed in and the payload
					// then failed to decrypt, which reported an
					// authentication error instead.
					_, _, _, err = r.ReadMessage(nil, msg)
					if !errors.Is(err, ErrMissingPSK) {
						t.Fatalf("got error %v, want %v", err, ErrMissingPSK)
					}
					assertNoError(t, r.SetPresharedKey(psk))
				}

				res, cs1, _, err := r.ReadMessage(nil, msg)
				assertNoError(t, err)
				assertEqual(t, string(res), "payload")
				csW, csR = cs0, cs1
			}
			if csW == nil || csR == nil {
				t.Fatal("handshake did not complete")
			}

			ct, err := csW.Encrypt(nil, nil, []byte("transport"))
			assertNoError(t, err)
			res, err := csR.Decrypt(nil, nil, ct)
			assertNoError(t, err)
			assertEqual(t, string(res), "transport")
		})
	}
}

// countingReader counts the bytes read from a random source.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// TestWritePSKUnset checks that sending a message with a psk token fails
// before anything changes the handshake state, so the caller can set the PSK
// and retry.
func TestWritePSKUnset(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	psk := []byte("!verysecretverysecretverysecret!")
	rng := &countingReader{r: rand.Reader}

	// NNpsk2: the responder sends "e, ee, psk" and does not know the PSK
	// yet. Previously it generated and mixed in e before failing.
	hsI, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNN, Initiator: true, PresharedKey: psk, PresharedKeyPlacement: 2})
	assertNoError(t, err)
	hsR, err := NewHandshakeState(Config{CipherSuite: cs, Random: rng, Pattern: HandshakeNN, PresharedKeyPlacement: 2})
	assertNoError(t, err)

	msg, _, _, err := hsI.WriteMessage(nil, nil)
	assertNoError(t, err)
	_, _, _, err = hsR.ReadMessage(nil, msg)
	assertNoError(t, err)

	_, _, _, err = hsR.WriteMessage(nil, nil)
	if !errors.Is(err, ErrMissingPSK) {
		t.Fatalf("got error %v, want %v", err, ErrMissingPSK)
	}
	assertEqual(t, rng.n, 0)
	assertLen(t, hsR.LocalEphemeral().Public, 0)

	assertNoError(t, hsR.SetPresharedKey(psk))
	msg, _, _, err = hsR.WriteMessage(nil, []byte("payload"))
	assertNoError(t, err)
	res, _, _, err := hsI.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertBytes(t, res, []byte("payload"))
	assertLen(t, hsR.LocalEphemeral().Public, 32)
}

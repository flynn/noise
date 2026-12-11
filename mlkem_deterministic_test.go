//go:build go1.26 && noise_test_vectors

package noise

import (
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"fmt"
	"io"
	"testing"

	"github.com/flynn/noise/internal/mlkemtesthook"
)

func TestMLKEMHandshakeRejectedReadRetry(t *testing.T) {
	for _, kem := range []KEM{MLKEM768, MLKEM768.WithDH(P384)} {
		t.Run(kem.Name(), func(t *testing.T) {
			suite := NewKEMCipherSuite(kem, CipherChaChaPoly, HashSHA256)
			staticI, err := kem.GenerateKeypair()
			assertNoError(t, err)
			staticR, err := kem.GenerateKeypair()
			assertNoError(t, err)

			// Each pair starts with the same key material and randomness streams.
			newPair := func(pattern KEMPattern, responderStatic DHKey) func(*testing.T) (*HandshakeState, *HandshakeState) {
				return func(t *testing.T) (*HandshakeState, *HandshakeState) {
					t.Helper()
					rngI, rngR := RandomInc(0), RandomInc(0x80)
					i, err := NewKEMHandshakeState(pattern, Config{
						CipherSuite: suite, Initiator: true, StaticKeypair: staticI,
						Random: mlkemtesthook.WithEncapsulation(&rngI, encapsulateMLKEMVector),
					})
					assertNoError(t, err)
					r, err := NewKEMHandshakeState(pattern, Config{
						CipherSuite: suite, StaticKeypair: responderStatic,
						Random: mlkemtesthook.WithEncapsulation(&rngR, encapsulateMLKEMVector),
					})
					assertNoError(t, err)
					return i, r
				}
			}
			auth := authFailure(t, CipherChaChaPoly)
			// A hybrid KEM ciphertext may be refused before any AEAD runs.
			var kemCause error
			if kem.dh == nil {
				kemCause = auth
			}
			ct, pk := kem.ciphertextLen(), len(staticR.Public)

			// IX1's response contains ekem, skem, s, then the payload.
			ix1 := newPair(KEMPatternIX1, staticR)
			ix1Payloads := [][]byte{[]byte("first"), []byte("second"), []byte("third")}
			for _, rr := range []rejectedRead{
				{"IX1 ephemeral KEM ciphertext", flipByte(0), kemCause},
				{"IX1 static KEM ciphertext", flipByte(ct), auth},
				{"IX1 static key", flipByte(2*ct + 16), auth},
				{"IX1 payload after a valid static key", flipByte(2*ct + 16 + pk + 16), auth},
				{"IX1 payload tag", flipByte(-1), auth},
				{"IX1 truncated by one byte", truncate(1), auth},
			} {
				t.Run(rr.name, func(t *testing.T) {
					msgs := runRejectedReads(t, ix1, ix1Payloads, 1, rr)
					assertLen(t, msgs[1], 2*ct+16+pk+16+len("second")+16)
				})
			}

			// IN's response contains ekem, skem, then the final payload.
			in := newPair(KEMPatternIN, DHKey{})
			inPayloads := [][]byte{[]byte("first"), []byte("second")}
			for _, rr := range []rejectedRead{
				{"IN final ephemeral KEM ciphertext", flipByte(0), kemCause},
				{"IN final static KEM ciphertext", flipByte(ct), auth},
				{"IN final payload tag", flipByte(-1), auth},
				{"IN final message truncated to the minimum length", truncate(len("second")), auth},
			} {
				t.Run(rr.name, func(t *testing.T) {
					msgs := runRejectedReads(t, in, inPayloads, 1, rr)
					assertLen(t, msgs[1], 2*ct+16+len("second")+16)
				})
			}
		})
	}
}

func encapsulateMLKEMVector(rng io.Reader, key mlkemtesthook.Key) ([]byte, []byte, error) {
	var m [32]byte
	if _, err := io.ReadFull(rng, m[:]); err != nil {
		return nil, nil, fmt.Errorf("reading vector encapsulation randomness: %w", err)
	}
	switch key := key.(type) {
	case *mlkem.EncapsulationKey768:
		return mlkemtest.Encapsulate768(key, m[:])
	case *mlkem.EncapsulationKey1024:
		return mlkemtest.Encapsulate1024(key, m[:])
	default:
		return nil, nil, fmt.Errorf("unexpected vector encapsulation key type %T", key)
	}
}

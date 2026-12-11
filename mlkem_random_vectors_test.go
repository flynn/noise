//go:build noise_test_vectors

package noise

import (
	"bytes"
	"crypto/mlkem"
	"errors"
	"io"
	"testing"

	"github.com/flynn/noise/internal/mlkemtesthook"
)

func TestMLKEMBackendEncapsulationHook(t *testing.T) {
	k := MLKEM768
	key, err := k.KeypairFromPrivate(make([]byte, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	rng := bytes.NewReader(nil)
	wrapped := mlkemtesthook.WithEncapsulation(rng, func(reader io.Reader, parsed mlkemtesthook.Key) ([]byte, []byte, error) {
		ek, ok := parsed.(*mlkem.EncapsulationKey768)
		if !ok || !bytes.Equal(ek.Bytes(), key.Public) || reader != rng {
			t.Fatal("hook did not receive the parsed encapsulation key and caller's reader")
		}
		return nil, nil, io.ErrClosedPipe
	})
	public, err := k.parsePublicKey(key.Public)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := k.encapsulateParsed(wrapped, public); err != io.ErrClosedPipe {
		t.Fatalf("injected error not propagated: %v", err)
	}
	if _, _, err := k.encapsulateParsed(rng, public); err != nil {
		t.Fatalf("test reader affected an ordinary reader: %v", err)
	}
}

func TestMLKEMHandshakeFailedWrite(t *testing.T) {
	suite := NewKEMCipherSuite(MLKEM768, CipherChaChaPoly, HashSHA256)
	errEncapsulate := errors.New("encapsulation failed")
	i, err := NewKEMHandshakeState(KEMPatternNN, Config{CipherSuite: suite, Initiator: true})
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewKEMHandshakeState(KEMPatternNN, Config{
		CipherSuite: suite,
		Random: mlkemtesthook.WithEncapsulation(new(RandomInc), func(io.Reader, mlkemtesthook.Key) ([]byte, []byte, error) {
			return nil, nil, errEncapsulate
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	first, _, _, err := i.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := r.ReadMessage(nil, first); err != nil {
		t.Fatal(err)
	}
	// A failed write ends the handshake.
	_, _, _, err = r.WriteMessage(nil, nil)
	if !errors.Is(err, errEncapsulate) || errors.Is(err, ErrHandshakeMessageRejected) {
		t.Fatalf("failed write: got %v, want the encapsulation error", err)
	}
	if _, _, _, err := r.WriteMessage(nil, nil); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("write after failure: got %v, want ErrHandshakeFailed", err)
	}
	if _, _, _, err := r.ReadMessage(nil, first); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("read after failure: got %v, want ErrHandshakeFailed", err)
	}
}

//go:build noise_test_vectors

// Package mlkemtesthook lets the repository's vector tests replay recorded
// handshake randomness without a public override or global state.
package mlkemtesthook

import "io"

// Key is a parsed standard-library ML-KEM encapsulation key.
type Key interface {
	Encapsulate() (sharedKey, ciphertext []byte)
}

type reader struct {
	io.Reader
	encapsulate func(io.Reader, Key) ([]byte, []byte, error)
}

// WithEncapsulation wraps a vector's randomness stream for deterministic
// replay. A nil f replays key material but uses standard ML-KEM encapsulation.
func WithEncapsulation(r io.Reader, f func(io.Reader, Key) ([]byte, []byte, error)) io.Reader {
	return reader{r, f}
}

// IsTestReader reports whether r was wrapped for deterministic replay.
func IsTestReader(r io.Reader) bool {
	_, ok := r.(reader)
	return ok
}

// Encapsulate uses the standard library unless r supplies a test function.
func Encapsulate(r io.Reader, key Key) ([]byte, []byte, error) {
	if r, ok := r.(reader); ok && r.encapsulate != nil {
		return r.encapsulate(r.Reader, key)
	}
	secret, ciphertext := key.Encapsulate()
	return secret, ciphertext, nil
}

//go:build !noise_test_vectors

package noise

import (
	"crypto/ecdh"
	"io"
)

func allowKEMRandom(rng io.Reader) bool { return rng == nil }

func (k KEM) generateDecapsulationKey(_ io.Reader) ([]byte, mlkemPrivateKey, error) {
	return k.newDecapsulationKey(nil)
}

func generateNISTKey(curve ecdh.Curve, rng io.Reader, _ int) (*ecdh.PrivateKey, error) {
	return curve.GenerateKey(rng)
}

func encapsulateMLKEM(_ io.Reader, key mlkemEncapsulationKey) ([]byte, []byte, error) {
	secret, ciphertext := key.Encapsulate()
	return secret, ciphertext, nil
}

//go:build noise_test_vectors

package noise

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"io"

	"github.com/flynn/noise/internal/mlkemtesthook"
)

func allowKEMRandom(rng io.Reader) bool {
	return rng == nil || mlkemtesthook.IsTestReader(rng)
}

func (k KEM) generateDecapsulationKey(rng io.Reader) ([]byte, mlkemPrivateKey, error) {
	if !mlkemtesthook.IsTestReader(rng) {
		return k.newDecapsulationKey(nil)
	}
	// Reference vectors supply the exact ML-KEM seed to import.
	seed := new([mlkem.SeedSize]byte)
	if _, err := io.ReadFull(rng, seed[:]); err != nil {
		return nil, mlkemPrivateKey{}, err
	}
	return k.newDecapsulationKey(seed)
}

func generateNISTKey(curve ecdh.Curve, rng io.Reader, scalarLen int) (*ecdh.PrivateKey, error) {
	if !mlkemtesthook.IsTestReader(rng) {
		return curve.GenerateKey(rng)
	}
	scalar := make([]byte, scalarLen)
	if _, err := io.ReadFull(rng, scalar); err != nil {
		return nil, err
	}
	return curve.NewPrivateKey(scalar)
}

func encapsulateMLKEM(rng io.Reader, key mlkemEncapsulationKey) ([]byte, []byte, error) {
	return mlkemtesthook.Encapsulate(rng, key)
}

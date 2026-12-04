package noise

import (
	stdhkdf "crypto/hkdf"
	"testing"
)

// TestHKDF checks hkdf against crypto/hkdf, since the Noise HKDF is RFC 5869
// HKDF with the chaining key as salt and empty info. The outputs are written
// into buffers arranged as callers pass them: out1 shares the chaining key's
// storage, and out2 has enough capacity to be used for the intermediate key.
func TestHKDF(t *testing.T) {
	for _, hf := range []HashFunc{HashSHA256, HashSHA512, HashBLAKE2s, HashBLAKE2b} {
		t.Run(hf.HashName(), func(t *testing.T) {
			size := hf.Hash().Size()
			ck := make([]byte, size)
			for i := range ck {
				ck[i] = byte(i)
			}
			ikm := []byte("input key material")
			want, err := stdhkdf.Key(hf.Hash, ikm, ck, "", 3*size)
			assertNoError(t, err)

			for outputs := 1; outputs <= 3; outputs++ {
				chainingKey := append([]byte(nil), ck...)
				out2 := make([]byte, 0, size)
				out3 := make([]byte, 0, size)
				o1, o2, o3 := hkdf(hf.Hash, outputs, chainingKey[:0], out2, out3, chainingKey, ikm)
				assertBytes(t, o1, want[:size])
				if outputs >= 2 {
					assertBytes(t, o2, want[size:2*size])
				}
				if outputs == 3 {
					assertBytes(t, o3, want[2*size:])
				}
			}
		})
	}
}

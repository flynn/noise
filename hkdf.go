package noise

import (
	"crypto/hmac"
	"hash"
)

// Keep the counters at package scope: the compiler can't prove that
// hash.Hash.Write doesn't retain its input, so local counter bytes escape.
var hkdfCounters = []byte{0x01, 0x02, 0x03}

func hkdf(h func() hash.Hash, outputs int, out1, out2, out3, chainingKey, inputKeyMaterial []byte) ([]byte, []byte, []byte) {
	if len(out1) > 0 {
		panic("len(out1) > 0")
	}
	if len(out2) > 0 {
		panic("len(out2) > 0")
	}
	if len(out3) > 0 {
		panic("len(out3) > 0")
	}
	if outputs > 3 {
		panic("outputs > 3")
	}

	// out1 can reuse chainingKey's buffer: extract the temporary key
	// before writing the first output.
	tempMAC := hmac.New(h, chainingKey)
	tempMAC.Write(inputKeyMaterial)
	tempKey := tempMAC.Sum(out2)

	outMAC := hmac.New(h, tempKey)
	outMAC.Write(hkdfCounters[0:1])
	out1 = outMAC.Sum(out1)

	if outputs == 1 {
		return out1, nil, nil
	}

	outMAC.Reset()
	outMAC.Write(out1)
	outMAC.Write(hkdfCounters[1:2])
	out2 = outMAC.Sum(out2)

	if outputs == 2 {
		return out1, out2, nil
	}

	outMAC.Reset()
	outMAC.Write(out2)
	outMAC.Write(hkdfCounters[2:3])
	out3 = outMAC.Sum(out3)

	return out1, out2, out3
}

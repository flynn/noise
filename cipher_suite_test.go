package noise

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
)

func benchmarkCiphers(b *testing.B, f func(b *testing.B, c Cipher, size int)) {
	for _, cf := range []CipherFunc{CipherAESGCM, CipherChaChaPoly} {
		for _, size := range []int{64, 1024} {
			b.Run(fmt.Sprintf("%s/%d", cf.CipherName(), size), func(b *testing.B) {
				var k [32]byte
				f(b, cf.Cipher(k), size)
			})
		}
	}
}

func BenchmarkCipherEncrypt(b *testing.B) {
	benchmarkCiphers(b, func(b *testing.B, c Cipher, size int) {
		plaintext := make([]byte, size)
		out := make([]byte, 0, len(plaintext)+16)
		b.SetBytes(int64(len(plaintext)))
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			c.Encrypt(out[:0], uint64(i), nil, plaintext)
		}
	})
}

func BenchmarkCipherDecrypt(b *testing.B) {
	benchmarkCiphers(b, func(b *testing.B, c Cipher, size int) {
		plaintext := make([]byte, size)
		ciphertext := c.Encrypt(nil, 0, nil, plaintext)
		out := make([]byte, 0, len(plaintext))
		b.SetBytes(int64(len(plaintext)))
		b.ReportAllocs()
		for b.Loop() {
			if _, err := c.Decrypt(out[:0], 0, nil, ciphertext); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// TestCipherConcurrent checks that one Cipher can be used from several
// goroutines at once with different nonces, as with out-of-order transports
// that manage nonces themselves. The expected ciphertexts are built by
// calling the built-in ciphers as a cipher.AEAD, which some callers rely on,
// with nonces encoded as the Noise spec defines.
func TestCipherConcurrent(t *testing.T) {
	for _, tc := range []struct {
		cf    CipherFunc
		order binary.ByteOrder
	}{
		{CipherAESGCM, binary.BigEndian},
		{CipherChaChaPoly, binary.LittleEndian},
	} {
		t.Run(tc.cf.CipherName(), func(t *testing.T) {
			var k [32]byte
			c := tc.cf.Cipher(k)
			aead, ok := c.(cipher.AEAD)
			if !ok {
				t.Fatal("built-in cipher does not implement cipher.AEAD")
			}
			plaintext := []byte("concurrent")
			const goroutines, perGoroutine = 8, 200
			want := make([][]byte, goroutines*perGoroutine)
			for i := range want {
				var nonce [12]byte
				tc.order.PutUint64(nonce[4:], uint64(i))
				want[i] = aead.Seal(nil, nonce[:], plaintext, nil)
			}
			var wg sync.WaitGroup
			errs := make(chan error, goroutines)
			for g := range goroutines {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := g * perGoroutine; i < (g+1)*perGoroutine; i++ {
						got := c.Encrypt(nil, uint64(i), nil, plaintext)
						if !bytes.Equal(got, want[i]) {
							errs <- fmt.Errorf("nonce %d: ciphertext differs", i)
							return
						}
						if _, err := c.Decrypt(nil, uint64(i), nil, got); err != nil {
							errs <- fmt.Errorf("nonce %d: %w", i, err)
							return
						}
					}
				}()
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Error(err)
			}
		})
	}
}

// TestCipherAllocs checks that the built-in ciphers don't allocate on every
// Encrypt and Decrypt when out has enough capacity. It catches a per-call
// allocation, not an occasional one, such as a nonce buffer that the pool
// has to replace after a garbage collection.
func TestCipherAllocs(t *testing.T) {
	for _, cf := range []CipherFunc{CipherAESGCM, CipherChaChaPoly} {
		t.Run(cf.CipherName(), func(t *testing.T) {
			var k [32]byte
			c := cf.Cipher(k)
			plaintext := make([]byte, 64)
			ciphertext := c.Encrypt(nil, 1, nil, plaintext)
			out := make([]byte, 0, len(ciphertext))
			var n uint64
			allocs := testing.AllocsPerRun(100, func() {
				n++
				c.Encrypt(out[:0], n, nil, plaintext)
			})
			assertEqual(t, allocs, 0.0)
			allocs = testing.AllocsPerRun(100, func() {
				if _, err := c.Decrypt(out[:0], 1, nil, ciphertext); err != nil {
					t.Fatal(err)
				}
			})
			assertEqual(t, allocs, 0.0)
		})
	}
}

package noise

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
	"io"
	"sync"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

// A DHKey is a keypair used for Diffie-Hellman key agreement.
type DHKey struct {
	Private []byte
	Public  []byte
}

// A DHFunc implements Diffie-Hellman key agreement.
type DHFunc interface {
	// GenerateKeypair generates a new keypair using random as a source of
	// entropy.
	GenerateKeypair(random io.Reader) (DHKey, error)

	// DH performs a Diffie-Hellman calculation between the provided private and
	// public keys and returns the result. It must not modify or retain its inputs.
	// Return a *PeerDHError for failures attributable to the peer's public key.
	DH(privkey, pubkey []byte) ([]byte, error)

	// DHLen returns the length in bytes of an encoded public key.
	// A successful call to DH returns a shared secret of that same length.
	DHLen() int

	// DHName is the name of the DH function.
	DHName() string
}

// PeerDHError reports a DH failure attributable to the peer's public key.
// During a handshake read, it is classified as [ErrHandshakeMessageRejected].
// Providers must not use it for failures involving the local private key or
// other local errors.
type PeerDHError struct {
	Err error // Optional underlying cause.
}

func (e *PeerDHError) Error() string {
	if e == nil || e.Err == nil {
		return "noise: invalid peer DH public key"
	}
	return e.Err.Error()
}

func (e *PeerDHError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// A HashFunc implements a cryptographic hash function.
type HashFunc interface {
	// Hash returns a hash state.
	Hash() hash.Hash

	// HashName is the name of the hash function.
	HashName() string
}

// A CipherFunc implements an AEAD symmetric cipher.
type CipherFunc interface {
	// Cipher initializes the algorithm with the provided key and returns a Cipher.
	Cipher(k [32]byte) Cipher

	// CipherName is the name of the cipher.
	CipherName() string
}

// A Cipher is a AEAD cipher that has been initialized with a key.
type Cipher interface {
	// Encrypt encrypts the provided plaintext with a nonce and then appends the
	// ciphertext to out along with an authentication tag over the ciphertext
	// and optional authenticated data.
	Encrypt(out []byte, n uint64, ad, plaintext []byte) []byte

	// Decrypt authenticates the ciphertext and optional authenticated data and
	// then decrypts the provided ciphertext using the provided nonce and
	// appends it to out. It must not modify or retain ad or ciphertext,
	// except through an overlapping out buffer. A call must not affect the
	// result of subsequent calls with the same inputs.
	Decrypt(out []byte, n uint64, ad, ciphertext []byte) ([]byte, error)
}

// A CipherSuite is a set of cryptographic primitives used in a Noise protocol.
// It should be constructed with NewCipherSuite.
type CipherSuite interface {
	DHFunc
	CipherFunc
	HashFunc
	Name() []byte
}

// NewCipherSuite returns a CipherSuite constructed from the specified
// primitives.
func NewCipherSuite(dh DHFunc, c CipherFunc, h HashFunc) CipherSuite {
	return ciphersuite{
		DHFunc:     dh,
		CipherFunc: c,
		HashFunc:   h,
		name:       []byte(dh.DHName() + "_" + c.CipherName() + "_" + h.HashName()),
	}
}

type ciphersuite struct {
	DHFunc
	CipherFunc
	HashFunc
	name []byte
}

func (s ciphersuite) Name() []byte { return s.name }

// DH25519 is the Curve25519 ECDH function.
//
// Deprecated: Migrate to an ML-KEM handshake with [NewKEMHandshakeState]
// as soon as possible. If ML-KEM cannot be deployed yet, use [P384] or [P521]
// as a classical stopgap. Neither curve provides post-quantum protection.
// The December 2026 [NSA advisory] flags ECDH curves other than P-384 and
// P-521 for review. The accompanying [NSA statement] cites recent discoveries
// affecting deployed cryptography in addition to the quantum threat.
//
// [NSA advisory]: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
// [NSA statement]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
var DH25519 DHFunc = dh25519{}

type dh25519 struct{}

func (dh dh25519) GenerateKeypair(rng io.Reader) (DHKey, error) {
	key, _, err := dh.generatePrepared(rng)
	return key, err
}

func (dh dh25519) generatePrepared(rng io.Reader) (DHKey, *ecdh.PrivateKey, error) {
	privkey := make([]byte, 32)
	if rng == nil {
		rng = rand.Reader
	}
	if _, err := io.ReadFull(rng, privkey); err != nil {
		return DHKey{}, nil, err
	}
	// The private key is built from bytes read from rng, rather than with
	// ecdh.Curve.GenerateKey, because GenerateKey may ignore its random source
	// and callers rely on rng for deterministic keys.
	key, err := dh.parsePrivate(privkey)
	if err != nil {
		return DHKey{}, nil, err
	}
	return DHKey{Private: privkey, Public: key.PublicKey().Bytes()}, key, nil
}

func (dh25519) parsePrivate(private []byte) (*ecdh.PrivateKey, error) {
	return ecdh.X25519().NewPrivateKey(private)
}

func (dh dh25519) DH(privkey, pubkey []byte) ([]byte, error) {
	priv, err := dh.parsePrivate(privkey)
	if err != nil {
		return nil, err
	}
	return dh.dhPrepared(priv, pubkey)
}

func (dh25519) dhPrepared(priv *ecdh.PrivateKey, pubkey []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(pubkey)
	if err != nil {
		return nil, &PeerDHError{Err: err}
	}
	// For X25519 on the same curve, ECDH can only reject a low-order peer key.
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, &PeerDHError{Err: err}
	}
	return secret, nil
}

func (dh25519) DHLen() int     { return 32 }
func (dh25519) DHName() string { return "25519" }

type cipherFn struct {
	fn   func([32]byte) Cipher
	name string
}

func (c cipherFn) Cipher(k [32]byte) Cipher { return c.fn(k) }
func (c cipherFn) CipherName() string       { return c.name }

// CipherAESGCM is the AES256-GCM AEAD cipher.
var CipherAESGCM CipherFunc = cipherFn{cipherAESGCM, "AESGCM"}

func cipherAESGCM(k [32]byte) Cipher {
	c, err := aes.NewCipher(k[:])
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(c)
	if err != nil {
		panic(err)
	}
	return aeadCipher{AEAD: gcm}
}

// CipherChaChaPoly is the ChaCha20-Poly1305 AEAD cipher construction.
var CipherChaChaPoly CipherFunc = cipherFn{cipherChaChaPoly, "ChaChaPoly"}

func cipherChaChaPoly(k [32]byte) Cipher {
	c, err := chacha20poly1305.New(k[:])
	if err != nil {
		panic(err)
	}
	return aeadCipher{AEAD: c, littleEndian: true}
}

type aeadCipher struct {
	cipher.AEAD
	// littleEndian selects how the counter is encoded in the last 8 bytes of
	// the nonce: little-endian for ChaChaPoly, big-endian for AESGCM.
	littleEndian bool
}

// noncePool holds nonce buffers. A nonce built in a local array would be
// moved to the heap on every call, because it is passed to Seal and Open
// through the cipher.AEAD interface.
var noncePool = sync.Pool{New: func() any { return new([12]byte) }}

func (c aeadCipher) nonce(n uint64) *[12]byte {
	nonce := noncePool.Get().(*[12]byte)
	// The first 4 bytes are always zero and are never written.
	if c.littleEndian {
		binary.LittleEndian.PutUint64(nonce[4:], n)
	} else {
		binary.BigEndian.PutUint64(nonce[4:], n)
	}
	return nonce
}

func (c aeadCipher) Encrypt(out []byte, n uint64, ad, plaintext []byte) []byte {
	nonce := c.nonce(n)
	out = c.Seal(out, nonce[:], plaintext, ad)
	noncePool.Put(nonce)
	return out
}

func (c aeadCipher) Decrypt(out []byte, n uint64, ad, ciphertext []byte) ([]byte, error) {
	nonce := c.nonce(n)
	out, err := c.Open(out, nonce[:], ciphertext, ad)
	noncePool.Put(nonce)
	return out, err
}

type hashFn struct {
	fn   func() hash.Hash
	name string
}

func (h hashFn) Hash() hash.Hash  { return h.fn() }
func (h hashFn) HashName() string { return h.name }

// HashSHA256 is the SHA-256 hash function.
var HashSHA256 HashFunc = hashFn{sha256.New, "SHA256"}

// HashSHA512 is the SHA-512 hash function.
var HashSHA512 HashFunc = hashFn{sha512.New, "SHA512"}

func blake2bNew() hash.Hash {
	h, err := blake2b.New512(nil)
	if err != nil {
		panic(err)
	}
	return h
}

// HashBLAKE2b is the BLAKE2b hash function.
var HashBLAKE2b HashFunc = hashFn{blake2bNew, "BLAKE2b"}

func blake2sNew() hash.Hash {
	h, err := blake2s.New256(nil)
	if err != nil {
		panic(err)
	}
	return h
}

// HashBLAKE2s is the BLAKE2s hash function.
var HashBLAKE2s HashFunc = hashFn{blake2sNew, "BLAKE2s"}

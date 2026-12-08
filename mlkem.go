package noise

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// KEM selects a built-in key encapsulation mechanism and its parameters.
// Use [MLKEM768] or [MLKEM1024]. The zero value is not a valid KEM.
type KEM struct {
	parameter int
	dh        HybridDH
}

// Hybrid encodings concatenate the ML-KEM and DH components in this order:
//
//	Private key    [ML-KEM seed       | DH private key          ]
//	Public key     [ML-KEM public key | DH public key           ]
//	Ciphertext     [ML-KEM ciphertext | ephemeral DH public key ]
//	Shared secret  [ML-KEM secret     | DH shared secret        ]
//
// The DH component is absent in pure ML-KEM.

// MLKEM768 is the ML-KEM-768 parameter set.
var MLKEM768 = KEM{parameter: 768}

// MLKEM1024 is the ML-KEM-1024 parameter set.
var MLKEM1024 = KEM{parameter: 1024}

// HybridDH implements the DH component of a hybrid KEM. Its protocol name,
// lengths, and wire encodings must stay fixed for the lifetime of the suite
// and match the peer's configuration. Implementations must not mutate their
// inputs and must reject invalid peer keys in DH.
type HybridDH interface {
	DHFunc

	// PrivateKeyLen is the fixed encoded private key length in bytes.
	PrivateKeyLen() int

	// PublicKey derives the encoded public key from an encoded private key.
	PublicKey(private []byte) ([]byte, error)
	// ValidatePublicKey checks the encoding and rejects invalid public keys.
	ValidatePublicKey(public []byte) error
}

func (k KEM) dhLengths() (scalar, public int) {
	if k.dh == nil {
		return 0, 0
	}
	return k.dh.PrivateKeyLen(), k.dh.DHLen()
}

// KEMDH identifies a built-in NIST ECDH provider that uses RFC 6090 compact
// representation and output: fixed-width big-endian x-coordinates. It can be
// used in classical handshakes or ML-KEM hybrids.
type KEMDH uint8

const (
	// P384 implements NIST P-384 ECDH with 48-byte public keys.
	P384 KEMDH = iota + 1
	// P521 implements NIST P-521 ECDH with 66-byte public keys.
	P521
)

// WithDH returns a copy of k with the specified DH component. Use P384,
// P521, or a caller-supplied implementation. WithDH panics if dh is nil or
// reports invalid lengths. Use MLKEM768 or MLKEM1024 alone for pure ML-KEM.
func (k KEM) WithDH(dh HybridDH) KEM {
	if dh == nil {
		panic("noise: nil hybrid DH provider")
	}
	if dh.PrivateKeyLen() <= 0 || dh.PrivateKeyLen() > MaxMsgLen ||
		dh.DHLen() <= 0 || dh.DHLen() > MaxMsgLen-mlkem.EncapsulationKeySize1024 {
		panic("noise: invalid hybrid DH lengths")
	}
	k.dh = dh
	return k
}

// Name returns the KEM algorithm name, including the curve for hybrid KEMs.
func (k KEM) Name() string {
	var name string
	switch k.parameter {
	case 768:
		name = "MLKEM768"
	case 1024:
		name = "MLKEM1024"
	default:
		return ""
	}
	if k.dh != nil {
		name += "+" + k.dh.DHName()
	}
	return name
}

func (k KEM) publicKeyLen() int {
	_, dhPublicLen := k.dhLengths()
	switch k.parameter {
	case 768:
		return mlkem.EncapsulationKeySize768 + dhPublicLen
	case 1024:
		return mlkem.EncapsulationKeySize1024 + dhPublicLen
	default:
		return 0
	}
}

func (k KEM) ciphertextLen() int {
	_, dhPublicLen := k.dhLengths()
	switch k.parameter {
	case 768:
		return mlkem.CiphertextSize768 + dhPublicLen
	case 1024:
		return mlkem.CiphertextSize1024 + dhPublicLen
	default:
		return 0
	}
}

// GenerateKeypair generates a KEM keypair.
func (k KEM) GenerateKeypair() (DHKey, error) {
	public, private, err := k.generateKeypair(rand.Reader)
	if err != nil {
		return DHKey{}, err
	}
	return DHKey{Public: public, Private: private.bytes()}, nil
}

func (k KEM) generateKeypair(rng io.Reader) ([]byte, mlkemPrivateKey, error) {
	if k.publicKeyLen() == 0 {
		return nil, mlkemPrivateKey{}, errUnsupportedMLKEM
	}
	if rng == nil {
		rng = rand.Reader
	}
	public, dk, err := k.generateDecapsulationKey(rng)
	if err != nil {
		return nil, mlkemPrivateKey{}, err
	}
	switch dh := k.dh.(type) {
	case nil:
	case KEMDH:
		dk.dh, err = dh.generatePrivateKey(rng)
		if err != nil {
			return nil, mlkemPrivateKey{}, err
		}
		public = append(public, dh.compactPublic(dk.dh.PublicKey())...)
	default:
		key, err := k.generateCustomDHKeypair(rng)
		if err != nil {
			return nil, mlkemPrivateKey{}, err
		}
		dk.dhScalar = bytes.Clone(key.Private)
		public = append(public, key.Public...)
	}
	return public, dk, nil
}

// KeypairFromPrivate reconstructs a KEM keypair from its private encoding: the
// 64-byte ML-KEM seed, followed in hybrid mode by the provider's private key.
func (k KEM) KeypairFromPrivate(private []byte) (DHKey, error) {
	public, _, err := k.importKeypair(private)
	if err != nil {
		return DHKey{}, err
	}
	return DHKey{Public: public, Private: bytes.Clone(private)}, nil
}

func (k KEM) importKeypair(private []byte) ([]byte, mlkemPrivateKey, error) {
	scalarLen, _ := k.dhLengths()
	if len(private) != mlkem.SeedSize+scalarLen {
		return nil, mlkemPrivateKey{}, errors.New("noise: invalid KEM private key length")
	}
	public, dk, err := k.newDecapsulationKey((*[mlkem.SeedSize]byte)(private))
	if err != nil {
		return nil, mlkemPrivateKey{}, err
	}
	switch dh := k.dh.(type) {
	case nil:
	case KEMDH:
		dk.dh, err = dh.parsePrivate(private[mlkem.SeedSize:])
		if err != nil {
			return nil, mlkemPrivateKey{}, err
		}
		public = append(public, dh.compactPublic(dk.dh.PublicKey())...)
	default:
		scalar := private[mlkem.SeedSize:]
		dhPublic, err := dh.PublicKey(scalar)
		if err != nil {
			return nil, mlkemPrivateKey{}, err
		}
		if len(dhPublic) != dh.DHLen() {
			return nil, mlkemPrivateKey{}, errors.New("noise: hybrid DH returned a public key with an unexpected length")
		}
		dk.dhScalar = bytes.Clone(scalar)
		public = append(public, dhPublic...)
	}
	return public, dk, nil
}

var errUnsupportedMLKEM = errors.New("noise: unsupported ML-KEM parameter set")

type mlkemDecapsulationKey interface {
	Bytes() []byte
	Decapsulate([]byte) ([]byte, error)
}

type mlkemPrivateKey struct {
	key mlkemDecapsulationKey

	// The suite selects the representation: parsed for KEMDH, encoded for
	// custom providers, and neither for pure ML-KEM.
	dh       *ecdh.PrivateKey
	dhScalar []byte // owned copy of the custom provider's scalar
}

// bytes exports the private encoding used by KEM.GenerateKeypair.
func (dk mlkemPrivateKey) bytes() []byte {
	seed := dk.key.Bytes()
	if dk.dh != nil {
		return append(seed, dk.dh.Bytes()...)
	}
	return append(seed, dk.dhScalar...)
}

// newDecapsulationKey returns the encoded public key and the private key object.
// A nil seed generates a fresh key; otherwise the seed is imported.
func (k KEM) newDecapsulationKey(seed *[mlkem.SeedSize]byte) ([]byte, mlkemPrivateKey, error) {
	switch k.parameter {
	case 768:
		var dk *mlkem.DecapsulationKey768
		var err error
		if seed == nil {
			dk, err = mlkem.GenerateKey768()
		} else {
			dk, err = mlkem.NewDecapsulationKey768(seed[:])
		}
		if err != nil {
			return nil, mlkemPrivateKey{}, err
		}
		return dk.EncapsulationKey().Bytes(), mlkemPrivateKey{key: dk}, nil
	case 1024:
		var dk *mlkem.DecapsulationKey1024
		var err error
		if seed == nil {
			dk, err = mlkem.GenerateKey1024()
		} else {
			dk, err = mlkem.NewDecapsulationKey1024(seed[:])
		}
		if err != nil {
			return nil, mlkemPrivateKey{}, err
		}
		return dk.EncapsulationKey().Bytes(), mlkemPrivateKey{key: dk}, nil
	default:
		return nil, mlkemPrivateKey{}, errUnsupportedMLKEM
	}
}

type mlkemEncapsulationKey interface {
	Encapsulate() (sharedKey, ciphertext []byte)
}

type mlkemPublicKey struct {
	key mlkemEncapsulationKey

	// As with the private key, the suite selects the DH representation.
	dh   []byte // owned encoding for a custom provider
	nist *ecdh.PublicKey
}

func (k KEM) parsePublicKey(public []byte) (mlkemPublicKey, error) {
	if k.publicKeyLen() == 0 {
		return mlkemPublicKey{}, errUnsupportedMLKEM
	}
	if len(public) != k.publicKeyLen() {
		return mlkemPublicKey{}, errors.New("noise: invalid KEM public key length")
	}
	var key mlkemPublicKey
	var err error
	if k.dh != nil {
		i := len(public) - k.dh.DHLen()
		if curve, ok := k.dh.(KEMDH); ok {
			key.nist, err = curve.parsePublic(public[i:])
		} else {
			// Keep the DH encoding for later use without borrowing the
			// caller's public-key or handshake message buffer.
			key.dh = bytes.Clone(public[i:])
			err = k.dh.ValidatePublicKey(key.dh)
		}
		if err != nil {
			return mlkemPublicKey{}, err
		}
		public = public[:i]
	}
	switch k.parameter {
	case 768:
		key.key, err = mlkem.NewEncapsulationKey768(public)
	case 1024:
		key.key, err = mlkem.NewEncapsulationKey1024(public)
	}
	if err != nil {
		return mlkemPublicKey{}, fmt.Errorf("noise: invalid ML-KEM public key: %w", err)
	}
	return key, nil
}

func (k KEM) encapsulateParsed(rng io.Reader, public mlkemPublicKey) (secret, ciphertext []byte, err error) {
	if public.key == nil {
		return nil, nil, errors.New("noise: missing ML-KEM peer public key")
	}
	if rng == nil {
		rng = rand.Reader
	}
	var dhSecret, dhCiphertext []byte
	switch dh := k.dh.(type) {
	case nil:
	case KEMDH:
		if public.nist == nil {
			return nil, nil, errors.New("noise: missing prepared peer DH key")
		}
		ephemeral, err := dh.generatePrivateKey(rng)
		if err != nil {
			return nil, nil, err
		}
		dhSecret, err = ephemeral.ECDH(public.nist)
		if err != nil {
			return nil, nil, err
		}
		dhCiphertext = dh.compactPublic(ephemeral.PublicKey())
	default:
		dhSecret, dhCiphertext, err = k.encapsulateCustomDH(rng, public.dh)
		if err != nil {
			return nil, nil, err
		}
	}
	secret, ciphertext, err = encapsulateMLKEM(rng, public.key)
	if err != nil {
		return nil, nil, err
	}
	return append(secret, dhSecret...), append(ciphertext, dhCiphertext...), nil
}

func (k KEM) decapsulateParsed(dk mlkemPrivateKey, ciphertext []byte) ([]byte, error) {
	if k.ciphertextLen() == 0 {
		return nil, errUnsupportedMLKEM
	}
	if len(ciphertext) != k.ciphertextLen() {
		return nil, errors.New("noise: invalid KEM ciphertext length")
	}
	_, dhPublicLen := k.dhLengths()
	i := len(ciphertext) - dhPublicLen
	dhPeer := ciphertext[i:]
	ciphertext = ciphertext[:i]
	if dk.key == nil {
		return nil, errors.New("noise: missing ML-KEM private key")
	}
	// ML-KEM implicitly rejects modified, correctly sized ciphertexts by
	// returning a different secret; authentication is left to the handshake.
	secret, err := dk.key.Decapsulate(ciphertext)
	if err != nil {
		return nil, err
	}
	dhSecret, err := k.decapsulateDH(dk, dhPeer)
	if err != nil {
		return nil, err
	}
	return append(secret, dhSecret...), nil
}

func (k KEM) encapsulateCustomDH(rng io.Reader, public []byte) (secret, ephemeralPublic []byte, err error) {
	ephemeral, err := k.generateCustomDHKeypair(rng)
	if err != nil {
		return nil, nil, err
	}
	secret, err = k.dhShared(ephemeral.Private, public)
	if err != nil {
		return nil, nil, err
	}
	return secret, ephemeral.Public, nil
}

func (k KEM) decapsulateDH(private mlkemPrivateKey, peer []byte) ([]byte, error) {
	switch dh := k.dh.(type) {
	case nil:
		return nil, nil
	case KEMDH:
		if private.dh == nil {
			return nil, errors.New("noise: missing prepared local DH key")
		}
		return dh.dhPrepared(private.dh, peer)
	default:
		return k.dhShared(private.dhScalar, peer)
	}
}

func (k KEM) generateCustomDHKeypair(rng io.Reader) (DHKey, error) {
	key, err := k.dh.GenerateKeypair(rng)
	if err != nil {
		return DHKey{}, err
	}
	if len(key.Private) != k.dh.PrivateKeyLen() || len(key.Public) != k.dh.DHLen() {
		return DHKey{}, errors.New("noise: hybrid DH returned a keypair with unexpected lengths")
	}
	return key, nil
}

func (k KEM) dhShared(private, public []byte) ([]byte, error) {
	secret, err := k.dh.DH(private, public)
	if err != nil {
		return nil, err
	}
	if len(secret) != k.dh.DHLen() {
		return nil, errors.New("noise: hybrid DH returned a shared secret with an unexpected length")
	}
	return secret, nil
}

// DHName returns the curve name used in Noise protocol names.
func (dh KEMDH) DHName() string {
	switch dh {
	case P384:
		return "P384"
	case P521:
		return "P521"
	default:
		panic("noise: unsupported hybrid KEM curve")
	}
}

// GenerateKeypair generates a DH keypair using crypto/ecdh. A nil rng selects
// crypto/rand.Reader. Go 1.26 and later ignore custom readers by default.
func (dh KEMDH) GenerateKeypair(rng io.Reader) (DHKey, error) {
	key, _, err := dh.generatePrepared(rng)
	return key, err
}

func (dh KEMDH) generatePrepared(rng io.Reader) (DHKey, *ecdh.PrivateKey, error) {
	key, err := dh.generatePrivateKey(rng)
	if err != nil {
		return DHKey{}, nil, err
	}
	return DHKey{Private: key.Bytes(), Public: dh.compactPublic(key.PublicKey())}, key, nil
}

func (dh KEMDH) generatePrivateKey(rng io.Reader) (*ecdh.PrivateKey, error) {
	if rng == nil {
		rng = rand.Reader
	}
	curve, _ := dh.curves()
	return generateNISTKey(curve, rng, dh.PrivateKeyLen())
}

// PublicKey derives the compact public key for private.
func (dh KEMDH) PublicKey(private []byte) ([]byte, error) {
	key, err := dh.parsePrivate(private)
	if err != nil {
		return nil, err
	}
	return dh.compactPublic(key.PublicKey()), nil
}

// ValidatePublicKey checks a compact public key.
func (dh KEMDH) ValidatePublicKey(public []byte) error {
	_, err := dh.parsePublic(public)
	return err
}

// DH returns the fixed-width ECDH shared secret.
func (dh KEMDH) DH(private, public []byte) ([]byte, error) {
	key, err := dh.parsePrivate(private)
	if err != nil {
		return nil, err
	}
	return dh.dhPrepared(key, public)
}

func (dh KEMDH) dhPrepared(key *ecdh.PrivateKey, public []byte) ([]byte, error) {
	peer, err := dh.parsePublic(public)
	if err != nil {
		return nil, &PeerDHError{Err: err}
	}
	// A validated point on these prime-order curves cannot fail ECDH
	// for peer-key reasons. Leave any remaining error unmarked.
	return key.ECDH(peer)
}

func (dh KEMDH) parsePrivate(private []byte) (*ecdh.PrivateKey, error) {
	curve, _ := dh.curves()
	key, err := curve.NewPrivateKey(private)
	if err != nil {
		return nil, fmt.Errorf("noise: invalid hybrid KEM private key: %w", err)
	}
	return key, nil
}

func (dh KEMDH) curves() (ecdh.Curve, elliptic.Curve) {
	switch dh {
	case P384:
		return ecdh.P384(), elliptic.P384()
	case P521:
		return ecdh.P521(), elliptic.P521()
	default:
		panic("noise: unsupported hybrid KEM curve")
	}
}

// DHLen returns the size of both the public key and the ECDH output in bytes.
func (dh KEMDH) DHLen() int { return dh.PrivateKeyLen() }

// PrivateKeyLen returns the size of an encoded private scalar in bytes.
func (dh KEMDH) PrivateKeyLen() int {
	switch dh {
	case P384:
		return 48
	case P521:
		return 66
	default:
		return 0
	}
}

func (dh KEMDH) compactPublic(public *ecdh.PublicKey) []byte {
	// For these NIST curves, ecdh.PublicKey.Bytes returns SEC 1's
	// uncompressed 0x04 || X || Y. Keep just the fixed-width X.
	point := public.Bytes()
	end := 1 + dh.DHLen()
	return point[1:end:end]
}

func (dh KEMDH) parsePublic(public []byte) (*ecdh.PublicKey, error) {
	n := dh.DHLen()
	if len(public) != n {
		return nil, errors.New("noise: invalid compact NIST public key length")
	}
	curve, encoding := dh.curves()
	// Recover the even-Y point using the SEC 1 decoder. Either sign of Y
	// gives the same shared X after scalar multiplication (RFC 6090, App. C).
	point := make([]byte, 1+2*n)
	point[0] = 0x02
	copy(point[1:], public)
	x, y := elliptic.UnmarshalCompressed(encoding, point[:1+n])
	if x == nil {
		return nil, errors.New("noise: invalid compact NIST public key")
	}
	// crypto/ecdh accepts the uncompressed SEC 1 encoding.
	point[0] = 0x04
	y.FillBytes(point[1+n:])
	return curve.NewPublicKey(point)
}

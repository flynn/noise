package noise

import (
	"bytes"
	"errors"
	"io"
	"slices"
)

// NewKEMCipherSuite constructs a cipher suite for KEM handshakes.
// Use the returned suite as [Config.CipherSuite] with [NewKEMHandshakeState].
func NewKEMCipherSuite(kem KEM, c CipherFunc, h HashFunc) CipherSuite {
	return newMLKEMCipherSuite(kem, c, h)
}

func newMLKEMCipherSuite(kem KEM, c CipherFunc, h HashFunc) mlkemCipherSuite {
	return mlkemCipherSuite{
		kem:        kem,
		CipherFunc: c,
		HashFunc:   h,
		name:       []byte(kem.Name() + "_" + c.CipherName() + "_" + h.HashName()),
	}
}

// NewKEMHandshakeState starts a KEM handshake with the given pattern.
// Set [Config.CipherSuite] to a KEM cipher suite, and leave [Config.Pattern]
// and [Config.Random] unset.
//
// The Noise ML-KEM patterns are only designed for use with ML-KEM and the
// security properties have not been analyzed with any other KEM.
func NewKEMHandshakeState(pattern KEMPattern, c Config) (*HandshakeState, error) {
	if _, ok := c.CipherSuite.(mlkemCipherSuite); !ok {
		return nil, errors.New("noise: NewKEMHandshakeState requires an ML-KEM cipher suite")
	}
	if c.Pattern.Name != "" || c.Pattern.InitiatorPreMessages != nil || c.Pattern.ResponderPreMessages != nil || c.Pattern.Messages != nil {
		return nil, errors.New("noise: Config.Pattern must be unset for ML-KEM handshakes")
	}
	if !allowKEMRandom(c.Random) {
		return nil, errors.New("noise: Config.Random is not supported for ML-KEM handshakes")
	}
	p, ok := mlkemPatterns[pattern]
	if !ok {
		return nil, errors.New("noise: unsupported ML-KEM handshake pattern")
	}
	p.Name = string(pattern)
	c.Pattern = p
	return newHandshakeState(c)
}

type mlkemCipherSuite struct {
	kem      KEM
	identity *mlkemStaticIdentity
	CipherFunc
	HashFunc
	name []byte
}

func (s mlkemCipherSuite) Name() []byte   { return s.name }
func (s mlkemCipherSuite) DHName() string { return s.kem.Name() }
func (s mlkemCipherSuite) DHLen() int     { return 0 }
func (s mlkemCipherSuite) GenerateKeypair(r io.Reader) (DHKey, error) {
	if r != nil {
		return DHKey{}, errors.New("noise: custom randomness is not supported for ML-KEM key generation")
	}
	return s.kem.GenerateKeypair()
}
func (s mlkemCipherSuite) DH(_, _ []byte) ([]byte, error) {
	return nil, errors.New("noise: ML-KEM cipher suites do not perform DH operations")
}

// MLKEMStaticKey is a prepared local static identity for ML-KEM handshakes.
// Create it with [KEM.PrepareStaticKey]. Its zero value is not usable.
type MLKEMStaticKey struct {
	identity *mlkemStaticIdentity
}

type mlkemStaticIdentity struct {
	kem    KEM
	public []byte
	parsed mlkemPrivateKey
}

// PrepareStaticKey imports a private key in the format accepted by
// [KEM.KeypairFromPrivate]. It expands the ML-KEM private key once for
// reuse by multiple handshakes without retaining the input buffer. For P-384
// and P-521 hybrids it also prepares the DH private key. The prepared keys
// stay in memory as long as the identity or a suite created from it is in use.
func (k KEM) PrepareStaticKey(private []byte) (*MLKEMStaticKey, error) {
	public, parsed, err := k.importKeypair(private)
	if err != nil {
		return nil, err
	}
	return &MLKEMStaticKey{&mlkemStaticIdentity{kem: k, public: public, parsed: parsed}}, nil
}

// PublicKey returns a copy of the identity's encoded public key.
func (k *MLKEMStaticKey) PublicKey() []byte {
	return bytes.Clone(k.identity.public)
}

// CipherSuite returns a suite bound to this identity. Reuse the suite across
// handshakes that require a local static key, leaving [Config.StaticKeypair]
// unset. The suite may be used concurrently if its providers support it.
func (k *MLKEMStaticKey) CipherSuite(c CipherFunc, h HashFunc) CipherSuite {
	suite := newMLKEMCipherSuite(k.identity.kem, c, h)
	suite.identity = k.identity
	return suite
}

const (
	messagePatternEKEM MessagePattern = MessagePatternPSK + 1 + iota
	messagePatternSKEM
	messagePatternR
)

const mlkemNonceLen = 16

// Parsed keys belong to one handshake and are released on completion or failure.
type mlkemHandshakeKeys struct {
	localStatic, localEphemeral mlkemPrivateKey
	peerStatic, peerEphemeral   mlkemPublicKey
}

func (s *HandshakeState) prepareMLKEMKeys(pattern HandshakePattern, identity *mlkemStaticIdentity) error {
	s.kemKeys = new(mlkemHandshakeKeys)
	if len(s.re) != 0 || len(s.e.Private) != 0 || len(s.e.Public) != 0 {
		return errors.New("noise: ML-KEM patterns do not use ephemeral pre-messages")
	}
	s.e = DHKey{} // Do not retain backing arrays from empty config slices.
	localPre, peerPre := pattern.InitiatorPreMessages, pattern.ResponderPreMessages
	firstLocal := 0
	if !s.initiator {
		localPre, peerPre = peerPre, localPre
		firstLocal = 1
	}
	localStatic := slices.Contains(localPre, MessagePatternS)
	for i := firstLocal; !localStatic && i < len(s.messagePatterns); i += 2 {
		localStatic = slices.Contains(s.messagePatterns[i], MessagePatternS)
	}
	if identity != nil {
		if len(s.s.Private) != 0 || len(s.s.Public) != 0 {
			return errors.New("noise: StaticKeypair cannot be set with a prepared ML-KEM identity")
		}
		if !localStatic {
			return errors.New("noise: ML-KEM pattern does not use a local static key")
		}
		s.s.Public, s.kemKeys.localStatic = identity.public, identity.parsed
	} else if localStatic {
		public, parsed, err := s.kem.importKeypair(s.s.Private)
		if err != nil || !bytes.Equal(public, s.s.Public) {
			return errors.New("noise: invalid ML-KEM static keypair")
		}
		s.s.Public, s.kemKeys.localStatic = public, parsed
	}
	s.s.Private = nil // Only the parsed private key is needed for decapsulation.
	if slices.Contains(peerPre, MessagePatternS) {
		// Keep the stored encoding consistent with the parsed key even
		// if the caller reuses the config's peer static buffer.
		s.rs = bytes.Clone(s.rs)
		var err error
		s.kemKeys.peerStatic, err = s.kem.parsePublicKey(s.rs)
		return err
	}
	if len(s.rs) != 0 {
		return errors.New("noise: unexpected ML-KEM peer static pre-message")
	}
	return nil
}

func (s *HandshakeState) writeMLKEMToken(out []byte, token MessagePattern) ([]byte, error) {
	switch token {
	case MessagePatternE:
		public, private, err := s.kem.generateKeypair(s.rng)
		if err != nil {
			return nil, err
		}
		if len(public) != s.publicKeyLen {
			return nil, errors.New("noise: generated ephemeral public key has an unexpected length")
		}
		s.kemKeys.localEphemeral = private
		out = append(out, public...)
		s.mixEphemeral(&s.ss, public)
		return out, nil
	case messagePatternR:
		var nonce [mlkemNonceLen]byte
		if _, err := io.ReadFull(s.rng, nonce[:]); err != nil {
			return nil, err
		}
		s.ss.MixHash(nonce[:])
		s.ss.MixKey(nonce[:])
		return append(out, nonce[:]...), nil
	case messagePatternEKEM:
		return s.writeKEMCiphertext(out, s.kemKeys.peerEphemeral, false)
	case messagePatternSKEM:
		return s.writeKEMCiphertext(out, s.kemKeys.peerStatic, true)
	default:
		return nil, errors.New("noise: invalid ML-KEM token")
	}
}

func (s *HandshakeState) writeKEMCiphertext(out []byte, peer mlkemPublicKey, encryptAndHash bool) ([]byte, error) {
	secret, ciphertext, err := s.kem.encapsulateParsed(s.rng, peer)
	if err != nil {
		return nil, err
	}
	if encryptAndHash {
		out, err = s.ss.EncryptAndHash(out, ciphertext)
		if err != nil {
			return nil, err
		}
	} else {
		out = append(out, ciphertext...)
		s.ss.MixHash(ciphertext)
	}
	s.ss.MixKey(secret)
	return out, nil
}

func (r *handshakeRead) readMLKEMToken(field []byte, token MessagePattern) error {
	s := r.hs
	switch token {
	case messagePatternR:
		r.ss.MixHash(field)
		r.ss.MixKey(field)
		return nil
	case messagePatternEKEM:
		r.ss.MixHash(field)
		return r.decapsulateAndMixKey(s.kemKeys.localEphemeral, field)
	case messagePatternSKEM:
		ciphertext, err := r.decrypt(field)
		if err != nil {
			return err
		}
		return r.decapsulateAndMixKey(s.kemKeys.localStatic, ciphertext)
	default:
		return errors.New("noise: invalid ML-KEM token")
	}
}

func (r *handshakeRead) decapsulateAndMixKey(key mlkemPrivateKey, ciphertext []byte) error {
	secret, err := r.hs.kem.decapsulateParsed(key, ciphertext)
	if err != nil {
		return classifyPeerDHError(err)
	}
	r.ss.MixKey(secret)
	return nil
}

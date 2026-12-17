// Package noise implements the Noise Protocol Framework.
//
// Noise is a low-level framework for building crypto protocols. Noise protocols
// support mutual and optional authentication, identity hiding, forward secrecy,
// zero round-trip encryption, and other advanced features. For more details,
// visit https://noiseprotocol.org.
//
// Use [NewKEMHandshakeState] with [NewKEMCipherSuite]. The example below
// uses [KEMPatternNK] with [MLKEM768].
//
// Classical handshakes are not recommended. [NewHandshakeState] is available
// for compatibility with existing classical Noise protocols.
package noise

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
)

// A CipherState provides symmetric encryption and decryption after a successful
// handshake.
type CipherState struct {
	cs CipherSuite
	c  Cipher
	k  [32]byte
	n  uint64

	invalid bool
}

// MaxNonce is the maximum value of n that is allowed. ErrMaxNonce is returned
// by Encrypt and Decrypt after this has been reached. 2^64-1 is reserved for rekeys.
const MaxNonce = uint64(math.MaxUint64) - 1

var ErrMaxNonce = errors.New("noise: cipherstate has reached maximum n, a new handshake must be performed")
var ErrCipherSuiteCopied = errors.New("noise: CipherSuite has been copied, state is invalid")

// UnsafeNewCipherState reconstructs a CipherState from exported components.
// It is important that, when resuming from an exported state, care is taken
// to synchronize the nonce state and not allow rollbacks.
func UnsafeNewCipherState(cs CipherSuite, k [32]byte, n uint64) *CipherState {
	return &CipherState{
		cs: cs,
		c:  cs.Cipher(k),
		k:  k,
		n:  n,
	}
}

// Encrypt encrypts the plaintext and then appends the ciphertext and an
// authentication tag across the ciphertext and optional authenticated data to
// out. This method automatically increments the nonce after every call, so
// messages must be decrypted in the same order. ErrMaxNonce is returned after
// the maximum nonce of 2^64-2 is reached.
func (s *CipherState) Encrypt(out, ad, plaintext []byte) ([]byte, error) {
	if s.invalid {
		return nil, ErrCipherSuiteCopied
	}
	if s.n > MaxNonce {
		return nil, ErrMaxNonce
	}
	out = s.c.Encrypt(out, s.n, ad, plaintext)
	s.n++
	return out, nil
}

// Decrypt checks the authenticity of the ciphertext and authenticated data and
// then decrypts and appends the plaintext to out. This method automatically
// increments the nonce after every call, messages must be provided in the same
// order that they were encrypted with no missing messages. ErrMaxNonce is
// returned after the maximum nonce of 2^64-2 is reached.
func (s *CipherState) Decrypt(out, ad, ciphertext []byte) ([]byte, error) {
	if s.invalid {
		return nil, ErrCipherSuiteCopied
	}
	if s.n > MaxNonce {
		return nil, ErrMaxNonce
	}
	out, err := s.c.Decrypt(out, s.n, ad, ciphertext)
	if err != nil {
		return nil, err
	}
	s.n++
	return out, nil
}

// Cipher returns the low-level symmetric encryption primitive. It should only
// be used if nonces need to be managed manually, for example with a network
// protocol that can deliver out-of-order messages. This is dangerous, users
// must ensure that they are incrementing a nonce after every encrypt operation.
// After calling this method, it is an error to call Encrypt/Decrypt on the
// CipherState.
func (s *CipherState) Cipher() Cipher {
	s.invalid = true
	return s.c
}

// Nonce returns the current value of n. This can be used to determine if a
// new handshake should be performed due to approaching MaxNonce.
func (s *CipherState) Nonce() uint64 {
	return s.n
}

// SetNonce sets the current value of n.
func (s *CipherState) SetNonce(n uint64) {
	s.n = n
}

// UnsafeKey returns the current value of k. This exports the current key for the
// CipherState. Intended to be used alongside UnsafeNewCipherState to resume a
// CipherState at a later point.
func (s *CipherState) UnsafeKey() [32]byte {
	return s.k
}

func (s *CipherState) Rekey() {
	var zeros [32]byte
	var out []byte
	out = s.c.Encrypt(out, math.MaxUint64, []byte{}, zeros[:])
	copy(s.k[:], out[:32])
	s.c = s.cs.Cipher(s.k)
}

type symmetricState struct {
	CipherState
	hasK    bool
	ck      []byte
	h       []byte
	keyTemp []byte // hash-sized HKDF output; cleared after installing the key
}

func (s *symmetricState) InitializeSymmetric(handshakeName []byte) (readScratch []byte) {
	h := s.cs.Hash()
	n := h.Size()
	// Reserve live and candidate transcript buffers and a shared HKDF
	// output buffer in one allocation. Cap each slice at its region's
	// end so appends such as Hash.Sum cannot spill into the next region.
	//
	// 0         n         2*n       3*n       4*n       5*n
	// | live h  | live ck | read h  | read ck | keyTemp |
	//                     |<-- readScratch -->|
	buf := make([]byte, 5*n)
	s.h, s.ck = buf[:n:n], buf[n:2*n:2*n]
	s.keyTemp = buf[4*n:]
	if len(handshakeName) <= n {
		copy(s.h, handshakeName)
	} else {
		h.Write(handshakeName)
		s.h = h.Sum(s.h[:0])
	}
	copy(s.ck, s.h)
	return buf[2*n : 4*n : 4*n]
}

func (s *symmetricState) MixKey(dhOutput []byte) {
	s.n = 0
	s.hasK = true
	var hk []byte
	s.ck, hk, _ = hkdf(s.cs.Hash, 2, s.ck[:0], s.keyTemp[:0], nil, s.ck, dhOutput)
	copy(s.k[:], hk)
	clear(s.keyTemp)
	s.c = s.cs.Cipher(s.k)
}

func (s *symmetricState) MixHash(data []byte) {
	h := s.cs.Hash()
	h.Write(s.h)
	h.Write(data)
	s.h = h.Sum(s.h[:0])
}

func (s *symmetricState) MixKeyAndHash(data []byte) {
	var hk []byte
	var temp []byte
	s.ck, temp, hk = hkdf(s.cs.Hash, 3, s.ck[:0], temp, s.keyTemp[:0], s.ck, data)
	s.MixHash(temp)
	copy(s.k[:], hk)
	clear(s.keyTemp)
	s.c = s.cs.Cipher(s.k)
	s.n = 0
	s.hasK = true
}

func (s *symmetricState) EncryptAndHash(out, plaintext []byte) ([]byte, error) {
	if !s.hasK {
		s.MixHash(plaintext)
		return append(out, plaintext...), nil
	}
	ciphertext, err := s.Encrypt(out, s.h, plaintext)
	if err != nil {
		return nil, err
	}
	s.MixHash(ciphertext[len(out):])
	return ciphertext, nil
}

func (s *symmetricState) Split() (*CipherState, *CipherState) {
	s1, s2 := &CipherState{cs: s.cs}, &CipherState{cs: s.cs}
	hk1, hk2, _ := hkdf(s.cs.Hash, 2, s1.k[:0], s2.k[:0], nil, s.ck, nil)
	copy(s1.k[:], hk1)
	copy(s2.k[:], hk2)
	s1.c = s.cs.Cipher(s1.k)
	s2.c = s.cs.Cipher(s2.k)
	return s1, s2
}

// A MessagePattern is a single message or operation used in a Noise handshake.
type MessagePattern int

// A HandshakePattern is a list of messages and operations that are used to
// perform a specific Noise handshake.
type HandshakePattern struct {
	Name                 string
	InitiatorPreMessages []MessagePattern
	ResponderPreMessages []MessagePattern
	Messages             [][]MessagePattern
}

const (
	MessagePatternS MessagePattern = iota
	MessagePatternE
	MessagePatternDHEE
	MessagePatternDHES
	MessagePatternDHSE
	MessagePatternDHSS
	MessagePatternPSK
)

// MaxMsgLen is the maximum number of bytes that can be sent in a single Noise
// message.
const MaxMsgLen = 65535

// A HandshakeState tracks the state of a Noise handshake. It may be discarded
// after the handshake is complete.
type HandshakeState struct {
	ss                symmetricState
	readScratch       []byte // isolated transcript buffers, reused across reads
	kem               *KEM
	kemKeys           *mlkemHandshakeKeys
	dhKeys            handshakeDHKeys
	publicKeyLen      int
	s                 DHKey  // local static keypair
	e                 DHKey  // local ephemeral keypair
	rs                []byte // remote party's static public key
	re                []byte // remote party's ephemeral public key
	fallbackEphemeral []byte // untrusted key exposed only by PeerEphemeral
	psk               []byte // preshared key, maybe zero length
	willPsk           bool   // indicates if preshared key will be used (even if not yet set)
	messagePatterns   [][]MessagePattern
	failed            bool
	initiator         bool
	msgIdx            int
	rng               io.Reader
}

// A Config provides the details necessary to process a Noise handshake. It is
// never modified by this package, and can be reused.
type Config struct {
	// CipherSuite is the set of cryptographic primitives that will be used.
	CipherSuite CipherSuite

	// Random is passed to the DH provider for classical ephemeral key generation.
	// DH25519 reads from it directly; other providers may ignore it.
	//
	// Deprecated: Leave Random nil to use the standard cryptographic random
	// source. NewKEMHandshakeState rejects a custom randomness source.
	Random io.Reader

	// Pattern selects the classical pattern. Leave it unset when calling
	// NewKEMHandshakeState, which takes a separate pattern argument.
	Pattern HandshakePattern

	// Initiator must be true if the first message in the handshake will be sent
	// by this peer.
	Initiator bool

	// Prologue is an optional message that has already be communicated and must
	// be identical on both sides for the handshake to succeed.
	Prologue []byte

	// PresharedKey is the optional preshared key for the handshake.
	PresharedKey []byte

	// PresharedKeyPlacement specifies the placement position of the PSK token
	// when PresharedKey is specified
	PresharedKeyPlacement int

	// StaticKeypair is this peer's static keypair, required if part of the
	// handshake. Do not modify the key bytes while the handshake is in use.
	// For a KEM handshake, use a keypair from [KEM.GenerateKeypair].
	StaticKeypair DHKey

	// EphemeralKeypair is this peer's ephemeral keypair that was provided as
	// a pre-message in the handshake. Do not modify the key bytes while
	// the handshake is in use.
	EphemeralKeypair DHKey

	// PeerStatic is the static public key of the remote peer that was provided
	// as a pre-message in the handshake.
	PeerStatic []byte

	// PeerEphemeral is the ephemeral public key of the remote peer that was
	// provided as a pre-message in the handshake.
	PeerEphemeral []byte
}

// NewHandshakeState starts a classical Noise handshake. You should use
// [NewKEMHandshakeState] instead for post-quantum security.
func NewHandshakeState(c Config) (*HandshakeState, error) {
	if _, ok := c.CipherSuite.(mlkemCipherSuite); ok {
		return nil, errors.New("noise: use NewKEMHandshakeState with an ML-KEM cipher suite")
	}
	if err := validateClassicalPattern(c.Pattern); err != nil {
		return nil, err
	}
	return newHandshakeState(c)
}

// validateClassicalPattern checks caller-supplied tokens before the library
// applies any PSK modifier. Pre-messages may contain only e and s.
func validateClassicalPattern(p HandshakePattern) error {
	for _, pre := range [][]MessagePattern{p.InitiatorPreMessages, p.ResponderPreMessages} {
		for _, m := range pre {
			if m != MessagePatternE && m != MessagePatternS {
				return fmt.Errorf("noise: invalid pre-message token %d", m)
			}
		}
	}
	for _, flight := range p.Messages {
		for _, m := range flight {
			if m == MessagePatternPSK {
				return errors.New("noise: configure PSK tokens with PresharedKeyPlacement")
			}
			if m < MessagePatternS || m > MessagePatternDHSS {
				return fmt.Errorf("noise: invalid message token %d", m)
			}
		}
	}
	return nil
}

func newHandshakeState(c Config) (*HandshakeState, error) {
	if len(c.StaticKeypair.Public) > MaxMsgLen {
		return nil, errors.New("noise: static public key is longer than the maximum message length")
	}
	hs := &HandshakeState{
		s:               c.StaticKeypair,
		e:               c.EphemeralKeypair,
		rs:              c.PeerStatic,
		messagePatterns: c.Pattern.Messages,
		initiator:       c.Initiator,
		rng:             c.Random,
	}
	var identity *mlkemStaticIdentity
	switch cs := c.CipherSuite.(type) {
	case mlkemCipherSuite:
		identity = cs.identity
		if identity != nil {
			// Split copies the suite into the transport states, which do not
			// need the static identity.
			cs.identity = nil
			c.CipherSuite = cs
		}
		hs.kem = &cs.kem
		if n := cs.kem.ciphertextLen(); n <= 0 || n > MaxMsgLen {
			return nil, errors.New("noise: invalid ML-KEM ciphertext length for handshake cipher suite")
		}
		hs.publicKeyLen = cs.kem.publicKeyLen()
	default:
		hs.publicKeyLen = cs.DHLen()
	}
	if hs.publicKeyLen <= 0 || hs.publicKeyLen > MaxMsgLen {
		return nil, errors.New("noise: invalid public key length for handshake cipher suite")
	}
	if hs.rng == nil {
		hs.rng = rand.Reader
	}
	if len(c.PeerEphemeral) > 0 {
		hs.re = make([]byte, len(c.PeerEphemeral))
		copy(hs.re, c.PeerEphemeral)
	}
	hs.ss.cs = c.CipherSuite

	pskModifier := ""
	if c.PresharedKeyPlacement < 0 || c.PresharedKeyPlacement > len(hs.messagePatterns) {
		return nil, errors.New("noise: invalid PSK placement")
	}
	if c.PresharedKeyPlacement == 1 && len(c.PresharedKey) == 0 {
		return nil, ErrMissingPSK
	}
	if len(c.PresharedKey) > 0 || c.PresharedKeyPlacement != 0 {
		if len(hs.messagePatterns) == 0 {
			return nil, errors.New("noise: invalid PSK placement")
		}
		hs.willPsk = true
		if len(c.PresharedKey) > 0 {
			if err := hs.SetPresharedKey(c.PresharedKey); err != nil {
				return nil, err
			}
		}

		pskModifier = fmt.Sprintf("psk%d", c.PresharedKeyPlacement)
		hs.messagePatterns = append([][]MessagePattern(nil), hs.messagePatterns...)
		pskTokens := []MessagePattern{MessagePatternPSK}
		if hs.kem != nil {
			pskTokens = append(pskTokens, messagePatternR)
		}
		if c.PresharedKeyPlacement == 0 {
			hs.messagePatterns[0] = append(pskTokens, hs.messagePatterns[0]...)
		} else {
			i := c.PresharedKeyPlacement - 1
			hs.messagePatterns[i] = append(append([]MessagePattern(nil), hs.messagePatterns[i]...), pskTokens...)
		}
	}

	name := c.Pattern.Name + pskModifier
	if hs.kem != nil {
		name = mlkemPatternName(c.Pattern.Name, pskModifier)
		if err := hs.prepareMLKEMKeys(c.Pattern, identity); err != nil {
			return nil, err
		}
	}
	hs.readScratch = hs.ss.InitializeSymmetric([]byte("Noise_" + name + "_" + string(hs.ss.cs.Name())))
	hs.ss.MixHash(c.Prologue)
	for _, m := range c.Pattern.InitiatorPreMessages {
		switch {
		case c.Initiator && m == MessagePatternS:
			hs.ss.MixHash(hs.s.Public)
		case c.Initiator && m == MessagePatternE:
			hs.ss.MixHash(hs.e.Public)
		case !c.Initiator && m == MessagePatternS:
			hs.ss.MixHash(hs.rs)
		case !c.Initiator && m == MessagePatternE:
			hs.ss.MixHash(hs.re)
		}
	}
	for _, m := range c.Pattern.ResponderPreMessages {
		switch {
		case !c.Initiator && m == MessagePatternS:
			hs.ss.MixHash(hs.s.Public)
		case !c.Initiator && m == MessagePatternE:
			hs.ss.MixHash(hs.e.Public)
		case c.Initiator && m == MessagePatternS:
			hs.ss.MixHash(hs.rs)
		case c.Initiator && m == MessagePatternE:
			hs.ss.MixHash(hs.re)
		}
	}
	return hs, nil
}

// WriteMessage appends a handshake message to out. The message will include the
// optional payload if provided. If the call completes the handshake, the first
// [CipherState] carries initiator-to-responder traffic and the second carries
// responder-to-initiator traffic, regardless of which peer calls this method.
// It is an error to call this method out of sync with the handshake
// pattern. A failure during message processing makes the handshake unusable;
// an oversized payload, out-of-turn call, or missing PSK does not.
func (s *HandshakeState) WriteMessage(out, payload []byte) ([]byte, *CipherState, *CipherState, error) {
	if s.failed {
		return nil, nil, nil, ErrHandshakeFailed
	}
	if !s.isWriteTurn() {
		return nil, nil, nil, errors.New("noise: unexpected call to WriteMessage should be ReadMessage")
	}
	if s.msgIdx >= len(s.messagePatterns) {
		return nil, nil, nil, errors.New("noise: no handshake messages left")
	}
	if len(payload) > MaxMsgLen {
		return nil, nil, nil, ErrMessageTooLong
	}
	msgLen := s.messageLen(len(payload))
	if msgLen > MaxMsgLen {
		return nil, nil, nil, ErrMessageTooLong
	}

	if s.missingPSK() {
		return nil, nil, nil, ErrMissingPSK
	}

	out = slices.Grow(out, msgLen)
	out, err := s.writeMessage(out, payload)
	if err != nil {
		s.failed = true
		s.kemKeys = nil
		s.dhKeys = handshakeDHKeys{}
		return nil, nil, nil, err
	}
	cs1, cs2 := s.advance()
	return out, cs1, cs2, nil
}

func (s *HandshakeState) isWriteTurn() bool {
	// The initiator sends the first message, then turns alternate.
	return s.initiator == (s.msgIdx%2 == 0)
}

// advance is called only after a message has been successfully sent or read.
func (s *HandshakeState) advance() (*CipherState, *CipherState) {
	s.msgIdx++
	if s.msgIdx < len(s.messagePatterns) {
		return nil, nil
	}
	s.kemKeys = nil
	s.dhKeys = handshakeDHKeys{}
	return s.ss.Split()
}

func (s *HandshakeState) writeMessage(out, payload []byte) ([]byte, error) {
	var err error
	for _, token := range s.messagePatterns[s.msgIdx] {
		out, err = s.writeToken(out, token)
		if err != nil {
			return nil, err
		}
	}
	return s.ss.EncryptAndHash(out, payload)
}

func (s *HandshakeState) writeToken(out []byte, token MessagePattern) ([]byte, error) {
	switch token {
	case messagePatternEKEM, messagePatternSKEM, messagePatternR:
		return s.writeMLKEMToken(out, token)
	case MessagePatternE:
		if s.kem != nil {
			return s.writeMLKEMToken(out, token)
		}
		e, dhKey, err := generateHandshakeDH(s.ss.cs, s.rng)
		if err != nil {
			return nil, err
		}
		if len(e.Public) != s.publicKeyLen {
			return nil, errors.New("noise: generated ephemeral public key has an unexpected length")
		}
		s.e = e
		s.dhKeys.ephemeral = dhKey
		out = append(out, e.Public...)
		s.mixEphemeral(&s.ss, e.Public)
		return out, nil
	case MessagePatternS:
		if len(s.s.Public) == 0 {
			return nil, errors.New("noise: invalid state, s.Public is nil")
		}
		if len(s.s.Public) != s.publicKeyLen {
			return nil, errors.New("noise: static public key has an unexpected length")
		}
		return s.ss.EncryptAndHash(out, s.s.Public)
	case MessagePatternDHEE, MessagePatternDHES, MessagePatternDHSE, MessagePatternDHSS:
		return out, s.mixDH(&s.ss, token, s.rs, s.re, &s.dhKeys)
	case MessagePatternPSK:
		s.ss.MixKeyAndHash(s.psk)
	}
	return out, nil
}

// ErrShortMessage is returned when a handshake message is shorter than the
// minimum wire length for the next message. The handshake state is unchanged.
// It matches ErrHandshakeMessageRejected when tested with errors.Is.
var ErrShortMessage error = &shortMessageError{}

type shortMessageError struct{}

func (*shortMessageError) Error() string { return "noise: message is too short" }

func (*shortMessageError) Is(target error) bool {
	return target == ErrHandshakeMessageRejected
}

// ErrMessageTooLong is returned by WriteMessage if the handshake message,
// including keys and authentication tags, would be longer than MaxMsgLen, and
// by ReadMessage if the received message is longer than MaxMsgLen. The
// handshake state is unchanged, so WriteMessage can be repeated with a
// smaller payload.
var ErrMessageTooLong = errors.New("noise: message is too long")

// ErrHandshakeFailed is returned on subsequent reads and writes after a
// handshake write failed during processing.
var ErrHandshakeFailed = errors.New("noise: handshake has failed")

// ErrHandshakeMessageRejected indicates a candidate message was too short or
// failed a key agreement, peer key validation, or decryption check. The
// handshake and output buffer are unchanged.
var ErrHandshakeMessageRejected = errors.New("noise: handshake message rejected")

func classifyPeerDHError(err error) error {
	var peerErr *PeerDHError
	if errors.As(err, &peerErr) {
		return rejectHandshakeMessage(err)
	}
	return err
}

func rejectHandshakeMessage(err error) error {
	return fmt.Errorf("%w: %w", ErrHandshakeMessageRejected, err)
}

// Only classical PSK patterns mix ephemeral public keys into the cipher key.
func (s *HandshakeState) shouldMixEphemeralIntoKey() bool {
	return s.willPsk && s.kem == nil
}

func (s *HandshakeState) mixEphemeral(ss *symmetricState, public []byte) {
	ss.MixHash(public)
	if s.shouldMixEphemeralIntoKey() {
		ss.MixKey(public)
	}
}

var errMissingDHKey = errors.New("noise: missing DH key")

func (s *HandshakeState) mixDH(ss *symmetricState, token MessagePattern, peerStatic, peerEphemeral []byte, keys *handshakeDHKeys) error {
	// The token names order the initiator's key before the responder's.
	if !s.initiator {
		switch token {
		case MessagePatternDHES:
			token = MessagePatternDHSE
		case MessagePatternDHSE:
			token = MessagePatternDHES
		}
	}
	var private, public []byte
	cached := &keys.ephemeral
	switch token {
	case MessagePatternDHEE:
		private, public = s.e.Private, peerEphemeral
	case MessagePatternDHES:
		private, public = s.e.Private, peerStatic
	case MessagePatternDHSE:
		cached = &keys.static
		private, public = s.s.Private, peerEphemeral
	case MessagePatternDHSS:
		cached = &keys.static
		private, public = s.s.Private, peerStatic
	default:
		return errors.New("noise: invalid DH token")
	}
	if len(private) == 0 || len(public) == 0 {
		return errMissingDHKey
	}
	secret, err := handshakeDH(ss.cs, cached, private, public)
	if err != nil {
		return err
	}
	ss.MixKey(secret)
	return nil
}

const handshakeTagLen = 16

// tokenWireLen uses the cipher key state before the token is processed.
// For s, writes use the configured key's actual length and reads use the
// suite's declared public key length.
func (s *HandshakeState) tokenWireLen(token MessagePattern, staticLen int, hasK bool) int {
	switch token {
	case MessagePatternE:
		return s.publicKeyLen
	case MessagePatternS:
		if hasK {
			return staticLen + handshakeTagLen
		}
		return staticLen
	case messagePatternEKEM:
		return s.kem.ciphertextLen()
	case messagePatternSKEM:
		n := s.kem.ciphertextLen()
		if hasK {
			n += handshakeTagLen
		}
		return n
	case messagePatternR:
		return mlkemNonceLen
	default:
		return 0
	}
}

// messageLen returns the wire length of the next outgoing handshake message.
func (s *HandshakeState) messageLen(payloadLen int) int {
	return s.messageOverhead(len(s.s.Public)) + payloadLen
}

// messageOverhead is the wire length of the next message with an empty payload.
// staticLen is the actual local key length for writes and the suite length for reads.
// For example, the first classical IK message has this layout:
//
//	Tokens:  e               es    s                   ss    payload
//	Wire:   [ephemeral key]       [encrypted s | tag]       [encrypted payload | tag]
//
// es and ss take no wire space but set the cipher key for the next field.
func (s *HandshakeState) messageOverhead(staticLen int) int {
	n, hasK := 0, s.ss.hasK
	for _, t := range s.messagePatterns[s.msgIdx] {
		n += s.tokenWireLen(t, staticLen, hasK)
		switch t {
		case MessagePatternE:
			hasK = hasK || s.shouldMixEphemeralIntoKey()
		case messagePatternEKEM, messagePatternSKEM, messagePatternR,
			MessagePatternDHEE, MessagePatternDHES, MessagePatternDHSE, MessagePatternDHSS, MessagePatternPSK:
			hasK = true
		}
	}
	if hasK {
		n += handshakeTagLen
	}
	return n
}

// ErrMissingPSK is returned by ReadMessage or WriteMessage when the current
// message requires a preshared key that has not been set. The handshake and
// output buffer are unchanged. Retry after calling SetPresharedKey.
var ErrMissingPSK = errors.New("noise: psk message requires a preshared key, but none is set")

func (s *HandshakeState) missingPSK() bool {
	return len(s.psk) == 0 && slices.Contains(s.messagePatterns[s.msgIdx], MessagePatternPSK)
}

// SetPresharedKey sets the 32-byte key before processing a message that uses it.
func (s *HandshakeState) SetPresharedKey(psk []byte) error {
	if len(psk) != 32 {
		return errors.New("noise: specification mandates 256-bit preshared keys")
	}
	s.psk = make([]byte, 32)
	copy(s.psk, psk)
	return nil
}

// ReadMessage processes a received handshake message and appends the payload,
// if any, to out. If the call completes the handshake, the first [CipherState]
// carries initiator-to-responder traffic and the second carries
// responder-to-initiator traffic, as with [HandshakeState.WriteMessage].
// It is an error to call this method out of sync with the handshake pattern.
// On error the handshake's cryptographic state and out are unchanged. See
// [HandshakeState.PeerEphemeral] for the fallback exception. A datagram
// protocol may discard a message rejected with ErrHandshakeMessageRejected
// and try another complete message for the same step. A protocol following
// Noise's abort rule must instead discard the handshake on key agreement or
// decryption errors.
func (s *HandshakeState) ReadMessage(out, message []byte) ([]byte, *CipherState, *CipherState, error) {
	s.fallbackEphemeral = nil
	if s.failed {
		return nil, nil, nil, ErrHandshakeFailed
	}
	if s.isWriteTurn() {
		return nil, nil, nil, errors.New("noise: unexpected call to ReadMessage should be WriteMessage")
	}
	if s.msgIdx >= len(s.messagePatterns) {
		return nil, nil, nil, errors.New("noise: no handshake messages left")
	}

	if len(message) > MaxMsgLen {
		return nil, nil, nil, ErrMessageTooLong
	}
	if len(message) < s.messageOverhead(s.publicKeyLen) {
		return nil, nil, nil, ErrShortMessage
	}

	if s.missingPSK() {
		return nil, nil, nil, ErrMissingPSK
	}

	r := s.beginRead()
	defer clear(s.readScratch)
	payload, err := r.readMessage(message)
	if err != nil {
		// Only retain an ephemeral from the start of a responder's first
		// flight, and only when es succeeded before decryption failed.
		if s.kem == nil && s.msgIdx == 0 && !s.initiator && r.mixedES && r.decryptFailed {
			s.fallbackEphemeral = bytes.Clone(r.re)
		}
		return nil, nil, nil, err
	}

	// Only write to out after a successful read. Commit first so it can copy
	// the peer ephemeral from message before an overlapping out overwrites it.
	r.commit()
	// With nil out, copy an unencrypted payload so the caller can reuse
	// message. Decrypted plaintext already has its own buffer and can be
	// returned directly. With non-nil out, append either kind of payload.
	if out != nil || !s.ss.hasK {
		payload = append(out, payload...)
	}
	cs1, cs2 := s.advance()
	return payload, cs1, cs2, nil
}

// handshakeRead owns the mutable state of a candidate read. It borrows
// configuration and previously established keys from the live handshake.
type handshakeRead struct {
	hs                        *HandshakeState
	ss                        symmetricState
	rs, re                    []byte
	readStatic, readEphemeral bool
	leadingEphemeral          bool
	mixedES, decryptFailed    bool
	peerStatic, peerEphemeral mlkemPublicKey
	dhKeys                    handshakeDHKeys
}

func (s *HandshakeState) beginRead() handshakeRead {
	// Copy the cache slots, not the immutable prepared keys they point to.
	r := handshakeRead{hs: s, ss: s.ss, rs: s.rs, re: s.re, dhKeys: s.dhKeys}
	// Redirect h and ck to scratch before processing any tokens. keyTemp
	// can stay shared: key derivation uses and clears it before returning.
	n := len(s.ss.h)
	r.ss.h, r.ss.ck = s.readScratch[:n:n], s.readScratch[n:]
	copy(r.ss.h, s.ss.h)
	copy(r.ss.ck, s.ss.ck)
	return r
}

func (r *handshakeRead) commit() {
	s := r.hs
	if r.readEphemeral {
		s.re = bytes.Clone(r.re)
		if s.kemKeys != nil {
			s.kemKeys.peerEphemeral = r.peerEphemeral
		}
	}
	if r.readStatic {
		s.rs = r.rs
		if s.kemKeys != nil {
			s.kemKeys.peerStatic = r.peerStatic
		}
	}
	// Copy the contents rather than adopting the scratch slices: ReadMessage
	// clears them on return and reuses them on the next read.
	copy(s.ss.h, r.ss.h)
	copy(s.ss.ck, r.ss.ck)
	s.ss.CipherState, s.ss.hasK = r.ss.CipherState, r.ss.hasK
	s.dhKeys = r.dhKeys
}

func (r *handshakeRead) readMessage(message []byte) ([]byte, error) {
	initialLen := len(message)
	for _, token := range r.hs.messagePatterns[r.hs.msgIdx] {
		rest, err := r.readToken(message, token)
		if err != nil {
			return nil, err
		}
		if token == MessagePatternE {
			// Tokens such as psk can precede e without consuming wire bytes.
			r.leadingEphemeral = len(message) == initialLen
			r.mixedES = false
		}
		message = rest
	}
	return r.decrypt(message)
}

func (r *handshakeRead) readToken(message []byte, token MessagePattern) ([]byte, error) {
	s := r.hs
	n := s.tokenWireLen(token, s.publicKeyLen, r.ss.hasK)
	if len(message) < n {
		return nil, ErrShortMessage
	}
	// Cap field at its wire length so appending to it cannot overwrite rest.
	field, rest := message[:n:n], message[n:]
	switch token {
	case messagePatternEKEM, messagePatternSKEM, messagePatternR:
		return rest, r.readMLKEMToken(field, token)
	case MessagePatternE:
		if s.kem != nil {
			parsed, err := s.kem.parsePublicKey(field)
			if err != nil {
				return nil, rejectHandshakeMessage(err)
			}
			r.peerEphemeral = parsed
		}
		r.re, r.readEphemeral = field, true
		s.mixEphemeral(&r.ss, field)
	case MessagePatternS:
		return rest, r.readStaticKey(field)
	case MessagePatternDHEE, MessagePatternDHES, MessagePatternDHSE, MessagePatternDHSS:
		if err := s.mixDH(&r.ss, token, r.rs, r.re, &r.dhKeys); err != nil {
			return nil, classifyPeerDHError(err)
		}
		if token == MessagePatternDHES {
			r.mixedES = r.leadingEphemeral
		}
	case MessagePatternPSK:
		r.ss.MixKeyAndHash(s.psk)
	}
	return rest, nil
}

func (r *handshakeRead) readStaticKey(field []byte) error {
	if len(r.rs) > 0 {
		return errors.New("noise: invalid state, rs is not nil")
	}
	key, err := r.decrypt(field)
	if err != nil {
		return err
	}
	if r.hs.kem != nil {
		r.peerStatic, err = r.hs.kem.parsePublicKey(key)
		if err != nil {
			return rejectHandshakeMessage(err)
		}
	}
	// An unencrypted key still points into message. A decrypted key
	// already has its own buffer and can be retained without copying.
	if !r.ss.hasK {
		key = bytes.Clone(key)
	}
	r.rs, r.readStatic = key, true
	return nil
}

func (r *handshakeRead) decrypt(message []byte) ([]byte, error) {
	if !r.ss.hasK {
		r.ss.MixHash(message)
		return message, nil
	}
	// An AEAD may write to its destination even when authentication fails.
	// Use a private destination so a rejected read leaves out unchanged,
	// including the bytes in its spare capacity.
	payload, err := r.ss.Decrypt(nil, r.ss.h, message)
	if err != nil {
		if _, builtin := r.ss.c.(aeadCipher); builtin && err != ErrMaxNonce && err != ErrCipherSuiteCopied {
			err = rejectHandshakeMessage(err)
		}
		r.decryptFailed = errors.Is(err, ErrHandshakeMessageRejected)
		return nil, err
	}
	r.ss.MixHash(message)
	return payload, nil
}

// ChannelBinding provides a value that uniquely identifies the session and can
// be used as a channel binding. It is an error to call this method before the
// handshake is complete.
func (s *HandshakeState) ChannelBinding() []byte {
	return s.ss.h
}

// PeerStatic returns the static key provided by the remote peer during
// a handshake. It returns nil if the handshake has failed. It is an error
// to call this method before a handshake message containing a static key
// has been read.
func (s *HandshakeState) PeerStatic() []byte {
	if s.failed {
		return nil
	}
	return s.rs
}

// MessageIndex returns the current handshake message id
func (s *HandshakeState) MessageIndex() int {
	return s.msgIdx
}

// MessageOverhead returns the wire length in bytes of the next handshake
// message excluding its payload, or 0 once the handshake is complete or failed.
// Callers can pre-size out to MessageOverhead()+len(payload) before [HandshakeState.WriteMessage].
func (s *HandshakeState) MessageOverhead() int {
	if s.failed || s.msgIdx >= len(s.messagePatterns) {
		return 0
	}
	return s.messageOverhead(s.publicKeyLen)
}

// PeerEphemeral returns the remote peer's ephemeral key from a successful
// ReadMessage or from Config. For classical fallback, if the first message
// received by the responder begins with an ephemeral key and decryption
// fails after es succeeds, it instead returns that unauthenticated key
// until the next call to ReadMessage. Use this key only as a pre-message in
// a new fallback handshake; it is not used if the original read is retried.
func (s *HandshakeState) PeerEphemeral() []byte {
	if s.fallbackEphemeral != nil {
		return s.fallbackEphemeral
	}
	return s.re
}

// LocalEphemeral returns the local ephemeral key pair for a classical
// handshake. It returns the zero value of [DHKey] for ML-KEM handshakes,
// including hybrids. Do not modify the returned key bytes while the handshake
// is in use. Clearing the bytes does not clear a prepared copy of the key.
func (s *HandshakeState) LocalEphemeral() DHKey {
	return s.e
}

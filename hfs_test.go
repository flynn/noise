package noise

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func newKEMSuite() KEMCipherSuite {
	return NewKEMCipherSuite(DH25519, KEMMLKEM768, CipherChaChaPoly, HashSHA256)
}

func newIKhfsPair(t *testing.T) (*HandshakeState, *HandshakeState) {
	t.Helper()
	cs := newKEMSuite()
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	staticI, err := cs.GenerateKeypair(rngI)
	assertNoError(t, err)
	staticR, err := cs.GenerateKeypair(rngR)
	assertNoError(t, err)

	hsI, err := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngI,
		Pattern:       HandshakeIKhfs,
		Initiator:     true,
		Prologue:      []byte("ABC"),
		StaticKeypair: staticI,
		PeerStatic:    staticR.Public,
	})
	assertNoError(t, err)
	hsR, err := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngR,
		Pattern:       HandshakeIKhfs,
		Prologue:      []byte("ABC"),
		StaticKeypair: staticR,
	})
	assertNoError(t, err)
	return hsI, hsR
}

func assertErrorMessage(t *testing.T, err error, want string) {
	t.Helper()
	assertError(t, err)
	assertEqual(t, err.Error(), want)
}

func assertKEMKeyReleased(t *testing.T, k KEMKey) {
	t.Helper()
	if k.Private != nil || k.Public != nil {
		t.Fatalf("KEM key not released: %+v", k)
	}
}

func TestKEMSuiteName(t *testing.T) {
	assertEqual(t, string(newKEMSuite().Name()), "25519+MLKEM768_ChaChaPoly_SHA256")
}

func TestIKhfsProtocolName(t *testing.T) {
	hsI, _ := newIKhfsPair(t)
	// The name is longer than HASHLEN, so ck is initialized to HASH(name).
	expected := sha256.Sum256([]byte("Noise_IKhfs_25519+MLKEM768_ChaChaPoly_SHA256"))
	assertBytes(t, hsI.ss.ck, expected[:])
}

func TestIKhfsRoundtrip(t *testing.T) {
	hsI, hsR := newIKhfsPair(t)

	// -> e, es, e1, s, ss
	msg, _, _, err := hsI.WriteMessage(nil, []byte("abc"))
	assertNoError(t, err)
	assertLen(t, msg, 32+(1184+16)+(32+16)+(3+16))
	res, _, _, err := hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "abc")
	assertBytes(t, hsR.PeerStatic(), hsI.s.Public)

	// <- e, ee, ekem1, se
	msg, csR0, csR1, err := hsR.WriteMessage(nil, []byte("defg"))
	assertNoError(t, err)
	assertLen(t, msg, 32+(1088+16)+(4+16))
	res, csI0, csI1, err := hsI.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "defg")

	assertBytes(t, hsI.ChannelBinding(), hsR.ChannelBinding())

	// transport message I -> R
	msg, err = csI0.Encrypt(nil, nil, []byte("wubba"))
	assertNoError(t, err)
	res, err = csR0.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "wubba")

	// transport message R -> I
	msg, err = csR1.Encrypt(nil, nil, []byte("worri"))
	assertNoError(t, err)
	res, err = csI1.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "worri")
}

func TestIKhfsEncryptsKEMPublicKey(t *testing.T) {
	hsI, _ := newIKhfsPair(t)

	msg, _, _, err := hsI.WriteMessage(nil, nil)
	assertNoError(t, err)
	sent := msg[32 : 32+1184]
	assertEqual(t, bytes.Equal(sent, hsI.e1.Public), false)
}

func TestIKhfsReleasesKEMPrivateKey(t *testing.T) {
	hsI, hsR := newIKhfsPair(t)

	msg, _, _, err := hsI.WriteMessage(nil, nil)
	assertNoError(t, err)
	seed := hsI.e1.Private
	assertLen(t, seed, 64)
	_, _, _, err = hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	msg, _, _, err = hsR.WriteMessage(nil, nil)
	assertNoError(t, err)
	_, _, _, err = hsI.ReadMessage(nil, msg)
	assertNoError(t, err)

	assertBytes(t, seed, make([]byte, 64))
	assertKEMKeyReleased(t, hsI.e1)
}

func TestIKhfsLocalKEMEphemeral(t *testing.T) {
	hsI, hsR := newIKhfsPair(t)
	assertKEMKeyReleased(t, hsI.LocalKEMEphemeral())

	msg, _, _, err := hsI.WriteMessage(nil, nil)
	assertNoError(t, err)
	k := hsI.LocalKEMEphemeral()
	assertLen(t, k.Private, 64)
	assertLen(t, k.Public, KEMMLKEM768.KEMPublicKeyLen())

	// The returned key shares memory with the handshake state, so a caller
	// that abandons the handshake can wipe the seed.
	clear(k.Private)
	assertBytes(t, hsI.e1.Private, make([]byte, 64))

	_, _, _, err = hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertKEMKeyReleased(t, hsR.LocalKEMEphemeral())
}

func TestIKhfsRejectsTamperedKEMPublicKey(t *testing.T) {
	hsI, hsR := newIKhfsPair(t)

	msg, _, _, err := hsI.WriteMessage(nil, nil)
	assertNoError(t, err)
	msg[32] ^= 1
	_, _, _, err = hsR.ReadMessage(nil, msg)
	assertError(t, err)
}

func TestIKhfsRejectsTamperedKEMCiphertext(t *testing.T) {
	hsI, hsR := newIKhfsPair(t)

	msg, _, _, err := hsI.WriteMessage(nil, nil)
	assertNoError(t, err)
	_, _, _, err = hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	msg, _, _, err = hsR.WriteMessage(nil, nil)
	assertNoError(t, err)
	msg[32] ^= 1
	_, _, _, err = hsI.ReadMessage(nil, msg)
	assertError(t, err)
}

func TestIKhfsRollbackKeepsKEMPrivateKey(t *testing.T) {
	hsI, hsR := newIKhfsPair(t)

	msg, _, _, err := hsI.WriteMessage(nil, nil)
	assertNoError(t, err)
	_, _, _, err = hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	msg, _, _, err = hsR.WriteMessage(nil, []byte("defg"))
	assertNoError(t, err)

	// A bad payload tag fails after ekem1 has been processed.
	msg[len(msg)-1] ^= 1
	_, _, _, err = hsI.ReadMessage(nil, msg)
	assertError(t, err)
	assertLen(t, hsI.e1.Private, 64)

	msg[len(msg)-1] ^= 1
	res, csI0, _, err := hsI.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "defg")
	assertNotEqual(t, csI0, nil)
	assertKEMKeyReleased(t, hsI.e1)
	assertBytes(t, hsI.ChannelBinding(), hsR.ChannelBinding())
}

// ErrShortMessage is returned without a rollback, so each check gets a fresh pair.
func TestIKhfsRejectsShortKEMPublicKey(t *testing.T) {
	hsI, hsR := newIKhfsPair(t)

	msg, _, _, err := hsI.WriteMessage(nil, nil)
	assertNoError(t, err)
	_, _, _, err = hsR.ReadMessage(nil, msg[:32+1184])
	assertEqual(t, err, ErrShortMessage)
}

func TestIKhfsRejectsShortKEMCiphertext(t *testing.T) {
	hsI, hsR := newIKhfsPair(t)

	msg, _, _, err := hsI.WriteMessage(nil, nil)
	assertNoError(t, err)
	_, _, _, err = hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	msg, _, _, err = hsR.WriteMessage(nil, nil)
	assertNoError(t, err)
	_, _, _, err = hsI.ReadMessage(nil, msg[:32+1088])
	assertEqual(t, err, ErrShortMessage)
}

// TestIKhfsMessageLimit checks that the e1 and ekem1 fields count towards
// MaxMsgLen.
func TestIKhfsMessageLimit(t *testing.T) {
	for _, tc := range []struct {
		name     string
		overhead int
	}{
		// e, es, e1 (encrypted), s (encrypted), ss, then an encrypted payload.
		{"msg1", 32 + (1184 + 16) + (32 + 16) + 16},
		// e, ee, ekem1 (encrypted), se, then an encrypted payload.
		{"msg2", 32 + (1088 + 16) + 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hsI, hsR := newIKhfsPair(t)
			writer, reader := hsI, hsR
			if tc.name == "msg2" {
				msg, _, _, err := hsI.WriteMessage(nil, nil)
				assertNoError(t, err)
				_, _, _, err = hsR.ReadMessage(nil, msg)
				assertNoError(t, err)
				writer, reader = hsR, hsI
			}

			maxPayload := MaxMsgLen - tc.overhead
			_, _, _, err := writer.WriteMessage(nil, make([]byte, maxPayload+1))
			assertEqual(t, err, ErrMessageTooLong)

			msg, _, _, err := writer.WriteMessage(nil, make([]byte, maxPayload))
			assertNoError(t, err)
			assertLen(t, msg, MaxMsgLen)
			_, _, _, err = reader.ReadMessage(nil, msg)
			assertNoError(t, err)
		})
	}
}

func TestKEMPatternRequiresKEMSuite(t *testing.T) {
	_, err := NewHandshakeState(Config{
		CipherSuite: NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256),
		Pattern:     HandshakeIKhfs,
		Initiator:   true,
		PeerStatic:  make([]byte, 32),
	})
	assertErrorMessage(t, err, "noise: pattern and cipher suite disagree on KEM")
}

func TestKEMSuiteRequiresKEMPattern(t *testing.T) {
	_, err := NewHandshakeState(Config{
		CipherSuite: newKEMSuite(),
		Pattern:     HandshakeIK,
		Initiator:   true,
		PeerStatic:  make([]byte, 32),
	})
	assertErrorMessage(t, err, "noise: pattern and cipher suite disagree on KEM")
}

func TestKEMRejectsPSK(t *testing.T) {
	for _, cfg := range []Config{
		{PresharedKey: make([]byte, 32), PresharedKeyPlacement: 0},
		{PresharedKeyPlacement: 2},
		// Out of range for a two-message pattern: rejected before indexing.
		{PresharedKeyPlacement: 3},
	} {
		cfg.CipherSuite = newKEMSuite()
		cfg.Pattern = HandshakeIKhfs
		cfg.Initiator = true
		cfg.PeerStatic = make([]byte, 32)
		_, err := NewHandshakeState(cfg)
		assertErrorMessage(t, err, "noise: hfs with psk is not supported")
	}
}

func TestUnknownMessagePattern(t *testing.T) {
	pattern := HandshakePattern{
		Name:     "unknown",
		Messages: [][]MessagePattern{{MessagePattern(100)}},
	}
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)

	hsI, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: pattern, Initiator: true})
	assertNoError(t, err)
	_, _, _, err = hsI.WriteMessage(nil, nil)
	assertErrorMessage(t, err, "noise: unknown message pattern 100")

	hsR, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: pattern})
	assertNoError(t, err)
	_, _, _, err = hsR.ReadMessage(nil, make([]byte, 16))
	assertErrorMessage(t, err, "noise: unknown message pattern 100")
}

func TestMLKEM768Keypair(t *testing.T) {
	k1, err := KEMMLKEM768.GenerateKEMKeypair(new(RandomInc))
	assertNoError(t, err)
	assertLen(t, k1.Private, 64)
	assertLen(t, k1.Public, KEMMLKEM768.KEMPublicKeyLen())

	k2, err := KEMMLKEM768.GenerateKEMKeypair(new(RandomInc))
	assertNoError(t, err)
	assertBytes(t, k2.Private, k1.Private)
	assertBytes(t, k2.Public, k1.Public)
}

func TestMLKEM768KeypairDefaultRandom(t *testing.T) {
	k, err := KEMMLKEM768.GenerateKEMKeypair(nil)
	assertNoError(t, err)
	assertLen(t, k.Private, 64)
	assertLen(t, k.Public, KEMMLKEM768.KEMPublicKeyLen())
}

func TestMLKEM768Roundtrip(t *testing.T) {
	k, err := KEMMLKEM768.GenerateKEMKeypair(new(RandomInc))
	assertNoError(t, err)

	ssE, ct, err := KEMMLKEM768.Encapsulate(k.Public)
	assertNoError(t, err)
	assertLen(t, ct, KEMMLKEM768.KEMCiphertextLen())
	ssD, err := KEMMLKEM768.Decapsulate(k.Private, ct)
	assertNoError(t, err)
	assertBytes(t, ssD, ssE)
}

func TestMLKEM768RejectsInvalidInput(t *testing.T) {
	k, err := KEMMLKEM768.GenerateKEMKeypair(new(RandomInc))
	assertNoError(t, err)

	_, _, err = KEMMLKEM768.Encapsulate(k.Public[:100])
	assertError(t, err)
	// Coefficients 0xfff exceed the modulus q = 3329 (FIPS 203 input check).
	_, _, err = KEMMLKEM768.Encapsulate(bytes.Repeat([]byte{0xff}, KEMMLKEM768.KEMPublicKeyLen()))
	assertError(t, err)
	_, err = KEMMLKEM768.Decapsulate(k.Private, make([]byte, 100))
	assertError(t, err)
	_, err = KEMMLKEM768.Decapsulate(k.Private[:32], make([]byte, KEMMLKEM768.KEMCiphertextLen()))
	assertError(t, err)
}

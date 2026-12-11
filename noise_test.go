package noise

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"testing"
)

type RandomInc byte

func (r *RandomInc) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(*r)
		*r = (*r) + 1
	}
	return len(p), nil
}

func TestN(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rng := new(RandomInc)
	staticR, _ := cs.GenerateKeypair(rng)
	hs, _ := NewHandshakeState(Config{
		CipherSuite: cs,
		Random:      rng,
		Pattern:     HandshakeN,
		Initiator:   true,
		PeerStatic:  staticR.Public,
	})

	hello, _, _, _ := hs.WriteMessage(nil, nil)
	expected, _ := hex.DecodeString("358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd1662548331a3d1e93b490263abc7a4633867f4")
	assertBytes(t, hello, expected)
}

func TestX(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	rng := new(RandomInc)
	staticI, _ := cs.GenerateKeypair(rng)
	staticR, _ := cs.GenerateKeypair(rng)
	hs, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rng,
		Pattern:       HandshakeX,
		Initiator:     true,
		StaticKeypair: staticI,
		PeerStatic:    staticR.Public,
	})

	hello, _, _, _ := hs.WriteMessage(nil, nil)
	expected, _ := hex.DecodeString("79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51ad203cd28d81cf65a2da637f557a05728b3ae4abdc3a42d1cda5f719d6cf41d7f2cf1b1c5af10e38a09a9bb7e3b1d589a99492cc50293eaa1f3f391b59bb6990d")
	assertBytes(t, hello, expected)
}

func TestNN(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA512)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	hsI, _ := NewHandshakeState(Config{
		CipherSuite: cs,
		Random:      rngI,
		Pattern:     HandshakeNN,
		Initiator:   true,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite: cs,
		Random:      rngR,
		Pattern:     HandshakeNN,
		Initiator:   false,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abc"))
	assertLen(t, msg, 35)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "abc")

	msg, _, _, _ = hsR.WriteMessage(nil, []byte("defg"))
	assertLen(t, msg, 52)
	res, _, _, err = hsI.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "defg")

	expected, _ := hex.DecodeString("07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c5e4dc9545d41b3280f4586a5481829e1e24ec5a0")
	assertBytes(t, msg, expected)
}

func TestXX(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	staticI, _ := cs.GenerateKeypair(rngI)
	staticR, _ := cs.GenerateKeypair(rngR)

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngI,
		Pattern:       HandshakeXX,
		Initiator:     true,
		StaticKeypair: staticI,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngR,
		Pattern:       HandshakeXX,
		StaticKeypair: staticR,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abc"))
	assertLen(t, msg, 35)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "abc")

	msg, _, _, _ = hsR.WriteMessage(nil, []byte("defg"))
	assertLen(t, msg, 100)
	res, _, _, err = hsI.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "defg")

	msg, _, _, _ = hsI.WriteMessage(nil, nil)
	assertLen(t, msg, 64)
	res, _, _, err = hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertLen(t, res, 0)

	expected, _ := hex.DecodeString("8127f4b35cdbdf0935fcf1ec99016d1dcbc350055b8af360be196905dfb50a2c1c38a7ca9cb0cfe8f4576f36c47a4933eee32288f590ac4305d4b53187577be7")
	assertBytes(t, msg, expected)
}

func TestClassicalXXWithCompactDH(t *testing.T) {
	for _, dh := range []KEMDH{P384, P521} {
		t.Run(dh.DHName(), func(t *testing.T) {
			suite := NewCipherSuite(dh, CipherChaChaPoly, HashSHA256)
			staticI, err := dh.GenerateKeypair(nil)
			assertNoError(t, err)
			staticR, err := dh.GenerateKeypair(nil)
			assertNoError(t, err)

			i, err := NewHandshakeState(Config{CipherSuite: suite, Pattern: HandshakeXX, Initiator: true, StaticKeypair: staticI})
			assertNoError(t, err)
			r, err := NewHandshakeState(Config{CipherSuite: suite, Pattern: HandshakeXX, StaticKeypair: staticR})
			assertNoError(t, err)

			var iToR, iFromR, rFromI, rToI *CipherState
			for _, flight := range []struct {
				send, recv *HandshakeState
				payload    string
			}{
				{i, r, "first"},
				{r, i, "second"},
				{i, r, "third"},
			} {
				var wire, got []byte
				wire, iToR, iFromR, err = flight.send.WriteMessage(nil, []byte(flight.payload))
				assertNoError(t, err)
				got, rFromI, rToI, err = flight.recv.ReadMessage(nil, wire)
				assertNoError(t, err)
				assertEqual(t, string(got), flight.payload)
			}
			assertBytes(t, i.PeerStatic(), staticR.Public)
			assertBytes(t, r.PeerStatic(), staticI.Public)
			assertBytes(t, i.ChannelBinding(), r.ChannelBinding())

			for _, direction := range []struct {
				name       string
				send, recv *CipherState
			}{
				{"initiator to responder", iToR, rFromI},
				{"responder to initiator", rToI, iFromR},
			} {
				if direction.send == nil || direction.recv == nil {
					t.Fatalf("%s: missing transport cipher state", direction.name)
				}
				payload := []byte(direction.name)
				wire, err := direction.send.Encrypt(nil, nil, payload)
				assertNoError(t, err)
				got, err := direction.recv.Decrypt(nil, nil, wire)
				assertNoError(t, err)
				assertBytes(t, got, payload)
			}
		})
	}
}

func TestIK(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	staticI, _ := cs.GenerateKeypair(rngI)
	staticR, _ := cs.GenerateKeypair(rngR)

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngI,
		Pattern:       HandshakeIK,
		Initiator:     true,
		Prologue:      []byte("ABC"),
		StaticKeypair: staticI,
		PeerStatic:    staticR.Public,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngR,
		Pattern:       HandshakeIK,
		Prologue:      []byte("ABC"),
		StaticKeypair: staticR,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abc"))
	assertLen(t, msg, 99)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "abc")

	msg, _, _, _ = hsR.WriteMessage(nil, []byte("defg"))
	assertLen(t, msg, 52)
	res, _, _, err = hsI.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "defg")

	expected, _ := hex.DecodeString("5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b7555a94199d0ce2972e0861b06c2152419a278de")
	assertBytes(t, msg, expected)
}

func TestXXRoundtrip(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	staticI, _ := cs.GenerateKeypair(rngI)
	staticR, _ := cs.GenerateKeypair(rngR)

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngI,
		Pattern:       HandshakeXX,
		Initiator:     true,
		StaticKeypair: staticI,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngR,
		Pattern:       HandshakeXX,
		StaticKeypair: staticR,
	})

	// -> e
	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abcdef"))
	assertLen(t, msg, 38)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "abcdef")

	// <- e, dhee, s, dhse
	msg, _, _, _ = hsR.WriteMessage(nil, nil)
	assertLen(t, msg, 96)
	res, _, _, err = hsI.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertLen(t, res, 0)

	// -> s, dhse
	payload := "0123456789012345678901234567890123456789012345678901234567890123456789"
	msg, csI0, csI1, _ := hsI.WriteMessage(nil, []byte(payload))
	assertLen(t, msg, 134)
	res, csR0, csR1, err := hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), payload)

	// transport message I -> R
	msg, err = csI0.Encrypt(nil, nil, []byte("wubba"))
	assertNoError(t, err)
	res, err = csR0.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "wubba")

	// transport message I -> R again
	msg, err = csI0.Encrypt(nil, nil, []byte("aleph"))
	assertNoError(t, err)
	res, err = csR0.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "aleph")

	// transport message R <- I
	msg, err = csR1.Encrypt(nil, nil, []byte("worri"))
	assertNoError(t, err)
	res, err = csI1.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "worri")
}

func TestHandshakeRejectsInvalidPSKPlacement(t *testing.T) {
	for _, placement := range []int{-1, 1, 3} {
		hs, err := NewHandshakeState(Config{
			CipherSuite: NewCipherSuite(DH25519, CipherAESGCM, HashSHA256),
			Pattern:     HandshakeNN, PresharedKeyPlacement: placement,
		})
		if hs != nil || err == nil {
			t.Fatalf("accepted placement %d without a PSK", placement)
		}
		if placement == 1 {
			assertEqual(t, err, ErrMissingPSK)
		}
	}
}

func TestHandshakeMissingPSK(t *testing.T) {
	for _, tc := range []struct {
		name string
		new  func(Config) (*HandshakeState, error)
	}{
		{"classical", func(c Config) (*HandshakeState, error) {
			c.Pattern = HandshakeNN
			c.CipherSuite = NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
			return NewHandshakeState(c)
		}},
		{"ML-KEM", func(c Config) (*HandshakeState, error) {
			c.CipherSuite = NewKEMCipherSuite(MLKEM768, CipherAESGCM, HashSHA256)
			return NewKEMHandshakeState(KEMPatternNN, c)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i, err := tc.new(Config{Initiator: true, PresharedKeyPlacement: 2})
			assertNoError(t, err)
			r, err := tc.new(Config{PresharedKeyPlacement: 2})
			assertNoError(t, err)

			// The first message doesn't need the key on either side.
			first, _, _, err := i.WriteMessage(nil, nil)
			assertNoError(t, err)
			_, _, _, err = r.ReadMessage(nil, first)
			assertNoError(t, err)

			psk := bytes.Repeat([]byte{0x42}, 32)
			buf := bytes.Repeat([]byte{0xA5}, 4096)
			unchanged := bytes.Clone(buf)
			before := viewHandshake(r)
			local := r.LocalEphemeral()
			out, c1, c2, err := r.WriteMessage(buf[:1], []byte("reply"))
			if err != ErrMissingPSK || out != nil || c1 != nil || c2 != nil {
				t.Fatalf("missing PSK on write: got %v, want ErrMissingPSK with no output", err)
			}
			assertSameView(t, "write", viewHandshake(r), before)
			assertBytes(t, r.LocalEphemeral().Public, local.Public)
			assertBytes(t, buf, unchanged)
			assertNoError(t, r.SetPresharedKey(psk))
			reply, r1, r2, err := r.WriteMessage(nil, []byte("reply"))
			assertNoError(t, err)

			before = viewHandshake(i)
			out, c1, c2, err = i.ReadMessage(buf[:1], reply)
			if err != ErrMissingPSK || out != nil || c1 != nil || c2 != nil {
				t.Fatalf("missing PSK on read: got %v, want ErrMissingPSK with no output", err)
			}
			assertSameView(t, "read", viewHandshake(i), before)
			assertBytes(t, buf, unchanged)
			assertNoError(t, i.SetPresharedKey(psk))
			out, c1, c2, err = i.ReadMessage(nil, reply)
			assertNoError(t, err)
			assertEqual(t, string(out), "reply")
			assertBytes(t, i.ChannelBinding(), r.ChannelBinding())
			if c1 == nil || c2 == nil || r1 == nil || r2 == nil || c1.UnsafeKey() != r1.UnsafeKey() || c2.UnsafeKey() != r2.UnsafeKey() {
				t.Fatal("transport keys do not match after retry")
			}
		})
	}
}

func Test_IXpsk2_Roundtrip(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	staticI, err := cs.GenerateKeypair(rngI)
	if err != nil {
		t.Fatal(err)
	}
	staticR, err := cs.GenerateKeypair(rngR)
	if err != nil {
		t.Fatal(err)
	}

	psk := []byte("00000000000000000000000000000000")

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:           cs,
		Random:                rngI,
		Pattern:               HandshakeIX,
		PresharedKeyPlacement: 2,
		PresharedKey:          psk,
		Initiator:             true,
		StaticKeypair:         staticI,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:           cs,
		Random:                rngR,
		Pattern:               HandshakeIX,
		PresharedKeyPlacement: 2,
		StaticKeypair:         staticR,
	})

	// -> e, s
	msg, _, _, _ := hsI.WriteMessage(nil, nil)
	assertLen(t, msg, 96)

	res, _, _, err := hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertLen(t, res, 0)

	if !bytes.Equal(hsR.PeerStatic(), staticI.Public) {
		t.Error("wrong public key from peer")
	}

	// Look up psk from peer static public key

	// responder should know psk now and set it from the
	// initiators preshared key
	if err = hsR.SetPresharedKey(psk); err != nil {
		t.Fatal(err)
	}
	// <- e, dhee, dhse, s, dhes, psk
	msg, csR0, csR1, _ := hsR.WriteMessage(nil, nil)
	assertLen(t, msg, 96)
	res, csI0, csI1, err := hsI.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertLen(t, res, 0)

	// transport I -> R
	msg, err = csI0.Encrypt(nil, nil, []byte("foo"))
	assertNoError(t, err)
	res, err = csR0.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "foo")

	// transport R -> I
	msg, err = csR1.Encrypt(nil, nil, []byte("bar"))
	assertNoError(t, err)
	res, err = csI1.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "bar")
}

func Test_NNpsk0_Roundtrip(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashBLAKE2b)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:  cs,
		Random:       rngI,
		Pattern:      HandshakeNN,
		Initiator:    true,
		PresharedKey: []byte("supersecretsupersecretsupersecre"),
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:  cs,
		Random:       rngR,
		Pattern:      HandshakeNN,
		PresharedKey: []byte("supersecretsupersecretsupersecre"),
	})

	// -> e
	msg, _, _, _ := hsI.WriteMessage(nil, nil)
	assertLen(t, msg, 48)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertLen(t, res, 0)

	// <- e, dhee
	msg, csR0, csR1, _ := hsR.WriteMessage(nil, nil)
	assertLen(t, msg, 48)
	res, csI0, csI1, err := hsI.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertLen(t, res, 0)

	// transport I -> R
	msg, err = csI0.Encrypt(nil, nil, []byte("foo"))
	assertNoError(t, err)
	res, err = csR0.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "foo")

	// transport R -> I
	msg, err = csR1.Encrypt(nil, nil, []byte("bar"))
	assertNoError(t, err)
	res, err = csI1.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "bar")
}

func Test_Npsk0(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rng := new(RandomInc)
	staticR, _ := cs.GenerateKeypair(rng)

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:  cs,
		Random:       rng,
		Pattern:      HandshakeN,
		Initiator:    true,
		PresharedKey: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20},
		PeerStatic:   staticR.Public,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, nil)
	assertLen(t, msg, 48)

	expected, _ := hex.DecodeString("358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd1662542044ae563929068930dcf04674526cb9")
	assertBytes(t, msg, expected)
}

func Test_Xpsk0(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	rng := new(RandomInc)
	staticI, _ := cs.GenerateKeypair(rng)
	staticR, _ := cs.GenerateKeypair(rng)

	hs, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rng,
		Pattern:       HandshakeX,
		Initiator:     true,
		PresharedKey:  []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20},
		StaticKeypair: staticI,
		PeerStatic:    staticR.Public,
	})
	msg, _, _, _ := hs.WriteMessage(nil, nil)
	assertLen(t, msg, 96)

	expected, _ := hex.DecodeString("79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51ad51eef529db0dd9127d4aa59a9183e118337d75a4e55e7e00f85c3d20ede536dd0112eec8c3b2a514018a90ab685b027dd24aa0c70b0c0f00524cc23785028b9")
	assertBytes(t, msg, expected)
}

func Test_NNpsk0(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA512)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1
	prologue := []byte{0x01, 0x02, 0x03}
	psk := []byte{0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23}

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:  cs,
		Random:       rngI,
		Pattern:      HandshakeNN,
		Initiator:    true,
		Prologue:     prologue,
		PresharedKey: psk,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:  cs,
		Random:       rngR,
		Pattern:      HandshakeNN,
		Prologue:     prologue,
		PresharedKey: psk,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abc"))
	assertLen(t, msg, 51)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "abc")

	msg, _, _, _ = hsR.WriteMessage(nil, []byte("defg"))
	assertLen(t, msg, 52)
	res, _, _, err = hsI.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "defg")

	expected, _ := hex.DecodeString("07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c3e42e140cfffbcdf5d9d2a1c24ce4cdbdf1eaf37")
	assertBytes(t, msg, expected)
}

func Test_XXpsk0(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	staticI, _ := cs.GenerateKeypair(rngI)
	staticR, _ := cs.GenerateKeypair(rngR)
	prologue := []byte{0x01, 0x02, 0x03}
	psk := []byte{0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23}

	hsI, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngI,
		Pattern:       HandshakeXX,
		Initiator:     true,
		Prologue:      prologue,
		PresharedKey:  psk,
		StaticKeypair: staticI,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite:   cs,
		Random:        rngR,
		Pattern:       HandshakeXX,
		Prologue:      prologue,
		PresharedKey:  psk,
		StaticKeypair: staticR,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, []byte("abc"))
	assertLen(t, msg, 51)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "abc")

	msg, _, _, _ = hsR.WriteMessage(nil, []byte("defg"))
	assertLen(t, msg, 100)
	res, _, _, err = hsI.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "defg")

	msg, _, _, _ = hsI.WriteMessage(nil, nil)
	assertLen(t, msg, 64)
	res, _, _, err = hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertLen(t, res, 0)

	expected, _ := hex.DecodeString("1b6d7cc3b13bd02217f9cdb98c50870db96281193dca4df570bf6230a603b686fd90d2914c7e797d9276ef8fb34b0c9d87faa048ce4bc7e7af21b6a450352275")
	assertBytes(t, msg, expected)
}

// readerView is everything a caller can observe about a handshake between
// messages, apart from the cipher states returned at the end.
type readerView struct {
	index         int
	peerStatic    []byte
	peerEphemeral []byte
	binding       []byte
}

func viewHandshake(hs *HandshakeState) readerView {
	return readerView{
		index:         hs.MessageIndex(),
		peerStatic:    bytes.Clone(hs.PeerStatic()),
		peerEphemeral: bytes.Clone(hs.PeerEphemeral()),
		binding:       bytes.Clone(hs.ChannelBinding()),
	}
}

func assertSameView(t *testing.T, label string, got, want readerView) {
	t.Helper()
	if got.index != want.index {
		t.Fatalf("%s: message index %d, want %d", label, got.index, want.index)
	}
	if !bytes.Equal(got.peerStatic, want.peerStatic) {
		t.Fatalf("%s: peer static %x, want %x", label, got.peerStatic, want.peerStatic)
	}
	if !bytes.Equal(got.peerEphemeral, want.peerEphemeral) {
		t.Fatalf("%s: peer ephemeral %x, want %x", label, got.peerEphemeral, want.peerEphemeral)
	}
	if !bytes.Equal(got.binding, want.binding) {
		t.Fatalf("%s: channel binding %x, want %x", label, got.binding, want.binding)
	}
}

// rejectionCause returns the first error in err's tree that does not itself
// report ErrHandshakeMessageRejected, or nil if the rejection has no cause.
func rejectionCause(err error) error {
	if err == nil || !errors.Is(err, ErrHandshakeMessageRejected) {
		return err
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		return rejectionCause(u.Unwrap())
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			if c := rejectionCause(e); c != nil {
				return c
			}
		}
	}
	return nil
}

// authFailure returns the error c reports for a ciphertext that does not
// authenticate.
func authFailure(t *testing.T, c CipherFunc) error {
	t.Helper()
	_, err := c.Cipher([32]byte{}).Decrypt(nil, 0, nil, make([]byte, 16))
	if err == nil {
		t.Fatalf("%s accepted an all-zero tag", c.CipherName())
	}
	return err
}

// assertReadRejected checks that hs rejects msg without returning a payload
// or cipher states, without writing anywhere in the output buffer's capacity,
// and without changing the handshake view except for an optional fallback
// ephemeral. A non-nil cause must be reachable from the returned error.
func assertReadRejected(t *testing.T, label string, hs *HandshakeState, msg []byte, cause error, fallback ...[]byte) {
	t.Helper()
	before := viewHandshake(hs)
	if len(fallback) != 0 {
		before.peerEphemeral = fallback[0]
	}
	committedEphemeral := bytes.Clone(hs.re)
	const kept = "kept"
	out := make([]byte, len(kept), len(kept)+len(msg)+64)
	copy(out, kept)
	full := out[:cap(out)]
	for i := len(kept); i < len(full); i++ {
		full[i] = 0xa5
	}
	wantFull := bytes.Clone(full)

	payload, cs1, cs2, err := hs.ReadMessage(out, msg)
	if !errors.Is(err, ErrHandshakeMessageRejected) {
		t.Fatalf("%s: got %v, want ErrHandshakeMessageRejected", label, err)
	}
	if errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("%s: rejected message reported as a failed handshake: %v", label, err)
	}
	if err != ErrShortMessage && rejectionCause(err) == nil {
		t.Fatalf("%s: rejection %q does not carry its cause", label, err)
	}
	if cause != nil && !errors.Is(err, cause) {
		t.Fatalf("%s: got %v, want cause %v", label, err, cause)
	}
	if payload != nil || cs1 != nil || cs2 != nil {
		t.Fatalf("%s: rejected message returned payload %x and cipher states %v, %v", label, payload, cs1, cs2)
	}
	if !bytes.Equal(full, wantFull) {
		t.Fatalf("%s: rejected message wrote to the output buffer:\ngot  %x\nwant %x", label, full, wantFull)
	}
	assertSameView(t, label+": after rejection", viewHandshake(hs), before)
	assertBytes(t, hs.re, committedEphemeral)
}

// rejectedRead alters a copy of a genuine handshake message.
type rejectedRead struct {
	name  string
	alter func(msg []byte) []byte
	cause error // nil accepts any cause
}

// flipByte flips one bit at i, counting from the end when i is negative.
func flipByte(i int) func([]byte) []byte {
	return func(m []byte) []byte {
		j := i
		if j < 0 {
			j += len(m)
		}
		m[j] ^= 1
		return m
	}
}

func truncate(n int) func([]byte) []byte {
	return func(m []byte) []byte { return m[:len(m)-n] }
}

// runRejectedReads drives two identically configured, deterministic
// handshakes in lockstep. At message step, the first handshake's reader
// rejects each altered message and then reads the genuine one; the second
// handshake never sees the altered messages. Afterwards both must agree on
// payloads, peer keys, channel binding and transport keys. It returns the
// genuine messages.
func runRejectedReads(t *testing.T, newPair func(*testing.T) (*HandshakeState, *HandshakeState), payloads [][]byte, step int, rejected ...rejectedRead) [][]byte {
	t.Helper()
	subI, subR := newPair(t)
	ctlI, ctlR := newPair(t)
	var msgs [][]byte
	for i, payload := range payloads {
		w, r, cw, cr := subI, subR, ctlI, ctlR
		if i%2 == 1 {
			w, r, cw, cr = subR, subI, ctlR, ctlI
		}
		msg, w1, w2, err := w.WriteMessage(nil, payload)
		assertNoError(t, err)
		ctlMsg, _, _, err := cw.WriteMessage(nil, payload)
		assertNoError(t, err)
		if !bytes.Equal(msg, ctlMsg) {
			t.Fatalf("message %d: control handshake wrote different bytes; the test configuration is not deterministic", i)
		}
		msgs = append(msgs, msg)

		if i == step {
			for _, rr := range rejected {
				bad := rr.alter(bytes.Clone(msg))
				if bytes.Equal(bad, msg) {
					t.Fatalf("%s: altered message equals the genuine one", rr.name)
				}
				assertReadRejected(t, rr.name, r, bad, rr.cause)
			}
		}

		got, r1, r2, err := r.ReadMessage(nil, msg)
		if err != nil {
			t.Fatalf("message %d: genuine message after rejection: %v", i, err)
		}
		ctlGot, c1, c2, err := cr.ReadMessage(nil, msg)
		assertNoError(t, err)
		assertBytes(t, got, payload)
		assertBytes(t, ctlGot, payload)
		label := fmt.Sprintf("message %d", i)
		assertSameView(t, label, viewHandshake(r), viewHandshake(cr))
		if !bytes.Equal(r.ChannelBinding(), w.ChannelBinding()) {
			t.Fatalf("%s: reader and writer channel bindings differ", label)
		}

		if i < len(payloads)-1 {
			if r1 != nil || r2 != nil || w1 != nil || w2 != nil {
				t.Fatalf("%s: handshake completed early", label)
			}
			continue
		}
		if r1 == nil || r2 == nil || c1 == nil || c2 == nil || w1 == nil || w2 == nil {
			t.Fatalf("%s: final message did not return cipher states", label)
		}
		assertTransport(t, [2]*CipherState{r1, r2}, [2]*CipherState{c1, c2}, [2]*CipherState{w1, w2})
	}
	return msgs
}

// assertTransport checks that got encrypts exactly like control and that
// peer can decrypt the result.
func assertTransport(t *testing.T, got, control, peer [2]*CipherState) {
	t.Helper()
	plaintext := []byte("transport")
	for j := range got {
		ct, err := got[j].Encrypt(nil, nil, plaintext)
		assertNoError(t, err)
		ctlCT, err := control[j].Encrypt(nil, nil, plaintext)
		assertNoError(t, err)
		if !bytes.Equal(ct, ctlCT) {
			t.Fatalf("cipher state %d differs from the control handshake", j)
		}
		pt, err := peer[j].Decrypt(nil, nil, ct)
		if err != nil {
			t.Fatalf("cipher state %d: peer cannot decrypt: %v", j, err)
		}
		assertBytes(t, pt, plaintext)
	}
}

func TestHandshakeRejectedReadNN(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA512)
	newPair := func(t *testing.T) (*HandshakeState, *HandshakeState) {
		rngI, rngR := new(RandomInc), new(RandomInc)
		*rngR = 1
		hsI, err := NewHandshakeState(Config{CipherSuite: cs, Random: rngI, Pattern: HandshakeNN, Initiator: true})
		assertNoError(t, err)
		hsR, err := NewHandshakeState(Config{CipherSuite: cs, Random: rngR, Pattern: HandshakeNN})
		assertNoError(t, err)
		return hsI, hsR
	}
	auth := authFailure(t, CipherAESGCM)

	// <- e, ee: the initiator has no peer ephemeral before this message, and
	// must still have none after each rejection. Rejections are repeated
	// before the genuine message is read.
	msgs := runRejectedReads(t, newPair, [][]byte{[]byte("abc"), []byte("defg")}, 1,
		rejectedRead{"payload tag", flipByte(-1), auth},
		rejectedRead{"ephemeral key", flipByte(0), auth},
		rejectedRead{"truncated by one byte", truncate(1), auth},
		rejectedRead{"truncated to the minimum length", truncate(len("defg")), auth},
	)
	expected, _ := hex.DecodeString("07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c5e4dc9545d41b3280f4586a5481829e1e24ec5a0")
	assertBytes(t, msgs[1], expected)
}

func TestHandshakeRejectedReadIX(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA512)
	newPair := func(t *testing.T) (*HandshakeState, *HandshakeState) {
		rngI, rngR := new(RandomInc), new(RandomInc)
		staticI, err := cs.GenerateKeypair(rngI)
		assertNoError(t, err)
		staticR, err := cs.GenerateKeypair(rngR)
		assertNoError(t, err)
		*rngR = 1
		hsI, err := NewHandshakeState(Config{CipherSuite: cs, Random: rngI, Pattern: HandshakeIX, Initiator: true, StaticKeypair: staticI})
		assertNoError(t, err)
		hsR, err := NewHandshakeState(Config{CipherSuite: cs, Random: rngR, Pattern: HandshakeIX, StaticKeypair: staticR})
		assertNoError(t, err)
		return hsI, hsR
	}
	auth := authFailure(t, CipherAESGCM)
	payloads := [][]byte{[]byte("abc"), []byte("defg")}
	expected, _ := hex.DecodeString("07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7cf66fc41515606de81af64a5364fbc0b2cbd71e0837ea590b72b77ae2caaaa93bc19c167c28236a18e0737d395fe95083e41da26a30a8062faf92ed05bbdc36db2369f19b")

	// <- e, ee, se, s, es: a clear ephemeral key (0:32), the encrypted static
	// key (32:80), then the encrypted payload. Every truncation keeps the
	// message at or above the minimum length for this step, and every
	// corruption keeps its length.
	for _, rr := range []rejectedRead{
		{"truncated by one byte", truncate(1), auth},
		{"truncated to the minimum length", truncate(len("defg")), auth},
		{"ephemeral key", flipByte(0), auth},
		{"static key", flipByte(40), auth},
		{"payload after a valid static key", flipByte(80), auth},
		{"payload tag", flipByte(-1), auth},
	} {
		t.Run(rr.name, func(t *testing.T) {
			msgs := runRejectedReads(t, newPair, payloads, 1, rr)
			assertBytes(t, msgs[1], expected)
		})
	}
}

type failingHandshakeDH struct {
	DHFunc
	err error
}

func (d failingHandshakeDH) DH(_, _ []byte) ([]byte, error) { return nil, d.err }

type failingHandshakeCipher struct {
	Cipher
	err error
}

func (c failingHandshakeCipher) Decrypt(_ []byte, _ uint64, _, _ []byte) ([]byte, error) {
	return nil, c.err
}

func TestHandshakePreparedDHCache(t *testing.T) {
	for _, dh := range []DHFunc{DH25519, P384, P521} {
		t.Run(dh.DHName(), func(t *testing.T) {
			cs := NewCipherSuite(dh, CipherChaChaPoly, HashSHA256)
			key, err := dh.GenerateKeypair(nil)
			assertNoError(t, err)
			i, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNK, Initiator: true, PeerStatic: key.Public})
			assertNoError(t, err)
			r, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNK, StaticKeypair: key})
			assertNoError(t, err)
			msg, _, _, err := i.WriteMessage(nil, nil)
			assertNoError(t, err)
			if k := i.dhKeys.ephemeral; k == nil || !bytes.Equal(k.Bytes(), i.e.Private) {
				t.Fatal("did not retain the generated ephemeral key")
			}
			if r.dhKeys.static != nil {
				t.Fatal("prepared the static key before its first use")
			}
			bad := bytes.Clone(msg)
			bad[len(bad)-1] ^= 1
			if _, _, _, err := r.ReadMessage(nil, bad); !errors.Is(err, ErrHandshakeMessageRejected) {
				t.Fatalf("tampered message: %v", err)
			}
			if r.dhKeys.static != nil {
				t.Fatal("rejected read populated the live DH cache")
			}
			_, _, _, err = r.ReadMessage(nil, msg)
			assertNoError(t, err)
			if k := r.dhKeys.static; k == nil || !bytes.Equal(k.Bytes(), key.Private) {
				t.Fatal("successful read did not commit the prepared static key")
			}
			msg, _, _, err = r.WriteMessage(nil, nil)
			assertNoError(t, err)
			_, _, _, err = i.ReadMessage(nil, msg)
			assertNoError(t, err)
			if i.dhKeys != (handshakeDHKeys{}) || r.dhKeys != (handshakeDHKeys{}) {
				t.Fatal("completed handshakes retained cached DH keys")
			}
		})
	}
}

func TestPreparedDHDoesNotBypassCustomProvider(t *testing.T) {
	cause := errors.New("custom DH failure")
	provider := faultyHybridDH{KEMDH: P384, err: cause}
	cs := NewCipherSuite(provider, CipherChaChaPoly, HashSHA256)
	key, _, err := generateHandshakeDH(cs, nil)
	assertNoError(t, err)
	var keys handshakeDHKeys
	if _, err := handshakeDH(cs, &keys.static, key.Private, key.Public); err != cause {
		t.Fatalf("custom DH returned %v, want %v", err, cause)
	}
	if keys.static != nil {
		t.Fatal("cached a key for a custom provider")
	}
}

func TestHandshakeReadRejectsProviderPeerDHError(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	key, err := cs.GenerateKeypair(nil)
	assertNoError(t, err)
	i, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNK, Initiator: true, PeerStatic: key.Public})
	assertNoError(t, err)
	msg, _, _, err := i.WriteMessage(nil, nil)
	assertNoError(t, err)

	cause := errors.New("invalid peer point")
	peerErr := &PeerDHError{Err: cause}
	providerErr := fmt.Errorf("custom DH: %w", peerErr)
	suite := NewCipherSuite(failingHandshakeDH{DH25519, providerErr}, CipherChaChaPoly, HashSHA256)
	r, err := NewHandshakeState(Config{CipherSuite: suite, Pattern: HandshakeNK, StaticKeypair: key})
	assertNoError(t, err)
	before := viewHandshake(r)
	_, _, _, err = r.ReadMessage(nil, msg)
	var got *PeerDHError
	if !errors.Is(err, ErrHandshakeMessageRejected) || !errors.Is(err, cause) || !errors.As(err, &got) || got != peerErr {
		t.Fatalf("expected rejected message with the provider's peer error and cause, got %v", err)
	}
	assertSameView(t, "peer DH failure", viewHandshake(r), before)
}

func TestHandshakeReadKeepsLocalErrorsDistinct(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	key, err := cs.GenerateKeypair(nil)
	assertNoError(t, err)
	i, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNK, Initiator: true, PeerStatic: key.Public})
	assertNoError(t, err)
	msg, _, _, err := i.WriteMessage(nil, nil)
	assertNoError(t, err)

	providerErr := errors.New("provider unavailable")
	badKey := DHKey{Public: key.Public, Private: key.Private[:1]}
	badDH := NewCipherSuite(failingHandshakeDH{DH25519, providerErr}, CipherChaChaPoly, HashSHA256)
	badCipher := NewCipherSuite(DH25519, cipherFn{func(k [32]byte) Cipher {
		return failingHandshakeCipher{CipherChaChaPoly.Cipher(k), providerErr}
	}, CipherChaChaPoly.CipherName()}, HashSHA256)
	for _, tc := range []struct {
		name  string
		suite CipherSuite
		key   DHKey
		cause error
	}{
		{"invalid local key", cs, badKey, nil},
		{"DH provider failure", badDH, key, providerErr},
		{"cipher provider failure", badCipher, key, providerErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := NewHandshakeState(Config{CipherSuite: tc.suite, Pattern: HandshakeNK, StaticKeypair: tc.key})
			assertNoError(t, err)
			before := viewHandshake(r)
			_, _, _, err = r.ReadMessage(nil, msg)
			if err == nil || errors.Is(err, ErrHandshakeMessageRejected) || (tc.cause != nil && !errors.Is(err, tc.cause)) {
				t.Fatalf("unexpected read error: %v", err)
			}
			assertSameView(t, "local failure", viewHandshake(r), before)
		})
	}
}

func TestHandshakeRejectedReadFallbackEphemeral(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	rng := new(RandomInc)
	static, err := cs.GenerateKeypair(rng)
	assertNoError(t, err)
	stale, err := cs.GenerateKeypair(rng)
	assertNoError(t, err)

	firstFlight := func(peerStatic []byte) []byte {
		t.Helper()
		i, err := NewHandshakeState(Config{CipherSuite: cs, Random: rng, Pattern: HandshakeNK, Initiator: true, PeerStatic: peerStatic})
		assertNoError(t, err)
		msg, _, _, err := i.WriteMessage(nil, []byte("first"))
		assertNoError(t, err)
		return msg
	}
	bad, good := firstFlight(stale.Public), firstFlight(static.Public)
	badKey, goodKey := bad[:cs.DHLen()], good[:cs.DHLen()]
	if bytes.Equal(badKey, goodKey) {
		t.Fatal("test flights must have different ephemeral keys")
	}
	r, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNK, StaticKeypair: static})
	assertNoError(t, err)
	auth := authFailure(t, CipherChaChaPoly)
	assertReadRejected(t, "NK payload for a stale static key", r, bad, auth, badKey)

	// A short read clears the old key but cannot publish its own ephemeral.
	_, _, _, err = r.ReadMessage(nil, goodKey)
	assertEqual(t, err, ErrShortMessage)
	assertBytes(t, r.PeerEphemeral(), nil)
	assertReadRejected(t, "NK payload for a stale static key again", r, bad, auth, badKey)
	payload, _, _, err := r.ReadMessage(nil, good)
	assertNoError(t, err)
	assertEqual(t, string(payload), "first")
	assertBytes(t, r.PeerEphemeral(), goodKey)
	assertEqual(t, r.MessageIndex(), 1)

	// Without the responder's private key, es cannot succeed.
	r, err = NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNK, StaticKeypair: DHKey{Public: static.Public}})
	assertNoError(t, err)
	_, _, _, err = r.ReadMessage(nil, good)
	assertEqual(t, err, errMissingDHKey)
	assertBytes(t, r.PeerEphemeral(), nil)
}

// TestHandshakeRejectedReadXXfallback covers fallback from IK and IKpsk0
// first messages using only the existing PeerEphemeral getter.
func TestHandshakeRejectedReadXXfallback(t *testing.T) {
	t.Run("IK", func(t *testing.T) { testRejectedReadXXfallback(t, nil) })
	t.Run("IKpsk0", func(t *testing.T) { testRejectedReadXXfallback(t, make([]byte, 32)) })
}

func testRejectedReadXXfallback(t *testing.T, psk []byte) {
	t.Helper()
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	rngA, rngB := new(RandomInc), new(RandomInc)
	*rngB = 0x40
	staticA, err := cs.GenerateKeypair(rngA)
	assertNoError(t, err)
	staticB, err := cs.GenerateKeypair(rngB)
	assertNoError(t, err)
	staleB, err := cs.GenerateKeypair(rngB)
	assertNoError(t, err)

	// Alice starts IK with a static key Bob no longer holds.
	alice, err := NewHandshakeState(Config{CipherSuite: cs, Random: rngA, Pattern: HandshakeIK, Initiator: true, StaticKeypair: staticA, PeerStatic: staleB.Public, PresharedKey: psk})
	assertNoError(t, err)
	bob, err := NewHandshakeState(Config{CipherSuite: cs, Random: rngB, Pattern: HandshakeIK, StaticKeypair: staticB, PresharedKey: psk})
	assertNoError(t, err)
	msg, _, _, err := alice.WriteMessage(nil, []byte("ik"))
	assertNoError(t, err)
	assertReadRejected(t, "IK message for a stale static key", bob, msg, authFailure(t, CipherChaChaPoly), alice.LocalEphemeral().Public)
	clear(msg) // The fallback key must not borrow the input buffer.
	assertBytes(t, bob.PeerEphemeral(), alice.LocalEphemeral().Public)
	bobFB, err := NewHandshakeState(Config{CipherSuite: cs, Random: rngB, Pattern: HandshakeXXfallback, Initiator: true, StaticKeypair: staticB, PeerEphemeral: bob.PeerEphemeral()})
	assertNoError(t, err)
	aliceFB, err := NewHandshakeState(Config{CipherSuite: cs, Random: rngA, Pattern: HandshakeXXfallback, StaticKeypair: staticA, EphemeralKeypair: alice.LocalEphemeral()})
	assertNoError(t, err)

	msg, _, _, err = bobFB.WriteMessage(nil, []byte("fallback"))
	assertNoError(t, err)
	payload, _, _, err := aliceFB.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(payload), "fallback")
	assertBytes(t, aliceFB.PeerStatic(), staticB.Public)

	msg, a1, a2, err := aliceFB.WriteMessage(nil, []byte("done"))
	assertNoError(t, err)
	payload, b1, b2, err := bobFB.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(payload), "done")
	assertBytes(t, bobFB.PeerStatic(), staticA.Public)
	assertBytes(t, aliceFB.ChannelBinding(), bobFB.ChannelBinding())
	for _, pair := range [][2]*CipherState{{b1, a1}, {a2, b2}} {
		ct, err := pair[0].Encrypt(nil, nil, []byte("transport"))
		assertNoError(t, err)
		pt, err := pair[1].Decrypt(nil, nil, ct)
		assertNoError(t, err)
		assertBytes(t, pt, []byte("transport"))
	}
}

func TestHandshakeFailedWrite(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)
	hs, err := NewHandshakeState(Config{
		CipherSuite: cs,
		Pattern:     HandshakeIN,
		Initiator:   true,
	})
	assertNoError(t, err)

	// IN generates an ephemeral before discovering the missing static key.
	_, _, _, err = hs.WriteMessage(nil, nil)
	assertError(t, err)
	if errors.Is(err, ErrHandshakeMessageRejected) {
		t.Fatalf("write failure reported as a rejected message: %v", err)
	}
	assertEqual(t, hs.MessageIndex(), 0)
	_, _, _, err = hs.WriteMessage(nil, nil)
	assertEqual(t, err, ErrHandshakeFailed)
	_, _, _, err = hs.ReadMessage(nil, nil)
	assertEqual(t, err, ErrHandshakeFailed)
}

func TestSetNonce(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA512)
	rngI := new(RandomInc)
	rngR := new(RandomInc)
	*rngR = 1

	hsI, _ := NewHandshakeState(Config{
		CipherSuite: cs,
		Random:      rngI,
		Pattern:     HandshakeNN,
		Initiator:   true,
	})
	hsR, _ := NewHandshakeState(Config{
		CipherSuite: cs,
		Random:      rngR,
		Pattern:     HandshakeNN,
		Initiator:   false,
	})

	msg, _, _, _ := hsI.WriteMessage(nil, nil)
	res, _, _, err := hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertLen(t, res, 0)

	msg, csR0, csR1, _ := hsR.WriteMessage(nil, nil)
	res, csI0, csI1, err := hsI.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertLen(t, res, 0)

	assertEqual(t, csI0.Nonce(), uint64(0))
	assertEqual(t, csI1.Nonce(), uint64(0))
	assertEqual(t, csR0.Nonce(), uint64(0))
	assertEqual(t, csR1.Nonce(), uint64(0))

	const n = 1234
	clientMessage := []byte("msg1")
	csI0.SetNonce(n)
	msg, err = csI0.Encrypt(nil, nil, clientMessage)
	assertNoError(t, err)
	// decrypt with incorrect nonce
	_, err = csR0.Decrypt(nil, nil, msg)
	assertError(t, err)
	// decrypt with correct nonce
	csR0.SetNonce(n)
	res, err = csR0.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), string(clientMessage))

	assertEqual(t, csI0.Nonce(), uint64(n+1))
	assertEqual(t, csI1.Nonce(), uint64(0))
	assertEqual(t, csR0.Nonce(), uint64(n+1))
	assertEqual(t, csR1.Nonce(), uint64(0))

	serverMessage := []byte("msg2")
	csR1.SetNonce(MaxNonce + 1)
	_, err = csR1.Encrypt(nil, nil, serverMessage)
	assertEqual(t, err, ErrMaxNonce)
}

func TestRekey(t *testing.T) {
	rng := new(RandomInc)

	clientStaticKeypair, _ := DH25519.GenerateKeypair(rng)
	clientConfig := Config{}
	clientConfig.CipherSuite = NewCipherSuite(DH25519, CipherChaChaPoly, HashBLAKE2b)
	clientConfig.Random = rng
	clientConfig.Pattern = HandshakeNN
	clientConfig.Initiator = true
	clientConfig.Prologue = []byte{0}
	clientConfig.StaticKeypair = clientStaticKeypair
	clientConfig.EphemeralKeypair, _ = DH25519.GenerateKeypair(rng)
	clientHs, _ := NewHandshakeState(clientConfig)

	serverStaticKeypair, _ := DH25519.GenerateKeypair(rng)
	serverConfig := Config{}
	serverConfig.CipherSuite = NewCipherSuite(DH25519, CipherChaChaPoly, HashBLAKE2b)
	serverConfig.Random = rng
	serverConfig.Pattern = HandshakeNN
	serverConfig.Initiator = false
	serverConfig.Prologue = []byte{0}
	serverConfig.StaticKeypair = serverStaticKeypair
	serverConfig.EphemeralKeypair, _ = DH25519.GenerateKeypair(rng)
	serverHs, _ := NewHandshakeState(serverConfig)

	clientHsMsg, _, _, _ := clientHs.WriteMessage(nil, nil)
	assertLen(t, clientHsMsg, 32)

	serverHsResult, _, _, err := serverHs.ReadMessage(nil, clientHsMsg)
	assertNoError(t, err)
	assertLen(t, serverHsResult, 0)

	serverHsMsg, csR0, csR1, _ := serverHs.WriteMessage(nil, nil)
	assertLen(t, serverHsMsg, 48)

	clientHsResult, csI0, csI1, err := clientHs.ReadMessage(nil, serverHsMsg)
	assertNoError(t, err)
	assertLen(t, clientHsResult, 0)

	clientMessage := []byte("hello")
	msg, err := csI0.Encrypt(nil, nil, clientMessage)
	assertNoError(t, err)
	res, err := csR0.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), string(clientMessage))

	oldK := csI0.k
	csI0.Rekey()
	assertNotEqual(t, csI0.k, oldK)
	csR0.Rekey()

	clientMessage = []byte("hello again")
	msg, err = csI0.Encrypt(nil, nil, clientMessage)
	assertNoError(t, err)
	res, err = csR0.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), string(clientMessage))

	serverMessage := []byte("bye")
	msg, err = csR1.Encrypt(nil, nil, serverMessage)
	assertNoError(t, err)
	res, err = csI1.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), string(serverMessage))

	preNonce := csR1.Nonce()

	csR1.Rekey()
	csI1.Rekey()

	postNonce := csR1.Nonce()
	assertEqual(t, postNonce, preNonce)

	serverMessage = []byte("bye bye")
	msg, err = csR1.Encrypt(nil, nil, serverMessage)
	assertNoError(t, err)
	res, err = csI1.Decrypt(nil, nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), string(serverMessage))

	// only rekey one side, test for failure
	csR1.Rekey()
	serverMessage = []byte("bye again")
	msg, err = csR1.Encrypt(nil, nil, serverMessage)
	assertNoError(t, err)
	res, err = csI1.Decrypt(nil, nil, msg)
	assertError(t, err)
	assertNotEqual(t, string(res), string(serverMessage))

	// check nonce overflow handling
	csI1.n = math.MaxUint64
	msg, err = csI1.Encrypt(nil, nil, nil)
	assertEqual(t, err, ErrMaxNonce)
	if msg != nil {
		t.Fatalf("got %x, want nil", msg)
	}
	msg, err = csI1.Decrypt(nil, nil, nil)
	assertEqual(t, err, ErrMaxNonce)
	if msg != nil {
		t.Fatalf("got %x, want nil", msg)
	}
}

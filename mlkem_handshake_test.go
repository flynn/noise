package noise

import (
	"bytes"
	"errors"
	"testing"
)

func runMLKEMTwoMessageHandshake(tb testing.TB, initiator, responder Config, buf []byte) (*HandshakeState, *HandshakeState) {
	tb.Helper()
	i, err := NewKEMHandshakeState(KEMPatternNK, initiator)
	if err != nil {
		tb.Fatal(err)
	}
	r, err := NewKEMHandshakeState(KEMPatternNK, responder)
	if err != nil {
		tb.Fatal(err)
	}
	msg, _, _, err := i.WriteMessage(buf, nil)
	if err != nil {
		tb.Fatal(err)
	}
	if _, _, _, err := r.ReadMessage(nil, msg); err != nil {
		tb.Fatal(err)
	}
	msg, r0, r1, err := r.WriteMessage(buf, nil)
	if err != nil {
		tb.Fatal(err)
	}
	_, i0, i1, err := i.ReadMessage(nil, msg)
	if err != nil {
		tb.Fatal(err)
	}
	if i0 == nil || i1 == nil || r0 == nil || r1 == nil || i0.k != r0.k || i1.k != r1.k {
		tb.Fatal("handshake did not produce matching transport keys")
	}
	return i, r
}

func TestMLKEMHandshakeRejectsCustomRandom(t *testing.T) {
	for _, kem := range []KEM{MLKEM768, MLKEM1024.WithDH(P521)} {
		t.Run(kem.Name(), func(t *testing.T) {
			hs, err := NewKEMHandshakeState(KEMPatternNN, Config{
				CipherSuite: NewKEMCipherSuite(kem, CipherChaChaPoly, HashSHA256),
				Random:      bytes.NewReader(nil),
			})
			if hs != nil || err == nil || err.Error() != "noise: Config.Random is not supported for ML-KEM handshakes" {
				t.Fatalf("NewKEMHandshakeState returned state=%v, error=%v; want nil state and Config.Random error", hs, err)
			}
		})
	}
}

func TestMLKEMLocalEphemeralIsZero(t *testing.T) {
	for _, kem := range []KEM{MLKEM768, MLKEM1024.WithDH(P521)} {
		t.Run(kem.Name(), func(t *testing.T) {
			suite := NewKEMCipherSuite(kem, CipherAESGCM, HashSHA256)
			i, err := NewKEMHandshakeState(KEMPatternNN, Config{
				CipherSuite:      suite,
				Initiator:        true,
				EphemeralKeypair: DHKey{Public: make([]byte, 0, 1), Private: make([]byte, 0, 1)},
			})
			if err != nil {
				t.Fatal(err)
			}
			r, err := NewKEMHandshakeState(KEMPatternNN, Config{CipherSuite: suite})
			if err != nil {
				t.Fatal(err)
			}
			checkEmpty := func() {
				t.Helper()
				if key := i.LocalEphemeral(); key.Public != nil || key.Private != nil {
					t.Fatal("LocalEphemeral did not return the zero DHKey")
				}
			}
			checkEmpty()
			first, _, _, err := i.WriteMessage(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			checkEmpty()
			if _, _, _, err := r.ReadMessage(nil, first); err != nil {
				t.Fatal(err)
			}
			second, r0, r1, err := r.WriteMessage(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, i0, i1, err := i.ReadMessage(nil, second)
			if err != nil {
				t.Fatal(err)
			}
			if i0 == nil || i1 == nil || r0 == nil || r1 == nil || i0.k != r0.k || i1.k != r1.k {
				t.Fatal("handshake did not produce matching transport keys")
			}
			checkEmpty()
		})
	}
}

func TestMLKEMHandshakeRejectedRead(t *testing.T) {
	kem := MLKEM1024.WithDH(P521)
	suite := NewKEMCipherSuite(kem, CipherChaChaPoly, HashSHA256)
	static, err := kem.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	i, err := NewKEMHandshakeState(KEMPatternNX1, Config{CipherSuite: suite, Initiator: true})
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewKEMHandshakeState(KEMPatternNX1, Config{CipherSuite: suite, StaticKeypair: static})
	if err != nil {
		t.Fatal(err)
	}
	first, _, _, err := i.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := r.ReadMessage(nil, first); err != nil {
		t.Fatal(err)
	}
	second, _, _, err := r.WriteMessage(nil, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}

	// The message has a clear KEM ciphertext, an encrypted static key, and
	// an encrypted payload. Try both a short static field and a missing tag byte.
	for _, n := range []int{kem.ciphertextLen() + 1, len(second) - len("payload") - 1} {
		if _, _, _, err := i.ReadMessage(nil, second[:n]); !errors.Is(err, ErrShortMessage) {
			t.Fatalf("short read (%d bytes): got %v, want ErrShortMessage", n, err)
		}
	}
	payload, _, _, err := i.ReadMessage(nil, second)
	if err != nil || string(payload) != "payload" || !bytes.Equal(i.PeerStatic(), static.Public) {
		t.Fatalf("retry with full message: payload %q, error %v", payload, err)
	}
	third, i1, i2, err := i.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The final message is rejected without completing the handshake, and the
	// genuine message can then be read at the same step.
	assertReadRejected(t, "tampered final message", r, flipByte(-1)(bytes.Clone(third)), authFailure(t, CipherChaChaPoly))
	if _, r1, r2, err := r.ReadMessage(nil, third); err != nil || r1 == nil || r2 == nil {
		t.Fatalf("genuine final message after rejection: cipher states %v, %v, error %v", r1, r2, err)
	} else {
		for _, pair := range [][2]*CipherState{{i1, r1}, {r2, i2}} {
			ct, err := pair[0].Encrypt(nil, nil, []byte("transport"))
			assertNoError(t, err)
			pt, err := pair[1].Decrypt(nil, nil, ct)
			assertNoError(t, err)
			assertBytes(t, pt, []byte("transport"))
		}
	}
	if !bytes.Equal(i.ChannelBinding(), r.ChannelBinding()) {
		t.Fatal("channel bindings differ after retry")
	}
}

type faultyHybridDH struct {
	KEMDH
	secret []byte
	err    error
}

func (d faultyHybridDH) DH(_, _ []byte) ([]byte, error) { return d.secret, d.err }

func TestMLKEMReadClassifiesProviderErrors(t *testing.T) {
	providerErr := errors.New("hybrid provider unavailable")
	peerErr := &PeerDHError{Err: errors.New("invalid hybrid peer key")}
	for _, dh := range []faultyHybridDH{
		{KEMDH: P384, err: providerErr},
		{KEMDH: P384, secret: []byte{1}},
		{KEMDH: P384, err: peerErr},
	} {
		i, err := NewKEMHandshakeState(KEMPatternNN, Config{
			CipherSuite: NewKEMCipherSuite(MLKEM768.WithDH(dh), CipherChaChaPoly, HashSHA256),
			Initiator:   true,
		})
		assertNoError(t, err)
		r, err := NewKEMHandshakeState(KEMPatternNN, Config{
			CipherSuite: NewKEMCipherSuite(MLKEM768.WithDH(P384), CipherChaChaPoly, HashSHA256),
		})
		assertNoError(t, err)
		first, _, _, err := i.WriteMessage(nil, nil)
		assertNoError(t, err)
		_, _, _, err = r.ReadMessage(nil, first)
		assertNoError(t, err)
		second, _, _, err := r.WriteMessage(nil, nil)
		assertNoError(t, err)
		before := viewHandshake(i)
		_, _, _, err = i.ReadMessage(nil, second)
		wantRejected := dh.err == peerErr
		if err == nil || errors.Is(err, ErrHandshakeMessageRejected) != wantRejected || (dh.err != nil && !errors.Is(err, dh.err)) {
			t.Fatalf("unexpected hybrid read error: %v", err)
		}
		assertSameView(t, "hybrid provider failure", viewHandshake(i), before)
	}
}

func TestMLKEMHybridProviderWriteFailureIsTerminal(t *testing.T) {
	cause := errors.New("hybrid provider unavailable")
	initiatorSuite := NewKEMCipherSuite(MLKEM768.WithDH(P384), CipherChaChaPoly, HashSHA256)
	responderSuite := NewKEMCipherSuite(MLKEM768.WithDH(faultyHybridDH{KEMDH: P384, err: cause}), CipherChaChaPoly, HashSHA256)
	i, err := NewKEMHandshakeState(KEMPatternNN, Config{CipherSuite: initiatorSuite, Initiator: true})
	assertNoError(t, err)
	r, err := NewKEMHandshakeState(KEMPatternNN, Config{CipherSuite: responderSuite})
	assertNoError(t, err)
	first, _, _, err := i.WriteMessage(nil, nil)
	assertNoError(t, err)
	_, _, _, err = r.ReadMessage(nil, first)
	assertNoError(t, err)
	if _, _, _, err := r.WriteMessage(nil, nil); !errors.Is(err, cause) || errors.Is(err, ErrHandshakeMessageRejected) {
		t.Fatalf("failed write: got %v, want provider error", err)
	}
	if _, _, _, err := r.WriteMessage(nil, nil); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("write after failure: got %v, want ErrHandshakeFailed", err)
	}
	if _, _, _, err := r.ReadMessage(nil, first); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("read after failure: got %v, want ErrHandshakeFailed", err)
	}
}

func TestMLKEMHandshakeMessageLimit(t *testing.T) {
	kem := MLKEM768.WithDH(P384)
	suite := NewKEMCipherSuite(kem, CipherAESGCM, HashSHA256)
	static, err := kem.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	c := Config{CipherSuite: suite, PresharedKey: make([]byte, 32)}
	iConfig := c
	iConfig.Initiator, iConfig.PeerStatic = true, static.Public
	i, err := NewKEMHandshakeState(KEMPatternN, iConfig)
	if err != nil {
		t.Fatal(err)
	}
	c.StaticKeypair = static
	r, err := NewKEMHandshakeState(KEMPatternN, c)
	if err != nil {
		t.Fatal(err)
	}
	// psk0 gives skem an AEAD tag, in addition to the nonce and payload tag.
	payload := make([]byte, MaxMsgLen-16-kem.ciphertextLen()-16-16+1)
	if _, _, _, err := i.WriteMessage(nil, payload); !errors.Is(err, ErrMessageTooLong) {
		t.Fatalf("oversize write: got %v, want ErrMessageTooLong", err)
	}
	wire, _, _, err := i.WriteMessage(nil, payload[:len(payload)-1])
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) != MaxMsgLen {
		t.Fatalf("wire length: got %d, want %d", len(wire), MaxMsgLen)
	}
	if _, _, _, err := r.ReadMessage(nil, append(bytes.Clone(wire), 0)); !errors.Is(err, ErrMessageTooLong) {
		t.Fatalf("oversize read: got %v, want ErrMessageTooLong", err)
	}
	if _, _, _, err := r.ReadMessage(nil, wire); err != nil {
		t.Fatal(err)
	}
}

func TestMLKEMResponderPSKNonceMessageLimit(t *testing.T) {
	kem := MLKEM768.WithDH(P384)
	// NNpsk2 sends ekem, then the nonce immediately after psk, then the
	// encrypted payload (which carries a tag even when empty).
	overhead := kem.ciphertextLen() + 16 + 16
	for _, tc := range []struct {
		name string
		size int
	}{
		{"empty", 0},
		{"maximum", MaxMsgLen - overhead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				CipherSuite:           NewKEMCipherSuite(kem, CipherAESGCM, HashSHA256),
				PresharedKey:          make([]byte, 32),
				PresharedKeyPlacement: 2,
			}
			r, err := NewKEMHandshakeState(KEMPatternNN, cfg)
			assertNoError(t, err)
			cfg.Initiator = true
			i, err := NewKEMHandshakeState(KEMPatternNN, cfg)
			assertNoError(t, err)
			first, _, _, err := i.WriteMessage(nil, nil)
			assertNoError(t, err)
			_, _, _, err = r.ReadMessage(nil, first)
			assertNoError(t, err)
			if _, _, _, err := r.WriteMessage(nil, make([]byte, MaxMsgLen-overhead+1)); !errors.Is(err, ErrMessageTooLong) {
				t.Fatalf("oversized response: got %v, want ErrMessageTooLong", err)
			}
			payload := make([]byte, tc.size)
			wire, r0, r1, err := r.WriteMessage(nil, payload)
			assertNoError(t, err)
			assertLen(t, wire, overhead+len(payload))
			if tc.size == 0 {
				assertReadRejected(t, "truncated response", i, wire[:len(wire)-1], ErrShortMessage)
			}
			got, i0, i1, err := i.ReadMessage(nil, wire)
			assertNoError(t, err)
			assertBytes(t, got, payload)
			if i0 == nil || i1 == nil || r0 == nil || r1 == nil || i0.k != r0.k || i1.k != r1.k {
				t.Fatal("handshake did not produce matching transport keys")
			}
		})
	}
}

func TestMLKEMHandshakeRejectsUnsupportedPatterns(t *testing.T) {
	suite := NewKEMCipherSuite(MLKEM768, CipherChaChaPoly, HashSHA256)
	for _, pattern := range []KEMPattern{"", "IK", "KK", "XX", "XXfallback"} {
		if _, err := NewKEMHandshakeState(pattern, Config{CipherSuite: suite}); err == nil {
			t.Errorf("accepted unsupported pattern %q", pattern)
		}
	}
	if _, err := NewKEMHandshakeState(KEMPatternNN, Config{CipherSuite: suite, Pattern: HandshakeNN}); err == nil {
		t.Error("accepted conflicting Config.Pattern")
	}
	classical := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	if _, err := NewKEMHandshakeState(KEMPatternNN, Config{CipherSuite: classical}); err == nil {
		t.Error("accepted classical suite in ML-KEM constructor")
	}
	if _, err := NewHandshakeState(Config{CipherSuite: suite, Pattern: HandshakeNN}); err == nil {
		t.Error("accepted ML-KEM suite in classical constructor")
	}
}

func TestClassicalHandshakeRejectsUnsupportedTokens(t *testing.T) {
	suite := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	for name, pattern := range map[string]HandshakePattern{
		"initiator pre-message dh":  {Name: "bad", InitiatorPreMessages: []MessagePattern{MessagePatternDHEE}, Messages: [][]MessagePattern{{MessagePatternE}}},
		"responder pre-message psk": {Name: "bad", ResponderPreMessages: []MessagePattern{MessagePatternPSK}, Messages: [][]MessagePattern{{MessagePatternE}}},
		"responder pre-message kem": {Name: "bad", ResponderPreMessages: []MessagePattern{messagePatternSKEM}, Messages: [][]MessagePattern{{MessagePatternE}}},
		"ekem flight":               {Name: "bad", Messages: [][]MessagePattern{{MessagePatternE}, {messagePatternEKEM}}},
		"skem flight":               {Name: "bad", ResponderPreMessages: []MessagePattern{MessagePatternS}, Messages: [][]MessagePattern{{MessagePatternE, messagePatternSKEM}}},
		"r flight":                  {Name: "bad", Messages: [][]MessagePattern{{MessagePatternE, messagePatternR}}},
		"negative token":            {Name: "bad", Messages: [][]MessagePattern{{MessagePattern(-1)}}},
		"manual psk flight":         {Name: "bad", Messages: [][]MessagePattern{{MessagePatternPSK, MessagePatternE}}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, initiator := range []bool{true, false} {
				hs, err := NewHandshakeState(Config{CipherSuite: suite, Pattern: pattern, Initiator: initiator})
				if hs != nil || err == nil {
					t.Fatalf("NewHandshakeState(initiator=%v) returned state=%v, error=%v; want rejection", initiator, hs, err)
				}
			}
		})
	}
}

func ExampleKEM_PrepareStaticKey() {
	kem := MLKEM768
	key, err := kem.GenerateKeypair()
	if err != nil {
		panic(err)
	}
	identity, err := kem.PrepareStaticKey(key.Private)
	if err != nil {
		panic(err)
	}

	// Reuse this configuration for each new responder handshake.
	config := Config{
		CipherSuite: identity.CipherSuite(CipherAESGCM, HashSHA256),
	}
	if _, err := NewKEMHandshakeState(KEMPatternNK, config); err != nil {
		panic(err)
	}
	// Output:
}

func TestMLKEMPreparedStaticKey(t *testing.T) {
	for _, kem := range []KEM{MLKEM768, MLKEM1024.WithDH(P521)} {
		t.Run(kem.Name(), func(t *testing.T) {
			raw, err := kem.GenerateKeypair()
			if err != nil {
				t.Fatal(err)
			}
			identity, err := kem.PrepareStaticKey(raw.Private)
			if err != nil {
				t.Fatal(err)
			}
			clear(raw.Private) // Preparation must not borrow the private input.
			pub := identity.PublicKey()
			if !bytes.Equal(pub, raw.Public) {
				t.Fatal("prepared public key differs from generated key")
			}
			clear(pub) // The caller must not be able to modify the identity.
			if !bytes.Equal(identity.PublicKey(), raw.Public) {
				t.Fatal("PublicKey returned an alias")
			}

			rc := Config{CipherSuite: identity.CipherSuite(CipherAESGCM, HashSHA256)}
			if kem.dh != nil {
				want := identity.identity.parsed.dh
				if want == nil {
					t.Fatal("identity did not retain the hybrid DH key")
				}
				for range 2 {
					hs, err := NewKEMHandshakeState(KEMPatternNK, rc)
					assertNoError(t, err)
					if hs.kemKeys.localStatic.dh != want {
						t.Fatal("handshake did not reuse the prepared hybrid DH key")
					}
				}
			}
			ic := Config{CipherSuite: NewKEMCipherSuite(kem, CipherAESGCM, HashSHA256), Initiator: true, PeerStatic: raw.Public}
			for range 4 {
				t.Run("shared identity", func(t *testing.T) {
					t.Parallel()
					i, r := runMLKEMTwoMessageHandshake(t, ic, rc, nil)
					if !bytes.Equal(i.ChannelBinding(), r.ChannelBinding()) {
						t.Fatal("channel bindings differ")
					}
				})
			}
		})
	}
}

func TestMLKEMPreparedStaticKeyRejectsInvalidConfig(t *testing.T) {
	kem := MLKEM768
	if _, err := kem.PrepareStaticKey(nil); err == nil {
		t.Fatal("accepted an invalid private key")
	}
	raw, err := kem.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := kem.PrepareStaticKey(raw.Private)
	if err != nil {
		t.Fatal(err)
	}
	suite := identity.CipherSuite(CipherAESGCM, HashSHA256)
	if _, err := NewKEMHandshakeState(KEMPatternNK, Config{CipherSuite: suite, StaticKeypair: raw}); err == nil {
		t.Fatal("accepted conflicting raw static key")
	}
	if _, err := NewKEMHandshakeState(KEMPatternNN, Config{CipherSuite: suite}); err == nil {
		t.Fatal("accepted prepared key for pattern without local static key")
	}
}

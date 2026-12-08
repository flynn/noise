package noise

import (
	"crypto/rand"
	"testing"
)

func BenchmarkHandshake(b *testing.B) {
	for _, p := range []HandshakePattern{HandshakeNN, HandshakeXX, HandshakeIK, HandshakeIX} {
		for _, cs := range []CipherSuite{
			NewCipherSuite(DH25519, CipherChaChaPoly, HashBLAKE2s),
			NewCipherSuite(DH25519, CipherAESGCM, HashSHA256),
		} {
			b.Run(p.Name+"/"+string(cs.Name()), func(b *testing.B) {
				benchmarkHandshake(b, cs, p)
			})
		}
	}
}

// benchmarkHandshake measures both sides of a complete handshake.
func benchmarkHandshake(b *testing.B, cs CipherSuite, p HandshakePattern) {
	is, err := cs.GenerateKeypair(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	rs, err := cs.GenerateKeypair(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	ic := Config{CipherSuite: cs, Pattern: p, Initiator: true, StaticKeypair: is}
	rc := Config{CipherSuite: cs, Pattern: p, StaticKeypair: rs}
	if len(p.ResponderPreMessages) > 0 {
		ic.PeerStatic = rs.Public
	}
	if len(p.InitiatorPreMessages) > 0 {
		rc.PeerStatic = is.Public
	}
	msgBuf := make([]byte, 0, 1024)
	payloadBuf := make([]byte, 0, 1024)
	b.ReportAllocs()
	for b.Loop() {
		hi, err := NewHandshakeState(ic)
		if err != nil {
			b.Fatal(err)
		}
		hr, err := NewHandshakeState(rc)
		if err != nil {
			b.Fatal(err)
		}
		w, r := hi, hr
		for {
			msg, cs1, _, err := w.WriteMessage(msgBuf[:0], nil)
			if err != nil {
				b.Fatal(err)
			}
			if _, _, _, err := r.ReadMessage(payloadBuf[:0], msg); err != nil {
				b.Fatal(err)
			}
			if cs1 != nil {
				break
			}
			w, r = r, w
		}
	}
}

func BenchmarkMLKEMStaticKey(b *testing.B) {
	for _, kem := range []KEM{MLKEM768, MLKEM1024, MLKEM768.WithDH(P384), MLKEM1024.WithDH(P521)} {
		key, err := kem.GenerateKeypair()
		if err != nil {
			b.Fatal(err)
		}
		identity, err := kem.PrepareStaticKey(key.Private)
		if err != nil {
			b.Fatal(err)
		}
		suite := NewKEMCipherSuite(kem, CipherAESGCM, HashSHA256)
		initiator := Config{CipherSuite: suite, Initiator: true, PeerStatic: key.Public}
		for _, tc := range []struct {
			name   string
			config Config
		}{
			{"raw", Config{CipherSuite: suite, StaticKeypair: key}},
			{"prepared", Config{CipherSuite: identity.CipherSuite(CipherAESGCM, HashSHA256)}},
		} {
			b.Run(kem.Name()+"/"+tc.name, func(b *testing.B) {
				buf := make([]byte, 0, 8192)
				b.ReportAllocs()
				for b.Loop() {
					runMLKEMTwoMessageHandshake(b, initiator, tc.config, buf)
				}
			})
		}
	}
}

func BenchmarkMLKEMHandshake(b *testing.B) {
	for _, tc := range []struct {
		kem     KEM
		pattern KEMPattern
	}{
		{MLKEM768, KEMPatternNN},
		{MLKEM768, KEMPatternNK},
		{MLKEM768.WithDH(P384), KEMPatternNN},
		{MLKEM1024.WithDH(P521), KEMPatternNN},
	} {
		b.Run(tc.kem.Name()+"/"+string(tc.pattern), func(b *testing.B) {
			suite := NewKEMCipherSuite(tc.kem, CipherAESGCM, HashSHA256)
			initiator := Config{CipherSuite: suite, Initiator: true}
			responder := Config{CipherSuite: suite}
			if tc.pattern == KEMPatternNK {
				key, err := tc.kem.GenerateKeypair()
				if err != nil {
					b.Fatal(err)
				}
				initiator.PeerStatic, responder.StaticKeypair = key.Public, key
			}
			buf := make([]byte, 0, 8192)
			b.ReportAllocs()
			for b.Loop() {
				i, err := NewKEMHandshakeState(tc.pattern, initiator)
				if err != nil {
					b.Fatal(err)
				}
				r, err := NewKEMHandshakeState(tc.pattern, responder)
				if err != nil {
					b.Fatal(err)
				}
				msg, _, _, err := i.WriteMessage(buf, nil)
				if err != nil {
					b.Fatal(err)
				}
				if _, _, _, err := r.ReadMessage(nil, msg); err != nil {
					b.Fatal(err)
				}
				msg, _, _, err = r.WriteMessage(buf, nil)
				if err != nil {
					b.Fatal(err)
				}
				if _, _, _, err := i.ReadMessage(nil, msg); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

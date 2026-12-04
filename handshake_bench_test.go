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

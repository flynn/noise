package noise

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

// wrappedDH hides DH25519 behind another type, so a handshake calls the
// DHFunc methods instead of preparing its keys.
type wrappedDH struct{ DHFunc }

// handshakeTranscript runs a full handshake with deterministic keys and
// returns every message followed by the final handshake hash.
func handshakeTranscript(t *testing.T, cs CipherSuite, p HandshakePattern, psk []byte, wantPrepared bool) [][]byte {
	t.Helper()
	rngI, rngR := new(RandomInc), new(RandomInc)
	*rngR = 100
	is, _ := cs.GenerateKeypair(rngI)
	rs, _ := cs.GenerateKeypair(rngR)
	ic := Config{CipherSuite: cs, Random: rngI, Pattern: p, Initiator: true, StaticKeypair: is, PresharedKey: psk}
	rc := Config{CipherSuite: cs, Random: rngR, Pattern: p, StaticKeypair: rs, PresharedKey: psk}
	if slices.Contains(p.ResponderPreMessages, MessagePatternS) {
		ic.PeerStatic = rs.Public
	}
	if slices.Contains(p.InitiatorPreMessages, MessagePatternS) {
		rc.PeerStatic = is.Public
	}
	// XXfallback starts with the responder's ephemeral key from the failed
	// first handshake, so that key comes from the configuration rather than
	// being generated during the handshake.
	if slices.Contains(p.ResponderPreMessages, MessagePatternE) {
		re, _ := cs.GenerateKeypair(rngR)
		rc.EphemeralKeypair = re
		ic.PeerEphemeral = re.Public
	}
	hi, err := NewHandshakeState(ic)
	assertNoError(t, err)
	hr, err := NewHandshakeState(rc)
	assertNoError(t, err)

	var transcript [][]byte
	w, r := hi, hr
	for i := 0; ; i++ {
		msg, cs1, _, err := w.WriteMessage(nil, []byte{byte(i)})
		assertNoError(t, err)
		payload, _, _, err := r.ReadMessage(nil, msg)
		assertNoError(t, err)
		assertBytes(t, payload, []byte{byte(i)})
		transcript = append(transcript, msg)
		if cs1 != nil {
			break
		}
		w, r = r, w
	}
	assertBytes(t, hi.ChannelBinding(), hr.ChannelBinding())
	// Every pattern generates the initiator's ephemeral key.
	_, prepared := hi.eKey.(x25519PrivateKey)
	assertEqual(t, prepared, wantPrepared)
	return append(transcript, hi.ChannelBinding())
}

// TestX25519KeyReuse checks that handshakes using DH25519 through
// NewCipherSuite, which prepare each local key once, produce exactly the same
// messages as handshakes that call the DHFunc methods.
func TestX25519KeyReuse(t *testing.T) {
	patterns := []HandshakePattern{
		HandshakeNN, HandshakeKN, HandshakeNK, HandshakeKK, HandshakeNX,
		HandshakeKX, HandshakeXN, HandshakeIN, HandshakeXK, HandshakeIK,
		HandshakeXX, HandshakeXXfallback, HandshakeIX, HandshakeN, HandshakeK,
		HandshakeX,
	}
	psk := bytes.Repeat([]byte{7}, 32)
	for _, p := range patterns {
		for _, psk := range [][]byte{nil, psk} {
			name := p.Name
			if psk != nil {
				name += "/psk0"
			}
			t.Run(name, func(t *testing.T) {
				fast := handshakeTranscript(t, NewCipherSuite(DH25519, CipherChaChaPoly, HashBLAKE2s), p, psk, true)
				slow := handshakeTranscript(t, NewCipherSuite(wrappedDH{DH25519}, CipherChaChaPoly, HashBLAKE2s), p, psk, false)
				assertLen(t, fast, len(slow))
				for i := range fast {
					assertBytes(t, fast[i], slow[i])
				}
			})
		}
	}
}

// TestX25519EphemeralKept checks that a generated ephemeral key is kept from
// generation and reused by the DH operations that follow.
func TestX25519EphemeralKept(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashBLAKE2s)
	hi, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNN, Initiator: true})
	assertNoError(t, err)
	hr, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNN})
	assertNoError(t, err)

	msg, _, _, err := hi.WriteMessage(nil, nil)
	assertNoError(t, err)
	kept, ok := hi.eKey.(x25519PrivateKey)
	if !ok {
		t.Fatalf("generated ephemeral key was not prepared: %T", hi.eKey)
	}
	assertBytes(t, kept.key.PublicKey().Bytes(), hi.e.Public)

	_, _, _, err = hr.ReadMessage(nil, msg)
	assertNoError(t, err)
	msg, _, _, err = hr.WriteMessage(nil, nil)
	assertNoError(t, err)
	_, _, _, err = hi.ReadMessage(nil, msg) // ee
	assertNoError(t, err)
	if hi.eKey.(x25519PrivateKey).key != kept.key {
		t.Fatal("ephemeral key was prepared again")
	}
}

// TestStaticKeyPreparedOnUse checks that a static key is prepared when it is
// first used in a DH, not when the handshake is created, so an invalid
// private key is reported by the message that uses it, as before.
func TestStaticKeyPreparedOnUse(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashBLAKE2s)
	rs, err := cs.GenerateKeypair(nil)
	assertNoError(t, err)
	hi, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNK, Initiator: true, PeerStatic: rs.Public})
	assertNoError(t, err)
	bad := DHKey{Private: rs.Private[:31], Public: rs.Public}
	hr, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNK, StaticKeypair: bad})
	assertNoError(t, err)

	msg, _, _, err := hi.WriteMessage(nil, nil)
	assertNoError(t, err)
	_, _, _, err = hr.ReadMessage(nil, msg) // es
	assertError(t, err)
	if hr.sKey != nil {
		t.Fatalf("invalid static key was stored: %T", hr.sKey)
	}
}

// errDH is a DH function whose DH always fails.
type errDH struct{ DHFunc }

var errDHFailed = errors.New("DH failed")

func (errDH) DH(privkey, pubkey []byte) ([]byte, error) { return nil, errDHFailed }

// TestDHFuncErrorReturned checks that an error from a DH function without a
// prepared form is returned unchanged.
func TestDHFuncErrorReturned(t *testing.T) {
	cs := NewCipherSuite(errDH{DH25519}, CipherChaChaPoly, HashBLAKE2s)
	hi, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNN, Initiator: true})
	assertNoError(t, err)
	hr, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNN})
	assertNoError(t, err)

	msg, _, _, err := hi.WriteMessage(nil, nil)
	assertNoError(t, err)
	_, _, _, err = hr.ReadMessage(nil, msg)
	assertNoError(t, err)
	_, _, _, err = hr.WriteMessage(nil, nil) // ee
	if !errors.Is(err, errDHFailed) {
		t.Fatalf("got error %v, want %v", err, errDHFailed)
	}
}

// TestDH25519Prepared checks that a prepared X25519 key gives the same
// results and errors as DH25519.DH.
func TestDH25519Prepared(t *testing.T) {
	a, err := DH25519.GenerateKeypair(nil)
	assertNoError(t, err)
	b, err := DH25519.GenerateKeypair(nil)
	assertNoError(t, err)

	k, err := dh25519{}.prepare(a.Private)
	assertNoError(t, err)
	got, err := k.DH(b.Public)
	assertNoError(t, err)
	want, err := DH25519.DH(a.Private, b.Public)
	assertNoError(t, err)
	assertBytes(t, got, want)

	// The wrong length of private or public key is rejected.
	_, err = dh25519{}.prepare(a.Private[:31])
	assertError(t, err)
	_, err = k.DH(b.Public[:31])
	assertError(t, err)

	// A low-order peer key, which gives an all-zero result, is rejected.
	_, err = k.DH(make([]byte, 32))
	assertError(t, err)
}

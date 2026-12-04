package noise

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestDH25519RFC7748 checks the Diffie-Hellman example from RFC 7748, section 6.1.
func TestDH25519RFC7748(t *testing.T) {
	alicePriv := mustDecodeHex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	alicePub := mustDecodeHex(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	bobPriv := mustDecodeHex(t, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	bobPub := mustDecodeHex(t, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
	shared := mustDecodeHex(t, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

	alice, err := DH25519.GenerateKeypair(bytes.NewReader(alicePriv))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(alice.Public, alicePub) {
		t.Fatalf("alice public key: got %x, want %x", alice.Public, alicePub)
	}

	for _, tc := range []struct {
		name      string
		priv, pub []byte
	}{
		{"alice", alicePriv, bobPub},
		{"bob", bobPriv, alicePub},
	} {
		got, err := DH25519.DH(tc.priv, tc.pub)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !bytes.Equal(got, shared) {
			t.Fatalf("%s: got %x, want %x", tc.name, got, shared)
		}
	}
}

func TestDH25519RejectsLowOrderPoint(t *testing.T) {
	priv := mustDecodeHex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	if _, err := DH25519.DH(priv, make([]byte, 32)); err == nil {
		t.Fatal("expected an error for an all-zero public key")
	}
}

func TestDH25519RejectsBadLengths(t *testing.T) {
	key, err := DH25519.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DH25519.DH(key.Private[:31], key.Public); err == nil {
		t.Fatal("expected an error for a short private key")
	}
	if _, err := DH25519.DH(key.Private, key.Public[:31]); err == nil {
		t.Fatal("expected an error for a short public key")
	}
}

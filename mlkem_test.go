package noise

import (
	"bytes"
	"crypto/elliptic"
	"crypto/mlkem"
	"errors"
	"math/big"
	"math/rand/v2"
	"testing"
)

func TestMLKEMWithDHRejectsNil(t *testing.T) {
	defer func() {
		if got := recover(); got != "noise: nil hybrid DH provider" {
			t.Errorf("WithDH(nil) panicked with %v, want nil-provider error", got)
		}
	}()
	MLKEM768.WithDH(P384).WithDH(nil)
}

func TestKEMDHCompactPublicRFC5903(t *testing.T) {
	// RFC 5903 §§8.2 and 8.3 list each private scalar and its public X
	// coordinate separately. The latter is the RFC 6090 compact encoding.
	for _, tt := range []struct {
		dh      KEMDH
		party   string
		private string
		publicX string
	}{
		{
			P384, "initiator",
			"099f3c7034d4a2c699884d73a375a67f7624ef7c6b3c0f160647b67414dce655" +
				"e35b538041e649ee3faef896783ab194",
			"667842d7d180ac2cde6f74f37551f55755c7645c20ef73e31634fe72b4c55ee6" +
				"de3ac808acb4bdb4c88732aee95f41aa",
		},
		{
			P384, "responder",
			"41cb0779b4bdb85d47846725fbec3c9430fab46cc8dc5060855cc9bda0aa2942" +
				"e0308312916b8ed2960e4bd55a7448fc",
			"e558dbef53eecde3d3fccfc1aea08a89a987475d12fd950d83cfa41732bc509d" +
				"0d1ac43a0336def96fda41d0774a3571",
		},
		{
			P521, "initiator",
			"0037ade9319a89f4dabdb3ef411aaccca5123c61acab57b5393dce47608172a0" +
				"95aa85a30fe1c2952c6771d937ba9777f5957b2639bab072462f68c27a57382d4a52",
			"0015417e84dbf28c0ad3c278713349dc7df153c897a1891bd98bab4357c9ecbe" +
				"e1e3bf42e00b8e380aeae57c2d107564941885942af5a7f4601723c4195d176ced3e",
		},
		{
			P521, "responder",
			"0145ba99a847af43793fdd0e872e7cdfa16be30fdc780f97bccc3f078380201e" +
				"9c677d600b343757a3bdbf2a3163e4c2f869cca7458aa4a4effc311f5cb151685eb9",
			"00d0b3975ac4b799f5bea16d5e13e9af971d5e9b984c9f39728b5e5739735a21" +
				"9b97c356436adc6e95bb0352f6be64a6c2912d4ef2d0433ced2b6171640012d9460f",
		},
	} {
		t.Run(tt.dh.DHName()+"/"+tt.party, func(t *testing.T) {
			want := mustDecodeHex(t, tt.publicX)
			got, err := tt.dh.PublicKey(mustDecodeHex(t, tt.private))
			assertNoError(t, err)
			assertBytes(t, got, want)
			assertNoError(t, tt.dh.ValidatePublicKey(want))
		})
	}
}

func TestKEMDHCompactPublicMatchesECDH(t *testing.T) {
	for _, dh := range []KEMDH{P384, P521} {
		t.Run(dh.DHName(), func(t *testing.T) {
			curve, encoding := dh.curves()
			rng := rand.NewChaCha8([32]byte{1})
			n := dh.PrivateKeyLen()
			scalar := make([]byte, n)
			var leadingZero bool
			var prefixes [2]bool
			for i := range 2048 {
				// Sample a nonzero scalar below the curve order.
				for {
					_, _ = rng.Read(scalar)
					scalar[0] &= 0xff >> (8*n - encoding.Params().BitSize)
					d := new(big.Int).SetBytes(scalar)
					if d.Sign() != 0 && d.Cmp(encoding.Params().N) < 0 {
						break
					}
				}
				key, err := curve.NewPrivateKey(scalar)
				if err != nil {
					t.Fatal(err)
				}
				pub := key.PublicKey()
				point := pub.Bytes() // SEC 1 uncompressed: 04 || X || Y.
				x := new(big.Int).SetBytes(point[1 : 1+n])
				y := new(big.Int).SetBytes(point[1+n:])
				sec1 := elliptic.MarshalCompressed(encoding, x, y)
				compact := dh.compactPublic(pub)
				if !bytes.Equal(compact, sec1[1:]) {
					t.Fatalf("sample %d: compact public key = %x, want %x", i, compact, sec1[1:])
				}
				zero := compact[0] == 0
				parity := y.Bit(0)
				if !prefixes[parity] || (zero && !leadingZero) {
					// ECDH must match even when the decoder chooses the
					// opposite sign from the original SEC 1 point.
					want, err := key.ECDH(pub)
					assertNoError(t, err)
					got, err := dh.DH(scalar, compact)
					assertNoError(t, err)
					assertBytes(t, got, want)
					if err := dh.ValidatePublicKey(sec1); err == nil {
						t.Fatal("accepted old SEC 1 encoding")
					}
				}
				leadingZero = leadingZero || zero
				prefixes[parity] = true
			}
			if !leadingZero || !prefixes[0] || !prefixes[1] {
				t.Fatal("samples must cover leading-zero X and both Y parities")
			}
		})
	}
}

func TestKEMDHRejectsInvalidCompactCoordinates(t *testing.T) {
	for _, dh := range []KEMDH{P384, P521} {
		t.Run(dh.DHName(), func(t *testing.T) {
			_, encoding := dh.curves()
			params := encoding.Params()
			n := dh.DHLen()
			outOfRange := params.P.FillBytes(make([]byte, n))
			// Find a canonical X for which X³ - 3X + B is a nonsquare.
			x, rhs := new(big.Int), new(big.Int)
			for i := int64(0); ; i++ {
				x.SetInt64(i)
				rhs.SetInt64(i*i*i-3*i).Add(rhs, params.B)
				if big.Jacobi(rhs, params.P) == -1 {
					break
				}
			}
			notOnCurve := x.FillBytes(make([]byte, n))
			private := make([]byte, dh.PrivateKeyLen())
			private[len(private)-1] = 1
			for _, public := range [][]byte{outOfRange, notOnCurve} {
				if err := dh.ValidatePublicKey(public); err == nil {
					t.Fatalf("validated invalid coordinate %x", public)
				}
				var peerErr *PeerDHError
				if _, err := dh.DH(private, public); !errors.As(err, &peerErr) {
					t.Fatalf("DH with invalid coordinate: got %v, want PeerDHError", err)
				}
			}
		})
	}
}

func TestMLKEMBackendRoundTrip(t *testing.T) {
	for _, tt := range []struct {
		kem                        KEM
		name                       string
		public, ciphertext, scalar int
	}{
		{MLKEM768, "MLKEM768", 1184, 1088, 0},
		{MLKEM1024, "MLKEM1024", 1568, 1568, 0},
		{MLKEM768.WithDH(P384), "MLKEM768+P384", 1232, 1136, 48},
		{MLKEM1024.WithDH(P384), "MLKEM1024+P384", 1616, 1616, 48},
		{MLKEM768.WithDH(P521), "MLKEM768+P521", 1250, 1154, 66},
		{MLKEM1024.WithDH(P521), "MLKEM1024+P521", 1634, 1634, 66},
	} {
		t.Run(tt.name, func(t *testing.T) {
			k := tt.kem
			if k.Name() != tt.name || k.publicKeyLen() != tt.public || k.ciphertextLen() != tt.ciphertext {
				t.Fatalf("incorrect metadata: %q, public=%d, ciphertext=%d", k.Name(), k.publicKeyLen(), k.ciphertextLen())
			}
			wantPrivate := make([]byte, mlkem.SeedSize+tt.scalar)
			copy(wantPrivate, bytes.Repeat([]byte{0x5a}, mlkem.SeedSize))
			if tt.scalar != 0 {
				wantPrivate[len(wantPrivate)-1] = 1
			}
			encoded, dk, err := k.importKeypair(wantPrivate)
			if err != nil {
				t.Fatal(err)
			}
			if len(encoded) != tt.public {
				t.Fatal("incorrect public key length")
			}
			rebuilt, err := k.KeypairFromPrivate(wantPrivate)
			if err != nil || !bytes.Equal(rebuilt.Public, encoded) || !bytes.Equal(rebuilt.Private, wantPrivate) {
				t.Fatalf("key reconstruction failed: %v", err)
			}
			wantPrivate[0] ^= 1
			if rebuilt.Private[0] != 0x5a {
				t.Fatal("reconstructed private key aliases input")
			}
			public, err := k.parsePublicKey(encoded)
			if err != nil {
				t.Fatal(err)
			}
			secret, ct, err := k.encapsulateParsed(nil, public)
			if err != nil {
				t.Fatal(err)
			}
			if len(secret) != mlkem.SharedKeySize+tt.scalar || len(ct) != tt.ciphertext {
				t.Fatal("incorrect encapsulation lengths")
			}
			if tt.scalar != 0 {
				_, enc := k.dh.(KEMDH).curves()
				wantPublic := enc.Params().Gx.FillBytes(make([]byte, tt.scalar))
				if !bytes.HasSuffix(encoded, wantPublic) {
					t.Fatal("incorrect hybrid public-key encoding")
				}
			}
			got, err := k.decapsulateParsed(dk, ct)
			if err != nil || !bytes.Equal(got, secret) {
				t.Fatalf("decapsulation failed: %v", err)
			}
			ct[0] ^= 1
			got, err = k.decapsulateParsed(dk, ct)
			if err != nil || len(got) != len(secret) || bytes.Equal(got, secret) {
				t.Fatalf("ML-KEM implicit rejection failed: %v", err)
			}
		})
	}
}

func TestMLKEMPreparedHybridKeysOwnInputs(t *testing.T) {
	// A wrapper around a built-in uses the custom provider path.
	for _, dh := range []HybridDH{P384, struct{ KEMDH }{P384}} {
		k := MLKEM768.WithDH(dh)
		raw, err := k.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		_, dk, err := k.importKeypair(raw.Private)
		if err != nil {
			t.Fatal(err)
		}
		public, err := k.parsePublicKey(raw.Public)
		if err != nil {
			t.Fatal(err)
		}
		clear(raw.Private)
		clear(raw.Public)
		secret, ciphertext, err := k.encapsulateParsed(nil, public)
		if err != nil {
			t.Fatal(err)
		}
		got, err := k.decapsulateParsed(dk, ciphertext)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("%T: decapsulation with prepared keys failed: %v", dh, err)
		}
	}
}

func TestMLKEMBackendRejectsMalformedInputs(t *testing.T) {
	k := MLKEM768.WithDH(P521)
	encoded, dk, err := k.generateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	key := DHKey{Public: encoded, Private: dk.bytes()}
	badPublic := bytes.Clone(key.Public)
	badPublic[0], badPublic[1] = 0xff, 0xff // Noncanonical ML-KEM coefficient.
	badX := bytes.Clone(key.Public)
	_, enc := P521.curves()
	enc.Params().P.FillBytes(badX[mlkem.EncapsulationKeySize768:])
	for _, public := range [][]byte{key.Public[1:], append(bytes.Clone(key.Public), 0), badPublic, badX} {
		if _, err := k.parsePublicKey(public); err == nil {
			t.Fatal("accepted invalid public key")
		}
	}
	badPrivate := bytes.Clone(key.Private)
	clear(badPrivate[mlkem.SeedSize:])
	for _, private := range [][]byte{key.Private[1:], append(bytes.Clone(key.Private), 0), badPrivate} {
		if _, err := k.KeypairFromPrivate(private); err == nil {
			t.Fatal("accepted invalid private key")
		}
	}
	public, err := k.parsePublicKey(key.Public)
	if err != nil {
		t.Fatal(err)
	}
	secret, ct, err := k.encapsulateParsed(nil, public)
	if err != nil {
		t.Fatal(err)
	}
	got, err := k.decapsulateParsed(dk, ct)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("decapsulation with generated hybrid key failed: %v", err)
	}
	if _, err := k.decapsulateParsed(mlkemPrivateKey{}, ct); err == nil {
		t.Fatal("decapsulated without a private key")
	}
	enc.Params().P.FillBytes(ct[mlkem.CiphertextSize768:])
	for _, malformed := range [][]byte{ct[1:], append(bytes.Clone(ct), 0), ct} {
		if _, err := k.decapsulateParsed(dk, malformed); err == nil {
			t.Fatal("decapsulated malformed ciphertext")
		}
	}
}

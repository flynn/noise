//go:build go1.26 && noise_test_vectors

package noise

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/flynn/noise/internal/mlkemtesthook"
)

// The reference fixture encodes all byte strings as hex, including private keys (ML-KEM seed
// followed by the hybrid scalar) and encapsulation draws (m followed by the
// fresh hybrid scalar).
type mlkemVectorHex []byte

func (b *mlkemVectorHex) UnmarshalText(text []byte) error {
	decoded := make([]byte, hex.DecodedLen(len(text)))
	if _, err := hex.Decode(decoded, text); err != nil {
		return err
	}
	*b = decoded
	return nil
}

type mlkemVector struct {
	ProtocolName         string           `json:"protocol_name"`
	InitPrologue         mlkemVectorHex   `json:"init_prologue"`
	RespPrologue         mlkemVectorHex   `json:"resp_prologue"`
	InitPSKs             []mlkemVectorHex `json:"init_psks"`
	RespPSKs             []mlkemVectorHex `json:"resp_psks"`
	InitStatic           mlkemVectorHex   `json:"init_static"`
	RespStatic           mlkemVectorHex   `json:"resp_static"`
	InitRemoteStatic     mlkemVectorHex   `json:"init_remote_static"`
	RespRemoteStatic     mlkemVectorHex   `json:"resp_remote_static"`
	InitEphemeral        mlkemVectorHex   `json:"init_ephemeral"`
	InitNonces           []mlkemVectorHex `json:"init_nonces"`
	RespNonces           []mlkemVectorHex `json:"resp_nonces"`
	InitEncapsRandomness []mlkemVectorHex `json:"init_encaps_randomness"`
	RespEncapsRandomness []mlkemVectorHex `json:"resp_encaps_randomness"`
	HandshakeHash        mlkemVectorHex   `json:"handshake_hash"`
	Messages             []struct {
		Payload    mlkemVectorHex `json:"payload"`
		Ciphertext mlkemVectorHex `json:"ciphertext"`
	} `json:"messages"`
}

func TestMLKEMVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/mlkem.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Vectors []mlkemVector `json:"vectors"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}

	type patternCase struct {
		name     string
		pattern  KEMPattern
		messages int
	}
	patternCases := []patternCase{
		{"N", KEMPatternN, 1},
		{"NN", KEMPatternNN, 2},
		{"NK", KEMPatternNK, 2},
		{"NX1", KEMPatternNX1, 3},
		{"X1N", KEMPatternX1N, 4},
		{"X1K", KEMPatternX1K, 4},
		{"X1X1", KEMPatternX1X1, 4},
		{"KN", KEMPatternKN, 2},
		{"KKnoss", KEMPatternKKnoss, 2},
		{"KX1", KEMPatternKX1, 3},
		{"IN", KEMPatternIN, 2},
		{"IKnoss", KEMPatternIKnoss, 2},
		{"IX1", KEMPatternIX1, 3},
	}
	kemCases := []struct {
		name      string
		kem       KEM
		scalarLen int
	}{
		{"MLKEM768", MLKEM768, 0},
		{"MLKEM1024", MLKEM1024, 0},
		{"MLKEM768+P384", MLKEM768.WithDH(P384), 48},
		{"MLKEM1024+P384", MLKEM1024.WithDH(P384), 48},
		{"MLKEM768+P521", MLKEM768.WithDH(P521), 66},
		{"MLKEM1024+P521", MLKEM1024.WithDH(P521), 66},
	}
	type vectorCase struct {
		patternCase
		kem       KEM
		scalarLen int
		psk       int // -1 for no PSK
	}

	// Build the complete matrix independently of the fixture. Ciphers and
	// hashes rotate; they are not separate axes of this matrix.
	expected := make(map[string]vectorCase)
	var keys []string
	for _, p := range patternCases {
		base := p.name
		if strings.HasSuffix(base, "noss") {
			base += "+"
		}
		for psk := -1; psk <= p.messages; psk++ {
			handshake := base + "mlkem"
			if psk >= 0 {
				handshake = fmt.Sprintf("%spsk%d+mlkem", base, psk)
			}
			for _, k := range kemCases {
				key := handshake + "_" + k.name
				expected[key] = vectorCase{p, k.kem, k.scalarLen, psk}
				keys = append(keys, key)
			}
		}
	}

	seen := make(map[string]bool)
	for _, v := range fixture.Vectors {
		parts := strings.Split(v.ProtocolName, "_")
		if len(parts) != 5 || parts[0] != "Noise" {
			t.Errorf("invalid vector protocol name %q", v.ProtocolName)
			continue
		}
		key := parts[1] + "_" + parts[2]
		vc, ok := expected[key]
		cipher, hash := ciphers[parts[3]], hashes[parts[4]]
		if !ok || cipher == nil || hash == nil {
			t.Errorf("unexpected vector protocol %q", v.ProtocolName)
			continue
		}
		if seen[key] {
			t.Errorf("duplicate vector for %s (%s)", key, v.ProtocolName)
			continue
		}
		seen[key] = true
		t.Run(v.ProtocolName, func(t *testing.T) {
			kem := vc.kem
			suite := NewKEMCipherSuite(kem, cipher, hash)
			v.replay(t, kem, suite, vc.pattern, vc.messages, vc.psk, vc.scalarLen)
		})
	}
	for _, key := range keys {
		if !seen[key] {
			t.Errorf("missing vector for %s", key)
		}
	}
}

func TestMLKEMHandshakeRejectedReadRetry(t *testing.T) {
	for _, kem := range []KEM{MLKEM768, MLKEM768.WithDH(P384)} {
		t.Run(kem.Name(), func(t *testing.T) {
			suite := NewKEMCipherSuite(kem, CipherChaChaPoly, HashSHA256)
			staticI, err := kem.GenerateKeypair()
			assertNoError(t, err)
			staticR, err := kem.GenerateKeypair()
			assertNoError(t, err)

			// Each pair starts with the same key material and randomness streams.
			newPair := func(pattern KEMPattern, responderStatic DHKey) func(*testing.T) (*HandshakeState, *HandshakeState) {
				return func(t *testing.T) (*HandshakeState, *HandshakeState) {
					t.Helper()
					rngI, rngR := RandomInc(0), RandomInc(0x80)
					i, err := NewKEMHandshakeState(pattern, Config{
						CipherSuite: suite, Initiator: true, StaticKeypair: staticI,
						Random: mlkemtesthook.WithEncapsulation(&rngI, encapsulateMLKEMVector),
					})
					assertNoError(t, err)
					r, err := NewKEMHandshakeState(pattern, Config{
						CipherSuite: suite, StaticKeypair: responderStatic,
						Random: mlkemtesthook.WithEncapsulation(&rngR, encapsulateMLKEMVector),
					})
					assertNoError(t, err)
					return i, r
				}
			}
			auth := authFailure(t, CipherChaChaPoly)
			// A hybrid KEM ciphertext may be refused before any AEAD runs.
			var kemCause error
			if kem.dh == nil {
				kemCause = auth
			}
			ct, pk := kem.ciphertextLen(), len(staticR.Public)

			// IX1's response contains ekem, skem, s, then the payload.
			ix1 := newPair(KEMPatternIX1, staticR)
			ix1Payloads := [][]byte{[]byte("first"), []byte("second"), []byte("third")}
			for _, rr := range []rejectedRead{
				{"IX1 ephemeral KEM ciphertext", flipByte(0), kemCause},
				{"IX1 static KEM ciphertext", flipByte(ct), auth},
				{"IX1 static key", flipByte(2*ct + 16), auth},
				{"IX1 payload after a valid static key", flipByte(2*ct + 16 + pk + 16), auth},
				{"IX1 payload tag", flipByte(-1), auth},
				{"IX1 truncated by one byte", truncate(1), auth},
			} {
				t.Run(rr.name, func(t *testing.T) {
					msgs := runRejectedReads(t, ix1, ix1Payloads, 1, rr)
					assertLen(t, msgs[1], 2*ct+16+pk+16+len("second")+16)
				})
			}

			// IN's response contains ekem, skem, then the final payload.
			in := newPair(KEMPatternIN, DHKey{})
			inPayloads := [][]byte{[]byte("first"), []byte("second")}
			for _, rr := range []rejectedRead{
				{"IN final ephemeral KEM ciphertext", flipByte(0), kemCause},
				{"IN final static KEM ciphertext", flipByte(ct), auth},
				{"IN final payload tag", flipByte(-1), auth},
				{"IN final message truncated to the minimum length", truncate(len("second")), auth},
			} {
				t.Run(rr.name, func(t *testing.T) {
					msgs := runRejectedReads(t, in, inPayloads, 1, rr)
					assertLen(t, msgs[1], 2*ct+16+len("second")+16)
				})
			}
		})
	}
}

func encapsulateMLKEMVector(rng io.Reader, key mlkemtesthook.Key) ([]byte, []byte, error) {
	var m [32]byte
	if _, err := io.ReadFull(rng, m[:]); err != nil {
		return nil, nil, fmt.Errorf("reading vector encapsulation randomness: %w", err)
	}
	switch key := key.(type) {
	case *mlkem.EncapsulationKey768:
		return mlkemtest.Encapsulate768(key, m[:])
	case *mlkem.EncapsulationKey1024:
		return mlkemtest.Encapsulate1024(key, m[:])
	default:
		return nil, nil, fmt.Errorf("unexpected vector encapsulation key type %T", key)
	}
}

func (v mlkemVector) replay(t *testing.T, kem KEM, suite CipherSuite, pattern KEMPattern, messages, psk, scalarLen int) {
	t.Helper()
	// The reference fixture appends two transport messages to every handshake, including N.
	if got, want := len(v.Messages), messages+2; got != want {
		t.Fatalf("message count = %d, want %d", got, want)
	}
	oneWay := messages == 1
	wantEphemeralLen := 0
	if !oneWay {
		wantEphemeralLen = mlkem.SeedSize + scalarLen
	}
	if len(v.InitEphemeral) != wantEphemeralLen {
		t.Fatalf("initiator ephemeral length = %d, want %d", len(v.InitEphemeral), wantEphemeralLen)
	}

	var hs [2]*HandshakeState
	var rng [2]*bytes.Reader
	for i, party := range [...]struct {
		name                           string
		prologue, static, remoteStatic mlkemVectorHex
		psks, encaps, nonces           []mlkemVectorHex
	}{
		{"initiator", v.InitPrologue, v.InitStatic, v.InitRemoteStatic, v.InitPSKs, v.InitEncapsRandomness, v.InitNonces},
		{"responder", v.RespPrologue, v.RespStatic, v.RespRemoteStatic, v.RespPSKs, v.RespEncapsRandomness, v.RespNonces},
	} {
		random, err := mlkemtesthook.VectorRandomness(string(pattern), psk, i, scalarLen, v.InitEphemeral, party.encaps, party.nonces)
		if err != nil {
			t.Fatalf("%s randomness: %v", party.name, err)
		}
		rng[i] = bytes.NewReader(random)

		config := Config{
			CipherSuite: suite,
			Random:      mlkemtesthook.WithEncapsulation(rng[i], encapsulateMLKEMVector),
			Initiator:   i == 0,
			Prologue:    party.prologue,
			PeerStatic:  party.remoteStatic,
		}
		if psk >= 0 {
			if len(party.psks) != 1 || len(party.psks[0]) != 32 {
				t.Fatalf("%s must supply one 32-byte PSK", party.name)
			}
			config.PresharedKey = party.psks[0]
			config.PresharedKeyPlacement = psk
		} else if len(party.psks) != 0 {
			t.Fatalf("%s unexpectedly supplies a PSK", party.name)
		}
		if len(party.static) != 0 {
			var err error
			config.StaticKeypair, err = kem.KeypairFromPrivate(party.static)
			if err != nil {
				t.Fatalf("%s static key: %v", party.name, err)
			}
		}
		hs[i], err = NewKEMHandshakeState(pattern, config)
		if err != nil {
			t.Fatalf("%s handshake setup: %v", party.name, err)
		}
	}

	var transport [2][2]*CipherState // endpoint, then wire direction
	for i, message := range v.Messages[:messages] {
		send, recv := i%2, 1-i%2
		wire, s0, s1, err := hs[send].WriteMessage(nil, message.Payload)
		if err != nil {
			t.Fatalf("write handshake message %d: %v", i, err)
		}
		checkMLKEMVectorBytes(t, fmt.Sprintf("handshake message %d ciphertext", i), wire, message.Ciphertext)
		payload, r0, r1, err := hs[recv].ReadMessage(nil, message.Ciphertext)
		if err != nil {
			t.Fatalf("read handshake message %d: %v", i, err)
		}
		checkMLKEMVectorBytes(t, fmt.Sprintf("handshake message %d payload", i), payload, message.Payload)
		if i == messages-1 {
			if s0 == nil || s1 == nil || r0 == nil || r1 == nil {
				t.Fatal("both peers must complete the handshake on the final handshake message")
			}
			transport[send] = [2]*CipherState{s0, s1}
			transport[recv] = [2]*CipherState{r0, r1}
		} else if s0 != nil || s1 != nil || r0 != nil || r1 != nil {
			t.Fatalf("unexpected handshake completion at message %d", i)
		}
	}
	for i, state := range hs {
		if rng[i].Len() != 0 {
			t.Errorf("peer %d: %d unused random bytes", i, rng[i].Len())
		}
		checkMLKEMVectorBytes(t, fmt.Sprintf("peer %d final handshake hash", i), state.ChannelBinding(), v.HandshakeHash)
	}

	for i, message := range v.Messages[messages:] {
		send := i % 2
		if oneWay {
			send = 0
		}
		wire, err := transport[send][send].Encrypt(nil, nil, message.Payload)
		if err != nil {
			t.Fatalf("encrypt transport message %d: %v", i, err)
		}
		checkMLKEMVectorBytes(t, fmt.Sprintf("transport message %d ciphertext", i), wire, message.Ciphertext)
		payload, err := transport[1-send][send].Decrypt(nil, nil, message.Ciphertext)
		if err != nil {
			t.Fatalf("decrypt transport message %d: %v", i, err)
		}
		checkMLKEMVectorBytes(t, fmt.Sprintf("transport message %d payload", i), payload, message.Payload)
	}
}

func checkMLKEMVectorBytes(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s length = %d, want %d", what, len(got), len(want))
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("%s differs at byte %d: got %02x, want %02x", what, i, got[i], want[i])
		}
	}
}

package noise

import "testing"

// TestHandshakeMessageLimit checks that handshake messages, including their
// keys and authentication tags, are limited to MaxMsgLen bytes.
func TestHandshakeMessageLimit(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	staticR, err := cs.GenerateKeypair(nil)
	assertNoError(t, err)

	for _, tc := range []struct {
		name     string
		configI  Config
		configR  Config
		overhead int
	}{
		// e, then an unencrypted payload.
		{"NN", Config{Pattern: HandshakeNN}, Config{Pattern: HandshakeNN}, 32},
		// e, es, then an encrypted payload.
		{"NK", Config{Pattern: HandshakeNK, PeerStatic: staticR.Public}, Config{Pattern: HandshakeNK, StaticKeypair: staticR}, 32 + 16},
		// psk, e (mixed into the key), then an encrypted payload.
		{"NNpsk0", Config{Pattern: HandshakeNN, PresharedKey: make([]byte, 32)}, Config{Pattern: HandshakeNN, PresharedKey: make([]byte, 32)}, 32 + 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.configI.CipherSuite, tc.configI.Initiator = cs, true
			tc.configR.CipherSuite = cs
			hsI, err := NewHandshakeState(tc.configI)
			assertNoError(t, err)
			hsR, err := NewHandshakeState(tc.configR)
			assertNoError(t, err)

			maxPayload := MaxMsgLen - tc.overhead
			_, _, _, err = hsI.WriteMessage(nil, make([]byte, maxPayload+1))
			assertEqual(t, err, errMessageTooLong)

			// The rejected write must not have changed the handshake state.
			msg, _, _, err := hsI.WriteMessage(nil, make([]byte, maxPayload))
			assertNoError(t, err)
			assertLen(t, msg, MaxMsgLen)

			_, _, _, err = hsR.ReadMessage(nil, append(msg, 0))
			assertEqual(t, err, errMessageTooLong)
			res, _, _, err := hsR.ReadMessage(nil, msg)
			assertNoError(t, err)
			assertLen(t, res, maxPayload)
		})
	}
}

// TestMessageLenMatchesWriteMessage checks the computed length of every message
// of every pattern against the message actually written.
func TestMessageLenMatchesWriteMessage(t *testing.T) {
	for _, p := range []HandshakePattern{
		HandshakeNN, HandshakeKN, HandshakeNK, HandshakeKK, HandshakeNX, HandshakeKX, HandshakeXN,
		HandshakeIN, HandshakeXK, HandshakeIK, HandshakeXX, HandshakeIX, HandshakeN, HandshakeK, HandshakeX,
	} {
		for placement := -1; placement <= len(p.Messages); placement++ {
			cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA512)
			staticI, _ := cs.GenerateKeypair(nil)
			staticR, _ := cs.GenerateKeypair(nil)
			configI := Config{CipherSuite: cs, Pattern: p, Initiator: true, StaticKeypair: staticI, PeerStatic: staticR.Public}
			configR := Config{CipherSuite: cs, Pattern: p, StaticKeypair: staticR, PeerStatic: staticI.Public}
			if placement >= 0 {
				configI.PresharedKey, configI.PresharedKeyPlacement = make([]byte, 32), placement
				configR.PresharedKey, configR.PresharedKeyPlacement = make([]byte, 32), placement
			}
			// Keys are only known in advance when the pattern says so.
			if len(p.InitiatorPreMessages) == 0 {
				configR.PeerStatic = nil
			}
			if len(p.ResponderPreMessages) == 0 {
				configI.PeerStatic = nil
			}
			hsI, err := NewHandshakeState(configI)
			assertNoError(t, err)
			hsR, err := NewHandshakeState(configR)
			assertNoError(t, err)

			for i := range p.Messages {
				writer, reader := hsI, hsR
				if i%2 != 0 {
					writer, reader = hsR, hsI
				}
				want := writer.messageLen(5)
				msg, _, _, err := writer.WriteMessage(nil, []byte("hello"))
				assertNoError(t, err)
				if len(msg) != want {
					t.Fatalf("%s psk %d message %d: messageLen %d, wrote %d", p.Name, placement, i, want, len(msg))
				}
				_, _, _, err = reader.ReadMessage(nil, msg)
				assertNoError(t, err)
			}
		}
	}
}

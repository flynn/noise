package noise

import "testing"

// TestReadPSKUnset checks that receiving a message with a psk token fails if
// the PSK has not been set, and that the handshake can continue once it is.
func TestReadPSKUnset(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherChaChaPoly, HashSHA256)
	psk := []byte("!verysecretverysecretverysecret!")

	// NNpsk2: the responder sends the psk token in the second message. The
	// initiator does not know the PSK yet.
	hsI, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNN, Initiator: true, PresharedKeyPlacement: 2})
	assertNoError(t, err)
	hsR, err := NewHandshakeState(Config{CipherSuite: cs, Pattern: HandshakeNN, PresharedKey: psk, PresharedKeyPlacement: 2})
	assertNoError(t, err)

	msg, _, _, err := hsI.WriteMessage(nil, nil)
	assertNoError(t, err)
	_, _, _, err = hsR.ReadMessage(nil, msg)
	assertNoError(t, err)
	msg, csR0, _, err := hsR.WriteMessage(nil, []byte("payload"))
	assertNoError(t, err)

	// Previously the empty PSK was mixed in and the payload then failed to
	// decrypt, which reported an authentication error instead.
	_, _, _, err = hsI.ReadMessage(nil, msg)
	assertEqual(t, err, errReadPSKNotSet)

	assertNoError(t, hsI.SetPresharedKey(psk))
	res, csI0, _, err := hsI.ReadMessage(nil, msg)
	assertNoError(t, err)
	assertEqual(t, string(res), "payload")

	ct, err := csI0.Encrypt(nil, nil, []byte("transport"))
	assertNoError(t, err)
	res, err = csR0.Decrypt(nil, nil, ct)
	assertNoError(t, err)
	assertEqual(t, string(res), "transport")
}

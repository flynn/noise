package noise_test

import (
	"fmt"

	"github.com/flynn/noise"
)

func Example() {
	// Generate the server's static key.
	kem := noise.MLKEM768
	serverKey, err := kem.GenerateKeypair()
	if err != nil {
		panic(err)
	}
	suite := noise.NewKEMCipherSuite(kem, noise.CipherChaChaPoly, noise.HashSHA256)

	// NK authenticates the server to the client, not the client to the server.
	client, err := noise.NewKEMHandshakeState(noise.KEMPatternNK, noise.Config{
		CipherSuite: suite,
		Initiator:   true,
		PeerStatic:  serverKey.Public,
	})
	if err != nil {
		panic(err)
	}
	server, err := noise.NewKEMHandshakeState(noise.KEMPatternNK, noise.Config{
		CipherSuite:   suite,
		StaticKeypair: serverKey,
	})
	if err != nil {
		panic(err)
	}

	// Each WriteMessage result would be sent as one complete handshake message.
	hello, _, _, err := client.WriteMessage(nil, nil)
	if err != nil {
		panic(err)
	}
	if _, _, _, err := server.ReadMessage(nil, hello); err != nil {
		panic(err)
	}
	reply, serverRecv, _, err := server.WriteMessage(nil, nil)
	if err != nil {
		panic(err)
	}
	_, clientSend, _, err := client.ReadMessage(nil, reply)
	if err != nil {
		panic(err)
	}

	// The first transport state carries traffic from initiator to responder.
	packet, err := clientSend.Encrypt(nil, nil, []byte("hello, server"))
	if err != nil {
		panic(err)
	}
	plaintext, err := serverRecv.Decrypt(nil, nil, packet)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plaintext))
	// Output: hello, server
}

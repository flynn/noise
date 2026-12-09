package noise

import (
	"crypto/ecdh"
	"io"
)

// preparedDH is used only by the exact built-in providers. In particular,
// a custom provider embedding a built-in may override its byte-based methods.
type preparedDH interface {
	generatePrepared(io.Reader) (DHKey, *ecdh.PrivateKey, error)
	parsePrivate([]byte) (*ecdh.PrivateKey, error)
	dhPrepared(*ecdh.PrivateKey, []byte) ([]byte, error)
}

func builtinPreparedDH(dh DHFunc) preparedDH {
	switch dh := dh.(type) {
	case dh25519:
		return dh
	case KEMDH:
		return dh
	default:
		return nil
	}
}

type handshakeDHKeys struct {
	static, ephemeral *ecdh.PrivateKey
}

func classicalPreparedDH(suite CipherSuite) preparedDH {
	if suite, ok := suite.(ciphersuite); ok {
		return builtinPreparedDH(suite.DHFunc)
	}
	return nil
}

func generateHandshakeDH(suite CipherSuite, rng io.Reader) (DHKey, *ecdh.PrivateKey, error) {
	if dh := classicalPreparedDH(suite); dh != nil {
		return dh.generatePrepared(rng)
	}
	key, err := suite.GenerateKeypair(rng)
	return key, nil, err
}

func handshakeDH(suite CipherSuite, cached **ecdh.PrivateKey, private, public []byte) ([]byte, error) {
	dh := classicalPreparedDH(suite)
	if dh == nil {
		return suite.DH(private, public)
	}
	if *cached == nil {
		key, err := dh.parsePrivate(private)
		if err != nil {
			return nil, err
		}
		*cached = key
	}
	return dh.dhPrepared(*cached, public)
}

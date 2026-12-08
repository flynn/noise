//go:build noise_test_vectors

package mlkemtesthook

import "fmt"

// Encapsulation counts by message, before adding PSK and nonce tokens.
var encapsulations = map[string][]int{
	"N":      {1},
	"NN":     {0, 1},
	"NK":     {1, 1},
	"NX1":    {0, 1, 1},
	"X1N":    {0, 1, 0, 1},
	"X1K":    {1, 1, 0, 1},
	"X1X1":   {0, 1, 1, 1},
	"KN":     {0, 2},
	"KKnoss": {1, 2},
	"KX1":    {0, 2, 1},
	"IN":     {0, 2},
	"IKnoss": {1, 2},
	"IX1":    {0, 2, 1},
}

// VectorRandomness interleaves a peer's recorded draws in handshake order.
// Placement -1 means no PSK; 0 prepends one, while positive placements append
// one to the numbered message. peer is 0 for initiator, 1 for responder.
func VectorRandomness[B ~[]byte](pattern string, placement, peer, scalarLen int, ephemeral []byte, draws, nonces []B) ([]byte, error) {
	const mLen, nonceLen = 32, 16
	counts, ok := encapsulations[pattern]
	if !ok || placement < -1 || placement > len(counts) || (peer != 0 && peer != 1) {
		return nil, fmt.Errorf("invalid replay parameters: %s, PSK placement %d, peer %d", pattern, placement, peer)
	}
	pskMessage := max(placement-1, 0)
	wantNonces := 0
	if placement >= 0 && pskMessage%2 == peer {
		wantNonces = 1
	}
	if len(nonces) != wantNonces {
		return nil, fmt.Errorf("nonce count = %d, want %d", len(nonces), wantNonces)
	}
	if wantNonces == 1 && len(nonces[0]) != nonceLen {
		return nil, fmt.Errorf("nonce length = %d, want %d", len(nonces[0]), nonceLen)
	}

	var random []byte
	j := 0
	for i := peer; i < len(counts); i += 2 {
		if i == 0 {
			if placement == 0 {
				random = append(random, nonces[0]...)
			}
			random = append(random, ephemeral...)
		}
		for range counts[i] {
			if j == len(draws) {
				return nil, fmt.Errorf("missing encapsulation draw %d", j)
			}
			draw := draws[j]
			if len(draw) != mLen+scalarLen {
				return nil, fmt.Errorf("encapsulation draw %d length = %d, want %d", j, len(draw), mLen+scalarLen)
			}
			// The fixture records m || scalar; Go draws the scalar first.
			random = append(random, draw[mLen:]...)
			random = append(random, draw[:mLen]...)
			j++
		}
		if placement > 0 && i == pskMessage {
			random = append(random, nonces[0]...)
		}
	}
	if j != len(draws) {
		return nil, fmt.Errorf("got %d encapsulation draws, want %d", len(draws), j)
	}
	return random, nil
}

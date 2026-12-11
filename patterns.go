package noise

import "strings"

// Classical handshake patterns.

var HandshakeNN = HandshakePattern{
	Name: "NN",
	Messages: [][]MessagePattern{
		{MessagePatternE},
		{MessagePatternE, MessagePatternDHEE},
	},
}

var HandshakeKN = HandshakePattern{
	Name:                 "KN",
	InitiatorPreMessages: []MessagePattern{MessagePatternS},
	Messages: [][]MessagePattern{
		{MessagePatternE},
		{MessagePatternE, MessagePatternDHEE, MessagePatternDHSE},
	},
}

var HandshakeNK = HandshakePattern{
	Name:                 "NK",
	ResponderPreMessages: []MessagePattern{MessagePatternS},
	Messages: [][]MessagePattern{
		{MessagePatternE, MessagePatternDHES},
		{MessagePatternE, MessagePatternDHEE},
	},
}

var HandshakeKK = HandshakePattern{
	Name:                 "KK",
	InitiatorPreMessages: []MessagePattern{MessagePatternS},
	ResponderPreMessages: []MessagePattern{MessagePatternS},
	Messages: [][]MessagePattern{
		{MessagePatternE, MessagePatternDHES, MessagePatternDHSS},
		{MessagePatternE, MessagePatternDHEE, MessagePatternDHSE},
	},
}

var HandshakeNX = HandshakePattern{
	Name: "NX",
	Messages: [][]MessagePattern{
		{MessagePatternE},
		{MessagePatternE, MessagePatternDHEE, MessagePatternS, MessagePatternDHES},
	},
}

var HandshakeKX = HandshakePattern{
	Name:                 "KX",
	InitiatorPreMessages: []MessagePattern{MessagePatternS},
	Messages: [][]MessagePattern{
		{MessagePatternE},
		{MessagePatternE, MessagePatternDHEE, MessagePatternDHSE, MessagePatternS, MessagePatternDHES},
	},
}

var HandshakeXN = HandshakePattern{
	Name: "XN",
	Messages: [][]MessagePattern{
		{MessagePatternE},
		{MessagePatternE, MessagePatternDHEE},
		{MessagePatternS, MessagePatternDHSE},
	},
}

var HandshakeIN = HandshakePattern{
	Name: "IN",
	Messages: [][]MessagePattern{
		{MessagePatternE, MessagePatternS},
		{MessagePatternE, MessagePatternDHEE, MessagePatternDHSE},
	},
}

var HandshakeXK = HandshakePattern{
	Name:                 "XK",
	ResponderPreMessages: []MessagePattern{MessagePatternS},
	Messages: [][]MessagePattern{
		{MessagePatternE, MessagePatternDHES},
		{MessagePatternE, MessagePatternDHEE},
		{MessagePatternS, MessagePatternDHSE},
	},
}

var HandshakeIK = HandshakePattern{
	Name:                 "IK",
	ResponderPreMessages: []MessagePattern{MessagePatternS},
	Messages: [][]MessagePattern{
		{MessagePatternE, MessagePatternDHES, MessagePatternS, MessagePatternDHSS},
		{MessagePatternE, MessagePatternDHEE, MessagePatternDHSE},
	},
}

var HandshakeXX = HandshakePattern{
	Name: "XX",
	Messages: [][]MessagePattern{
		{MessagePatternE},
		{MessagePatternE, MessagePatternDHEE, MessagePatternS, MessagePatternDHES},
		{MessagePatternS, MessagePatternDHSE},
	},
}

var HandshakeXXfallback = HandshakePattern{
	Name:                 "XXfallback",
	ResponderPreMessages: []MessagePattern{MessagePatternE},
	Messages: [][]MessagePattern{
		{MessagePatternE, MessagePatternDHEE, MessagePatternS, MessagePatternDHSE},
		{MessagePatternS, MessagePatternDHES},
	},
}

var HandshakeIX = HandshakePattern{
	Name: "IX",
	Messages: [][]MessagePattern{
		{MessagePatternE, MessagePatternS},
		{MessagePatternE, MessagePatternDHEE, MessagePatternDHSE, MessagePatternS, MessagePatternDHES},
	},
}

var HandshakeN = HandshakePattern{
	Name:                 "N",
	ResponderPreMessages: []MessagePattern{MessagePatternS},
	Messages: [][]MessagePattern{
		{MessagePatternE, MessagePatternDHES},
	},
}

var HandshakeK = HandshakePattern{
	Name:                 "K",
	InitiatorPreMessages: []MessagePattern{MessagePatternS},
	ResponderPreMessages: []MessagePattern{MessagePatternS},
	Messages: [][]MessagePattern{
		{MessagePatternE, MessagePatternDHES, MessagePatternDHSS},
	},
}

var HandshakeX = HandshakePattern{
	Name:                 "X",
	ResponderPreMessages: []MessagePattern{MessagePatternS},
	Messages: [][]MessagePattern{
		{MessagePatternE, MessagePatternDHES, MessagePatternS, MessagePatternDHSS},
	},
}

// KEMPattern selects a handshake pattern for [NewKEMHandshakeState].
type KEMPattern string

// Supported ML-KEM handshake patterns.
const (
	KEMPatternN      KEMPattern = "N"
	KEMPatternNN     KEMPattern = "NN"
	KEMPatternNK     KEMPattern = "NK"
	KEMPatternNX1    KEMPattern = "NX1"
	KEMPatternX1N    KEMPattern = "X1N"
	KEMPatternX1K    KEMPattern = "X1K"
	KEMPatternX1X1   KEMPattern = "X1X1"
	KEMPatternKN     KEMPattern = "KN"
	KEMPatternKKnoss KEMPattern = "KKnoss"
	KEMPatternKX1    KEMPattern = "KX1"
	KEMPatternIN     KEMPattern = "IN"
	KEMPatternIKnoss KEMPattern = "IKnoss"
	KEMPatternIX1    KEMPattern = "IX1"
)

// These patterns are already in ML-KEM wire order. PSK placement copies any
// token slices it changes, so handshakes can share the table.
var mlkemPatterns = map[KEMPattern]HandshakePattern{
	KEMPatternN: {
		ResponderPreMessages: []MessagePattern{MessagePatternS},
		Messages:             [][]MessagePattern{{messagePatternSKEM}},
	},
	KEMPatternNN: {
		Messages: [][]MessagePattern{{MessagePatternE}, {messagePatternEKEM}},
	},
	KEMPatternNK: {
		ResponderPreMessages: []MessagePattern{MessagePatternS},
		Messages:             [][]MessagePattern{{MessagePatternE, messagePatternSKEM}, {messagePatternEKEM}},
	},
	KEMPatternNX1: {
		Messages: [][]MessagePattern{{MessagePatternE}, {messagePatternEKEM, MessagePatternS}, {messagePatternSKEM}},
	},
	KEMPatternX1N: {
		Messages: [][]MessagePattern{{MessagePatternE}, {messagePatternEKEM}, {MessagePatternS}, {messagePatternSKEM}},
	},
	KEMPatternX1K: {
		ResponderPreMessages: []MessagePattern{MessagePatternS},
		Messages:             [][]MessagePattern{{MessagePatternE, messagePatternSKEM}, {messagePatternEKEM}, {MessagePatternS}, {messagePatternSKEM}},
	},
	KEMPatternX1X1: {
		Messages: [][]MessagePattern{{MessagePatternE}, {messagePatternEKEM, MessagePatternS}, {messagePatternSKEM, MessagePatternS}, {messagePatternSKEM}},
	},
	KEMPatternKN: {
		InitiatorPreMessages: []MessagePattern{MessagePatternS},
		Messages:             [][]MessagePattern{{MessagePatternE}, {messagePatternEKEM, messagePatternSKEM}},
	},
	KEMPatternKKnoss: {
		InitiatorPreMessages: []MessagePattern{MessagePatternS},
		ResponderPreMessages: []MessagePattern{MessagePatternS},
		Messages:             [][]MessagePattern{{MessagePatternE, messagePatternSKEM}, {messagePatternEKEM, messagePatternSKEM}},
	},
	KEMPatternKX1: {
		InitiatorPreMessages: []MessagePattern{MessagePatternS},
		Messages:             [][]MessagePattern{{MessagePatternE}, {messagePatternEKEM, messagePatternSKEM, MessagePatternS}, {messagePatternSKEM}},
	},
	KEMPatternIN: {
		Messages: [][]MessagePattern{{MessagePatternE, MessagePatternS}, {messagePatternEKEM, messagePatternSKEM}},
	},
	KEMPatternIKnoss: {
		ResponderPreMessages: []MessagePattern{MessagePatternS},
		Messages:             [][]MessagePattern{{MessagePatternE, messagePatternSKEM, MessagePatternS}, {messagePatternEKEM, messagePatternSKEM}},
	},
	KEMPatternIX1: {
		Messages: [][]MessagePattern{{MessagePatternE, MessagePatternS}, {messagePatternEKEM, messagePatternSKEM, MessagePatternS}, {messagePatternSKEM}},
	},
}

func mlkemPatternName(name, psk string) string {
	if strings.HasSuffix(name, "noss") {
		name += "+"
	}
	if psk != "" {
		name += psk + "+"
	}
	return name + "mlkem"
}

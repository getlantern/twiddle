// Package shapingmodel draws the sizes and directions of a connection's first
// packets from a model of real TLS, for twiddle's start shaping.
//
// The model is CenKL's size-and-direction model (Ortwein et al., "CenKL:
// Information-Theoretic Visibility into Censorship Circumvention Traffic
// Patterns", IEEE S&P 2027): an order-1 Markov chain over the first 43 packets
// after the TLS handshake, built from ISP traffic. The sampler and the builder
// in cmd/shapingmodel come from samizdat, which shapes its first 10 packets
// the same way.
//
// The model, MaxPacket and the order of draws are part of the wire protocol
// of every transport that shapes with them: both ends draw from their own
// copy. A change that alters the draws needs a new protocol version alongside
// the old one.
package shapingmodel

import (
	_ "embed"
	"sync"
)

// tls.bin is CenKL's model for 43 positions, keeping 95% of the probability
// mass at each. Pruned to 95% it scores closer to CenKL's full model than
// pruned to 99%, at half the size: 118.6 nats against 121.6 over 43 positions,
// where CenKL's full model scores 111.9 (docs/start-shaping.md).
//
//go:generate go run ./cmd/shapingmodel -pack tls.bin.gz -out tls.bin
//go:embed tls.bin
var tlsData string

var loadDefault = sync.OnceValues(func() (Model, error) { return Open(tlsData) })

// Default returns the embedded model.
func Default() (Model, error) { return loadDefault() }

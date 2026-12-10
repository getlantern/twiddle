package twiddle

import (
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"sync"
)

// StartMode chooses how StartShaping shapes a connection's first packets.
// Both ends must use the same one.
type StartMode int

const (
	// StartSizes draws the size of each of the first startPackets packets from
	// the model, given the direction it actually goes and the packet before
	// it, and pads or splits what is being sent to that size. Nothing waits:
	// every write goes out at once, in its own direction, so it costs padding
	// and no latency. Directions are left to the traffic itself.
	StartSizes StartMode = iota
	// StartSchedule draws sizes AND directions, and both ends take turns on
	// that schedule. It matches the model more closely than StartSizes, but a
	// side with more to send waits for its turn, which slows the first round
	// trips of a connection. See startSchedule.
	StartSchedule
)

func (m StartMode) check() error {
	if m != StartSizes && m != StartSchedule {
		return fmt.Errorf("twiddle: unknown StartMode %d", m)
	}
	return nil
}

// startSizes runs StartSizes for one connection. It follows the packets this
// end sees, sent and received, through the model's positions, and draws the
// size of each packet it sends.
type startSizes struct {
	model  StartModel
	client bool

	mu  sync.Mutex
	rng *rand.Rand
	// pos is the position of the next packet, and prev the signed size of the
	// last one, positive from the client, 0 before the first.
	pos, prev int
}

// newStartSizes seeds each direction's draws apart: unlike a schedule, they
// need not be shared, and two ends drawing the same stream would correlate
// the sizes each sends, which real TLS does not.
func newStartSizes(m StartModel, seed [32]byte, client bool) *startSizes {
	label := "twiddle start sizes server"
	if client {
		label = "twiddle start sizes client"
	}
	own := sha256.Sum256(append([]byte(label), seed[:]...))
	return &startSizes{model: m, client: client, rng: rand.New(rand.NewChaCha8(own))}
}

// observe advances past a record of wire bytes, sent from the client if
// fromClient. TCP carries it as packets of startMaxPacket and a remainder.
// The caller must hold s.mu.
func (s *startSizes) observe(wire int, fromClient bool) {
	for wire > 0 && s.pos < startPackets {
		n := min(wire, startMaxPacket)
		wire -= n
		s.pos++
		s.prev = n
		if !fromClient {
			s.prev = -n
		}
	}
}

// received advances past a record the peer sent.
func (s *startSizes) received(wire int) {
	s.mu.Lock()
	s.observe(wire, !s.client)
	s.mu.Unlock()
}

// next returns the next record's payload length and inner length for
// available bytes, and false once the shaped positions are behind it. A drawn
// full-size packet runs on into the next one, as one record that TCP cuts back
// into those packets, while there is more to send.
func (s *startSizes) next(available, overhead int) (take, padTo int, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pos >= startPackets {
		return 0, 0, false
	}
	wire := 0
	for s.pos < startPackets {
		n := s.model.Next(s.rng, s.pos, s.prev, s.client)
		if n == 0 {
			// Real TLS rarely sends this way here: send what there is,
			// unpadded.
			if wire == 0 {
				n = available + startRecordOverhead
			} else {
				n = available - (wire - startRecordOverhead)
			}
		}
		// A record's first packet carries its header and tag; one that
		// continues it need not.
		lo := startRecordOverhead
		if wire > 0 {
			lo = 1
		}
		n = min(max(n, lo), startMaxPacket)
		wire += n
		s.observe(n, s.client)
		if n < startMaxPacket || wire-startRecordOverhead >= available || wire+startMaxPacket > startMaxRecord {
			break
		}
	}
	padTo = wire - recordHeaderLen - overhead
	return min(available, padTo-1), padTo, true
}

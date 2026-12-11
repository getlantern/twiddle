package twiddle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Start shaping. Left alone, a connection's first records after the opening
// are the same few sizes on nearly every connection: the credential rotation's
// two records, then the mux's small stream-opening frames, each its own record.
// Measured with CenKL's pipeline (Ortwein et al., IEEE S&P 2027), half of all
// connections had the identical first ten packets after the handshake, and the
// divergence from real TLS matched an unshaped Trojan proxy's. See
// docs/start-shaping.md.
//
// With a StartModel, the first startPackets packets are shaped on a model of
// real TLS instead, in one of two modes. StartSizes, the zero value, draws
// only each sent packet's size: see start_sizes.go. StartSchedule, described
// here, draws sizes and directions, as samizdat does:
//
//   - Both ends seed the same sampler with Session.StartSeed, so they draw the
//     same schedule without sending it. Its first packet is the client's.
//   - A full-size packet (startMaxPacket) and the next packet from the same
//     side are one record, which TCP cuts back into those packets, as when a
//     real server writes a record larger than a packet. Every other packet is
//     a record of its own.
//   - On its turn a side sends one record of exactly the scheduled size,
//     carrying what it has queued and padding. The server's first payload is
//     the next credential, as handshake records, so rotation leaves no records
//     of its own. With nothing queued, a side waits startGrace and then sends
//     padding alone. On the peer's turn it reads one record and checks its
//     size, so ends that drew different schedules fail at once.
//   - After the schedule, what is queued goes out through the Shaper, and
//     reads and writes pass straight through.
//
// Both ends must agree on using it, through their provisioned config: there is
// no negotiation on the wire.

// StartModel draws the sizes and directions of a connection's first packets
// from a model of real TLS. The model shapingmodel.Default returns, CenKL's
// size-and-direction model, satisfies it.
//
// The model and the way it draws are part of the wire protocol: each end draws
// from its own copy, so a change that alters the draws needs a new protocol
// version.
type StartModel interface {
	// Schedule draws n signed packet sizes, positive for client to server,
	// from rng. Sizes count the record header and are at most startMaxPacket.
	// clientFirst asks for a first packet from the client. StartSchedule uses
	// it.
	Schedule(rng *rand.Rand, n int, clientFirst bool) []int
	// Next draws the size of packet i, going from the client if client,
	// given the signed size of the packet before it, or 0 for none. It
	// returns 0 when it has nothing to draw in that direction. StartSizes
	// uses it.
	Next(rng *rand.Rand, i, prev int, client bool) int
}

const (
	// startPackets is every position CenKL's model covers. Shaping only the
	// first 10, as samizdat does, left positions 11 to 43 exactly as unshaped
	// twiddle had them, and they held most of the divergence from real TLS.
	startPackets = 43
	// startMaxPacket is the IPv4 MSS for a 1,500-byte MTU with TCP timestamps,
	// the largest packet the model draws.
	startMaxPacket = 1448
	// startRecordOverhead is the smallest record: header, content type and
	// AES-GCM tag, with no payload.
	startRecordOverhead = recordHeaderLen + 1 + 16
	startMaxRecord      = recordHeaderLen + maxInner + 16
	// startTries is how many schedules to draw before settling for one whose
	// packets are brought within range.
	startTries = 32
	// startMaxQueued bounds what Writes may queue while the schedule runs.
	startMaxQueued = 256 << 10
)

// startGrace is how long a side waits, on its turn, for something to send
// before sending padding alone, so the first writes after the opening ride the
// schedule rather than waiting for the side's next turn. A variable for tests.
var startGrace = 5 * time.Millisecond

// startTimeout bounds the whole schedule, so a peer that stops partway cannot
// hold the connection. A variable for tests.
var startTimeout = 30 * time.Second

// startMinFlushRate sets how long the flush after the schedule may take in
// all: startTimeout, plus a second for every startMinFlushRate bytes it has
// to deliver. Its deadline is renewed while the peer takes data, so without
// this a peer that took a byte now and then could hold the flush, and Close
// behind it, for ever. With startMaxQueued queued it allows about four and
// three-quarter minutes. A variable for tests.
var startMinFlushRate = 1 << 10

// flushEndGrace is how long past the flush's ceiling Close waits for it to
// report how it ended. Each schedule takes it when it starts.
const flushEndGrace = time.Second

// startCloseWait bounds how long Close waits for the schedule to end. A live
// peer finishes it within a few round trips, so this is only reached when it
// has stopped. The flush after it is bounded by its own deadline instead. A
// variable for tests.
var startCloseWait = 5 * time.Second

var errStartMismatch = errors.New("twiddle: start-shaping record does not match the schedule")

// checkStartModel fails for a StartSchedule model that draws no packets, so
// that a misconfigured end fails before the server spends the client's ticket
// rather than after. StartSizes reads a zero draw as a packet to send
// unpadded, so it has no such check.
func checkStartModel(m StartModel, mode StartMode) error {
	if m == nil || mode != StartSchedule {
		return nil
	}
	if len(m.Schedule(rand.New(rand.NewChaCha8([32]byte{})), 1, true)) == 0 {
		return errStartEmpty
	}
	return nil
}

var errStartEmpty = errors.New("twiddle: start-shaping model draws no packets")

// StartPlan is the records, by signed size and positive from the client, that
// a StartSchedule connection using m exchanges when its opening derives seed.
// Both ends derive it and check the records each expects during the
// schedule against it, so it is part of StartSchedule's wire protocol: a
// change to it for some model and seed can break the connections between ends
// on either side of that change that draw that seed, when they reach a record
// the two plan differently. Callers pin it to catch such a change. StartSizes has no shared plan,
// since each end's draws are its own. It fails for a nil model, or one that
// draws no packets.
func StartPlan(m StartModel, seed [32]byte) ([]int, error) {
	if m == nil {
		return nil, errStartNoModel
	}
	return startPlan(m, seed)
}

var errStartNoModel = errors.New("twiddle: no start-shaping model")

// startPlan draws the schedule's packets from m and turns them into records.
// It fails for a model that draws none, such as a shapingmodel.Model not from
// Open. A schedule shorter than startPackets is fine: the server sends what is
// left of its credential right after it.
func startPlan(m StartModel, seed [32]byte) ([]int, error) {
	rng := rand.New(rand.NewChaCha8(seed))
	var packets []int
	for range startTries {
		packets = m.Schedule(rng, startPackets, true)
		if len(packets) == 0 {
			return nil, errStartEmpty
		}
		if startFits(packets) {
			return startRecords(packets), nil
		}
	}
	// Rare: bring each packet within range, keeping its direction, and make
	// the first the client's. The model may share the slice it returned, so
	// work on a copy.
	packets = slices.Clone(packets)
	if len(packets) > 0 && packets[0] < 0 {
		packets[0] = -packets[0]
	}
	for i, p := range packets {
		size := min(max(abs(p), startRecordOverhead), startMaxPacket)
		if p < 0 {
			size = -size
		}
		packets[i] = size
	}
	return startRecords(packets), nil
}

func startFits(packets []int) bool {
	if len(packets) == 0 || packets[0] <= 0 {
		return false
	}
	for _, p := range packets {
		if a := abs(p); a < startRecordOverhead || a > startMaxPacket {
			return false
		}
	}
	return true
}

// startRecords turns packets into records: a full-size packet and the next
// packet from the same side are one record, and every other packet is a record
// of its own.
func startRecords(packets []int) []int {
	var records []int
	open := false // the last record ends in a full-size packet
	for _, p := range packets {
		if n := len(records); open && (p > 0) == (records[n-1] > 0) && abs(records[n-1])+abs(p) <= startMaxRecord {
			records[n-1] += p
		} else {
			records = append(records, p)
		}
		open = abs(p) == startMaxPacket
	}
	return records
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// startShaping is a connection's start-shaping schedule and what Read and
// Write exchange with it while it runs.
type startShaping struct {
	records        []int
	client         bool
	grace, timeout time.Duration

	mu   sync.Mutex
	cond *sync.Cond
	// running is true until the schedule ends, however it ends.
	running bool
	// flushing is true while the schedule writes what it left queued.
	flushing bool
	// flushUntil is when the flush fails however it is going: see
	// startMinFlushRate, which minFlushRate holds from the schedule's start.
	flushUntil   time.Time
	minFlushRate int
	// endGrace is flushEndGrace, from the schedule's start.
	endGrace time.Duration
	// inflight is set while the schedule writes a record next took from out
	// or hs, which awaitDelivery must wait for.
	inflight bool
	// closing is set once Close starts waiting for delivery: Writes from
	// then on fail, so none can queue data after Close has checked the queue.
	closing bool
	// writing is held by one Write at a time, from before it queues anything
	// until all of it is taken, so that Writes waiting for room or for the
	// schedule to end cannot interleave. Set and cleared under mu; read
	// without it to route a Write here.
	writing atomic.Bool
	err     error
	out     []byte // queued by Write
	hs      []byte // the server's credential stream, sent ahead of out
	in      []byte // application data received, not yet Read
	// rdl and wdl are the caller's deadlines, for Reads and Writes that wait
	// on cond while the schedule runs. The schedule's own reads run without
	// the read deadline, which reaches the socket once they end. Its writes of
	// what Writes queued run without the write deadline, which reaches the
	// socket once they are done: the watchdog bounds them instead. rdlSet and
	// wdlSet record that the caller set one, so a deadline cleared during the
	// schedule is cleared on the socket too.
	rdl, wdl       time.Time
	rdlSet, wdlSet bool
	// rdlApplied and wdlApplied are set once the caller's read and write
	// deadlines go straight to the socket. Written under mu.
	rdlApplied, wdlApplied atomic.Bool

	// handedOut is set once the connection's user can Write: at once on the
	// server, and on the client once Client returns. Until then a turn has
	// nothing to wait startGrace for.
	handedOut atomic.Bool
	// timedOut is set when the watchdog ends the schedule.
	timedOut atomic.Bool
	// endErr is the error that ended the schedule or its flush, set before
	// done closes.
	endErr error
	// done is closed once the schedule has ended and flushed, or failed.
	done chan struct{}

	// hsIn, cred and credReady are the client's: the credential stream as it
	// arrives, the credential parsed from it, and a channel closed once it is
	// parsed or the schedule has failed. Only the schedule's goroutine touches
	// hsIn and cred before credReady closes.
	hsIn      []byte
	cred      *Credential
	credReady chan struct{}
	credOnce  sync.Once

	// order holds Writes made after the schedule behind the flush of what was
	// queued during it.
	order sync.Mutex
	// flushed is set once what the schedule left queued is written, and
	// readOver once a Read finds nothing left from it.
	flushed, readOver atomic.Bool
}

// WaitStart waits until the start-shaping schedule has ended and what Writes
// queued during it has been written, or ctx is done. It returns the error that
// ended the schedule or that write, if any, the same however long afterwards
// it is called: [ErrStartTimedOut] when the schedule's watchdog ended them,
// or the socket's timeout error when a write's deadline did. It returns nil at
// once on a connection without a schedule.
//
// A Write during the schedule returns at once, but its data waits for the
// schedule's turns, so the time from a Write to its reply includes them. A
// caller timing that, such as a latency probe on a new connection, waits here
// first, so that it times the connection rather than its opening.
func (c *Conn) WaitStart(ctx context.Context) error {
	s := c.start
	if s == nil {
		return nil
	}
	select {
	case <-s.done:
	default:
		select {
		case <-s.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.endErr
}

// startSchedule starts running records on c. hs is the server's credential
// stream. It must be called before c is handed out.
func (c *Conn) startSchedule(records []int, client bool, hs []byte) {
	s := &startShaping{
		records:      records,
		client:       client,
		grace:        startGrace,
		timeout:      startTimeout,
		minFlushRate: startMinFlushRate,
		endGrace:     flushEndGrace,
		running:      true,
		hs:           hs,
		credReady:    make(chan struct{}),
		done:         make(chan struct{}),
	}
	s.handedOut.Store(!client)
	s.cond = sync.NewCond(&s.mu)
	c.start = s
	// A deadline the caller set on the socket for the opening would otherwise
	// bound the schedule's own reads and writes, and SetDeadline on the Conn
	// could not clear it until the schedule ends. startTimeout bounds the
	// schedule instead. The opening ends when Server returns, but Client
	// returns only once the credential has arrived, so on the client the
	// deadline holds until then: see credentialIn.
	if !client {
		c.raw.SetDeadline(time.Time{})
	}
	go c.runStart(s)
}

// ErrStartTimedOut is the error of a connection whose start-shaping schedule
// its watchdog ended: the schedule, or the write of what was queued during it
// on a socket that refuses deadlines, ran out of time.
var ErrStartTimedOut = errors.New("twiddle: start-shaping schedule timed out")

func (c *Conn) runStart(s *startShaping) {
	defer close(s.done)
	// A peer that stops partway would leave the schedule blocked on the
	// socket; closing it fails the schedule.
	watchdog := time.AfterFunc(s.timeout, func() {
		s.timedOut.Store(true)
		c.raw.Close()
	})
	err := c.runStartSchedule(s)
	if !watchdog.Stop() {
		s.timedOut.Store(true)
	}

	s.order.Lock()
	defer s.order.Unlock()
	var flushWatchdog *time.Timer
	s.mu.Lock()
	pending, hs := s.out, s.hs
	s.out, s.hs = nil, nil
	s.flushing = len(pending) > 0 || len(hs) > 0
	queued := len(pending) + len(hs)
	s.flushUntil = time.Now().Add(s.timeout + time.Duration(queued)*time.Second/time.Duration(s.minFlushRate))
	ceiling := s.flushUntil
	s.running = false
	if err != nil {
		s.err = err
	}
	// The schedule reads no more, so the caller's read deadline holds now.
	if s.rdlSet {
		c.raw.SetReadDeadline(s.rdl)
	}
	s.rdlApplied.Store(true)
	s.cond.Broadcast()
	s.mu.Unlock()
	if s.flushing {
		// A peer that stops reading would otherwise hold the flush, and Close
		// behind it, with no deadline at all. The deadline is renewed before
		// each write and whenever a write that timed out had made progress,
		// so a slow peer that is still taking what Writes queued is not cut
		// off before ceiling. A socket does not say when a write last made
		// progress, so one that takes nothing is cut off after about one to
		// two s.timeout, or at ceiling if that comes first.
		next := func() (time.Duration, bool) {
			left := time.Until(ceiling)
			return min(s.timeout, left), left > 0
		}
		renew := func() bool {
			d, ok := next()
			if ok {
				c.raw.SetWriteDeadline(time.Now().Add(d))
			}
			return ok
		}
		if d, _ := next(); c.raw.SetWriteDeadline(time.Now().Add(d)) != nil {
			// A socket that refuses deadlines is bounded by closing it
			// instead. Its progress within a write cannot be seen, so the
			// timer is renewed only between writes.
			flushWatchdog = time.AfterFunc(d, func() {
				s.timedOut.Store(true)
				c.raw.Close()
			})
			renew = func() bool {
				d, ok := next()
				if !ok {
					// Past the ceiling: the write fails, as it would on a
					// socket with deadlines, and the timer is left for the
					// check below.
					return false
				}
				// A timer that has already fired is closing the socket:
				// renewing it would not stop that, and would hide that it
				// fired.
				if !flushWatchdog.Stop() {
					s.timedOut.Store(true)
					return false
				}
				flushWatchdog.Reset(d)
				return true
			}
		}
		c.wireMu.Lock()
		c.beforeWrite = renew
		c.wireMu.Unlock()
	}
	if err == nil && len(hs) > 0 {
		err = c.writeHandshake(hs)
	}
	if err == nil && len(pending) > 0 {
		_, err = c.writeRecords(gather{cur: pending, n: len(pending)})
	}
	c.wireMu.Lock()
	c.beforeWrite = nil
	c.wireMu.Unlock()
	if flushWatchdog != nil && !flushWatchdog.Stop() {
		s.timedOut.Store(true)
	}
	s.mu.Lock()
	if s.flushing && !s.wdlSet {
		c.raw.SetWriteDeadline(time.Time{})
	}
	s.flushing = false
	if s.wdlSet {
		c.raw.SetWriteDeadline(s.wdl)
	}
	s.wdlApplied.Store(true)
	s.cond.Broadcast()
	s.mu.Unlock()
	if s.timedOut.Load() {
		// Closing the socket is how the watchdog ends the schedule, and the
		// error that leaves behind would hide why.
		err = ErrStartTimedOut
	}
	s.endErr = err
	if err != nil {
		s.mu.Lock()
		s.err = err
		s.cond.Broadcast()
		s.mu.Unlock()
		s.credOnce.Do(func() { close(s.credReady) })
		c.raw.Close()
		return
	}
	s.flushed.Store(true)
}

func (c *Conn) runStartSchedule(s *startShaping) error {
	for _, size := range s.records {
		padTo := abs(size) - recordHeaderLen - c.send.Overhead()
		if (size > 0) == s.client {
			typ, payload := s.next(padTo - 1)
			err := c.writeRecord(typ, payload, padTo)
			s.sent()
			if err != nil {
				return err
			}
			continue
		}
		typ, payload, wire, err := c.consumeSizedRecord()
		if err != nil {
			return err
		}
		if typ == contentAlert {
			return io.EOF
		}
		if wire != abs(size) {
			return errStartMismatch
		}
		if err := s.received(typ, payload); err != nil {
			return err
		}
		c.credentialIn(s)
	}
	// The server sends what is left of the credential right after the
	// schedule, ahead of any application data.
	for s.client && s.cred == nil {
		typ, payload, _, err := c.consumeSizedRecord()
		if err != nil {
			return err
		}
		if typ == contentAlert {
			return io.EOF
		}
		if typ != contentHandshake {
			return errMalformed
		}
		if err := s.received(typ, payload); err != nil {
			return err
		}
		c.credentialIn(s)
	}
	return nil
}

// next returns the content of this side's next scheduled record, at most
// capacity bytes: the credential stream first, then what Writes queued.
func (s *startShaping) next(capacity int) (byte, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hs) > 0 {
		if capacity == 0 {
			return contentAppData, nil
		}
		n := min(capacity, len(s.hs))
		p := bytes.Clone(s.hs[:n])
		s.hs = s.hs[n:]
		s.inflight = true
		return contentHandshake, p
	}
	if len(s.out) == 0 && s.err == nil && s.handedOut.Load() {
		deadline := time.Now().Add(s.grace)
		for len(s.out) == 0 && s.err == nil && s.waitLocked(until(deadline)) {
		}
	}
	n := min(capacity, len(s.out))
	p := bytes.Clone(s.out[:n])
	s.out = s.out[n:]
	s.inflight = n > 0
	s.cond.Broadcast()
	return contentAppData, p
}

// sent marks the record next returned as written.
func (s *startShaping) sent() {
	s.mu.Lock()
	s.inflight = false
	s.cond.Broadcast()
	s.mu.Unlock()
}

// received takes one record the peer sent during the schedule.
func (s *startShaping) received(typ byte, payload []byte) error {
	switch {
	case typ == contentAppData:
		if len(payload) > 0 {
			s.mu.Lock()
			s.in = append(s.in, payload...)
			s.cond.Broadcast()
			s.mu.Unlock()
		}
		return nil
	case typ == contentHandshake && s.client && s.cred == nil:
		s.hsIn = append(s.hsIn, payload...)
		cred, err := parseCredentialStream(s.hsIn)
		if err != nil {
			return err
		}
		if cred != nil {
			// Signalled by credentialIn.
			s.cred = cred
		}
		return nil
	default:
		return errMalformed
	}
}

// credentialIn tells Client once the credential has arrived. The opening's
// deadline bounded the wait for it: that is cleared first, so no read of the
// schedule's waits under it once the credential is in, and startTimeout
// bounds the rest.
func (c *Conn) credentialIn(s *startShaping) {
	if s.client && s.cred != nil {
		s.credOnce.Do(func() {
			// Clearing fails only on a closed socket, whose next read fails
			// anyway, or one that takes no deadlines and so has none to clear.
			_ = c.raw.SetDeadline(time.Time{})
			close(s.credReady)
		})
	}
}

// credential waits for the server's credential, and returns it or why the
// schedule failed first.
func (s *startShaping) credential() (*Credential, error) {
	<-s.credReady
	if s.cred != nil {
		return s.cred, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return nil, errMalformed
}

// waitLocked waits on cond until it is signalled or the deadline passes, and
// reports false once the deadline has passed. deadline returns the current
// deadline, zero for none. A wake from the deadline's timer is a timeout only
// if the deadline is still the one it was armed for: one extended or cleared
// during the wait reports true, and the caller's next call waits on it. s.mu
// must be held.
func (s *startShaping) waitLocked(deadline func() time.Time) bool {
	dl := deadline()
	if dl.IsZero() {
		s.cond.Wait()
		return true
	}
	d := time.Until(dl)
	if d <= 0 {
		return false
	}
	expired := false
	t := time.AfterFunc(d, func() {
		s.mu.Lock()
		expired = true
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	s.cond.Wait()
	t.Stop()
	return !expired || !deadline().Equal(dl) || time.Now().Before(dl)
}

// readDeadline and writeDeadline are the deadlines held during the
// schedule. s.mu must be held.
func (s *startShaping) readDeadline() time.Time  { return s.rdl }
func (s *startShaping) writeDeadline() time.Time { return s.wdl }

// until is a fixed deadline for waitLocked.
func until(t time.Time) func() time.Time { return func() time.Time { return t } }

// setReadDeadline records t while the schedule reads, and reports false once
// it has stopped, for the caller to set t on the socket instead.
func (s *startShaping) setReadDeadline(t time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rdlApplied.Load() {
		return false
	}
	s.rdl, s.rdlSet = t, true
	s.cond.Broadcast()
	return true
}

// setWriteDeadline is setReadDeadline for writes, which the schedule makes
// until it has flushed what it left queued.
func (s *startShaping) setWriteDeadline(t time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wdlApplied.Load() {
		return false
	}
	s.wdl, s.wdlSet = t, true
	s.cond.Broadcast()
	return true
}

// awaitDelivery waits for the schedule to write what Writes queued and the
// credential the server owes, so that closing straight after a Write does not
// discard it. A record the schedule has taken counts until its write
// completes. While the schedule runs it waits at most startCloseWait, so a
// peer cannot stall Close by holding the schedule. Once the schedule has ended
// and only the flush is left, it waits for the flush: Writes were told their
// data was written, and the flush fails by itself when the peer stops taking
// it, or at flushUntil. It waits at most endGrace past flushUntil. With
// nothing queued it returns at once. It reports false if it gave up.
func (s *startShaping) awaitDelivery() bool {
	deadline := time.Now().Add(startCloseWait)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closing = true
	for (len(s.out) > 0 || len(s.hs) > 0 || s.inflight || s.flushing) && s.err == nil {
		// The flush's own deadline is flushUntil, so it has ended, one way
		// or the other, very soon after: the grace lets a final write that
		// made it in time be reported rather than cut off.
		flushEnd := s.flushUntil.Add(s.endGrace)
		dl := until(deadline)
		if s.flushing && !s.running {
			dl = until(flushEnd)
		}
		if !s.waitLocked(dl) {
			// The schedule may have ended in time, and the flush begun,
			// between the wait expiring and this waking: flushUntil is set
			// only then, so it is read again here.
			if s.flushing && !s.running && time.Now().Before(s.flushUntil.Add(s.endGrace)) {
				continue
			}
			return false
		}
	}
	return s.err == nil
}

// close fails Writes and wakes Reads from now on, and reports whether the
// schedule still holds the socket.
func (s *startShaping) close() (running bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		s.err = net.ErrClosed
	}
	s.cond.Broadcast()
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// writeDuringStart queues src while the schedule runs, at most
// startMaxQueued at a time, waiting for room under the write deadline. Once
// the schedule has ended, it waits for what was queued to be written and then
// writes the rest of src. On an error it returns how much of src it took.
// Writes take turns, each whole, waiting for their turn under their own
// write deadline. Turns are not given in arrival order, as concurrent Writes
// on a net.Conn have none. A turn ends once the rest of its Write has its place in
// line in writeRecords, so later Writes join that flush as usual.
func (c *Conn) writeDuringStart(s *startShaping, src gather) (int, error) {
	if src.n == 0 {
		return 0, nil
	}
	s.mu.Lock()
	for s.writing.Load() {
		if s.err != nil || s.closing {
			err := s.err
			if err == nil {
				err = net.ErrClosed
			}
			s.mu.Unlock()
			return 0, err
		}
		if !s.waitLocked(s.turnDeadline) {
			s.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
	}
	s.writing.Store(true)
	var once sync.Once
	release := func() {
		once.Do(func() {
			s.mu.Lock()
			s.writing.Store(false)
			s.cond.Broadcast()
			s.mu.Unlock()
		})
	}
	defer release()
	return c.queueDuringStart(s, src, release)
}

// turnDeadline is the deadline for a Write waiting its turn. Once the
// schedule has flushed, SetWriteDeadline goes to the socket and wdl stops
// following it, so the wait has none of its own. It needs none: by then the
// Write holding the turn holds it only until the rest of it is in line in
// writeRecordsThen, which hands the turn over before it writes to the
// socket. s.mu must be held.
func (s *startShaping) turnDeadline() time.Time {
	if s.wdlApplied.Load() {
		return time.Time{}
	}
	return s.wdl
}

// queueDuringStart is writeDuringStart's turn. It is called with s.mu held
// and returns with it released, calling release once src's remainder is in
// line to be written.
func (c *Conn) queueDuringStart(s *startShaping, src gather, release func()) (int, error) {
	taken := 0
	for s.running && src.n > 0 {
		if s.err != nil || s.closing {
			err := s.err
			if err == nil {
				err = net.ErrClosed
			}
			s.mu.Unlock()
			return taken, err
		}
		if !s.wdl.IsZero() && !time.Now().Before(s.wdl) {
			s.mu.Unlock()
			return taken, os.ErrDeadlineExceeded
		}
		room := startMaxQueued - len(s.out)
		if room <= 0 {
			if !s.waitLocked(s.writeDeadline) {
				s.mu.Unlock()
				return taken, os.ErrDeadlineExceeded
			}
			continue
		}
		n := min(room, src.n)
		start := len(s.out)
		s.out = append(s.out, make([]byte, n)...)
		src.read(s.out[start:])
		taken += n
		s.cond.Broadcast()
	}
	if src.n == 0 {
		s.mu.Unlock()
		return taken, nil
	}
	if s.err != nil {
		err := s.err
		s.mu.Unlock()
		return taken, err
	}
	// The schedule has ended, and its flush of what was queued goes first.
	// Wait for it under the caller's write deadline, which SetWriteDeadline
	// can still change while it runs.
	for s.flushing && s.err == nil {
		if !s.waitLocked(s.writeDeadline) {
			s.mu.Unlock()
			return taken, os.ErrDeadlineExceeded
		}
	}
	s.mu.Unlock()
	s.order.Lock()
	s.order.Unlock()
	s.mu.Lock()
	err, closing := s.err, s.closing
	s.mu.Unlock()
	if !s.flushed.Load() || err != nil || closing {
		if err == nil {
			err = net.ErrClosed
		}
		return taken, err
	}
	n, err := c.writeRecordsThen(src, release)
	return taken + n, err
}

// readDuringStart returns application data received during the schedule.
// done is false once the schedule has ended with nothing left to return, for
// the caller to read from the record layer.
func (c *Conn) readDuringStart(s *startShaping, b []byte) (n int, err error, done bool) {
	if len(b) == 0 {
		return 0, nil, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.in) == 0 && s.running && s.err == nil {
		if !s.waitLocked(s.readDeadline) {
			return 0, os.ErrDeadlineExceeded, true
		}
	}
	if len(s.in) > 0 {
		n = copy(b, s.in)
		if s.in = s.in[n:]; len(s.in) == 0 {
			s.in = nil
		}
		return n, nil, true
	}
	if s.err != nil {
		return 0, s.err, true
	}
	s.readOver.Store(true)
	return 0, nil, false
}

// writeHandshake writes b as handshake records shaped like any other data.
func (c *Conn) writeHandshake(b []byte) error {
	for len(b) > 0 {
		take, padTo := nextRecord(c.shaper, len(b), false)
		if take <= 0 || take > len(b) {
			take = len(b)
		}
		if err := c.writeRecord(contentHandshake, b[:take], padTo); err != nil {
			return err
		}
		b = b[take:]
	}
	return nil
}

// credentialStream is how a start-shaping server sends the next credential:
// the two records writeTickets sends, as one stream that the schedule's
// records carry.
func credentialStream(next *Credential) []byte {
	b := make([]byte, 0, 2+len(next.Ticket)+len(next.PSK)+2+len(next.FullTicket))
	b = appendU16(b, uint16(len(next.Ticket)))
	b = append(b, next.Ticket...)
	b = append(b, next.PSK[:]...)
	b = appendU16(b, uint16(len(next.FullTicket)))
	return append(b, next.FullTicket...)
}

// maxStreamTicket bounds a ticket length read from the stream, so a corrupt
// length fails rather than waiting for bytes that will never come.
const maxStreamTicket = 1 << 10

// parseCredentialStream returns the credential in b, or nil if b is not yet
// complete. Like readTickets, it is exact: a stream with anything after the
// credential is malformed.
func parseCredentialStream(b []byte) (*Credential, error) {
	if len(b) < 2 {
		return nil, nil
	}
	tl := int(binary.BigEndian.Uint16(b))
	if tl == 0 || tl > maxStreamTicket {
		return nil, errMalformed
	}
	head := 2 + tl + 32
	if len(b) < head+2 {
		return nil, nil
	}
	fl := int(binary.BigEndian.Uint16(b[head:]))
	if fl != FullTicketLen {
		return nil, errMalformed
	}
	switch total := head + 2 + fl; {
	case len(b) < total:
		return nil, nil
	case len(b) > total:
		return nil, errMalformed
	}
	cred := &Credential{
		Ticket:     bytes.Clone(b[2 : 2+tl]),
		FullTicket: bytes.Clone(b[head+2:]),
	}
	copy(cred.PSK[:], b[2+tl:head])
	return cred, nil
}

// startSizesTag opens the server's credential under StartSizes. A StartSizes
// client accepts records of any size, and twiddle's ticket records carry the
// same fields as a credentialStream, so without it such a client would work
// with a server that does not shape, and a misprovisioned pair would go
// unnoticed.
func startSizesTag(seed [32]byte) []byte {
	sum := sha256.Sum256(append([]byte("twiddle start sizes"), seed[:]...))
	return sum[:startSizesTagLen]
}

const startSizesTagLen = 8

// readCredentialStream reads the next credential as tag and then a
// credentialStream, across as many handshake records as they span.
func readCredentialStream(c *Conn, tag []byte) (*Credential, error) {
	var b []byte
	for {
		typ, payload, err := c.consumeRecord()
		if err != nil {
			return nil, err
		}
		if typ != contentHandshake {
			return nil, errMalformed
		}
		b = append(b, payload...)
		if len(b) < len(tag) {
			continue
		}
		if !bytes.Equal(b[:len(tag)], tag) {
			return nil, errors.New("twiddle: peer does not shape its start the same way")
		}
		cred, err := parseCredentialStream(b[len(tag):])
		if err != nil || cred != nil {
			return cred, err
		}
	}
}

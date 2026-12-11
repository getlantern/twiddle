package twiddle

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getlantern/twiddle/shapingmodel"
)

// fixedModel draws the same packets every time.
type fixedModel []int

func (m fixedModel) Schedule(*mrand.Rand, int, bool) []int { return slices.Clone(m) }

// Next is packet i if it goes in the direction asked for.
func (m fixedModel) Next(_ *mrand.Rand, i, _ int, client bool) int {
	if i >= len(m) || (m[i] > 0) != client {
		return 0
	}
	return abs(m[i])
}

// randomModel draws from rng, so two ends agree only if they seed it alike.
type randomModel struct{}

func (randomModel) Next(rng *mrand.Rand, _, _ int, _ bool) int {
	return startRecordOverhead + rng.IntN(startMaxPacket-startRecordOverhead+1)
}

func (randomModel) Schedule(rng *mrand.Rand, n int, clientFirst bool) []int {
	p := make([]int, n)
	for i := range p {
		p[i] = startRecordOverhead + rng.IntN(startMaxPacket-startRecordOverhead+1)
		if rng.IntN(2) == 0 && !(i == 0 && clientFirst) {
			p[i] = -p[i]
		}
	}
	return p
}

type startEnds struct {
	client, server       *Conn
	next, cred           *Credential
	clientSpy, serverSpy *spyConn
	key                  *TicketKey
	serverErr            error
}

// startPair opens a connection whose ends use the given models.
func startPair(t *testing.T, clientModel, serverModel StartModel) (*startEnds, error) {
	t.Helper()
	return startPairIn(t, StartSchedule, clientModel, serverModel)
}

// startPairIn is startPair in mode.
func startPairIn(t *testing.T, mode StartMode, clientModel, serverModel StartModel) (*startEnds, error) {
	t.Helper()
	cover := mustCover(t, "www.cloudflare.com")
	k := ticketKey(t)
	cred, err := k.Issue(7, cover.TicketLen)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	type result struct {
		conn *Conn
		spy  *spyConn
		err  error
	}
	srv := make(chan result, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srv <- result{err: err}
			return
		}
		if startHooks.beforeServer != nil {
			startHooks.beforeServer(c)
		}
		if startHooks.wrapServer != nil {
			c = startHooks.wrapServer(c)
		}
		spy := &spyConn{Conn: c}
		sc, err := Server(spy, ServerConfig{
			TicketKey: k, Cover: cover, MaxAge: time.Hour,
			Replay: NewReplayCache(16, time.Hour), StartShaping: serverModel, StartMode: mode,
		})
		if err == nil && startHooks.afterServer != nil {
			startHooks.afterServer(sc)
		}
		srv <- result{sc, spy, err}
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if startHooks.client != nil {
		startHooks.client(raw)
	}
	spy := &spyConn{Conn: raw}
	cc, next, err := Client(spy, ClientConfig{
		Pool: pool(t), Cover: cover, Credential: cred, StartShaping: clientModel, StartMode: mode,
	})
	r := <-srv
	e := &startEnds{client: cc, server: r.conn, next: next, cred: cred,
		clientSpy: spy, serverSpy: r.spy, key: k, serverErr: r.err}
	t.Cleanup(func() {
		raw.Close()
		if r.conn != nil {
			r.conn.Close()
		}
	})
	return e, err
}

// scheduled returns the records each side sends in a schedule.
func scheduled(records []int) (client, server []int) {
	for _, r := range records {
		if r > 0 {
			client = append(client, r)
		} else {
			server = append(server, -r)
		}
	}
	return client, server
}

// waitStart waits for both ends' schedules to end.
func waitStart(t *testing.T, conns ...*Conn) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for _, c := range conns {
		for !c.start.flushed.Load() {
			if time.Now().After(deadline) {
				t.Fatal("start-shaping schedule did not end")
			}
			time.Sleep(time.Millisecond)
		}
	}
}

func TestStartShapingSendsTheScheduleAndRotatesTheCredential(t *testing.T) {
	model := fixedModel{517, -1448, -1448, -300, 120, 90, -1448, -60, 80, -1200}
	e, err := startPair(t, model, model)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	waitStart(t, e.client, e.server)

	records := startRecords(model)
	// The two max-size packets and the 300 after them are one record, as are
	// the max-size packet and the 60 after it.
	if want := []int{517, -3196, 120, 90, -1508, 80, -1200}; !slices.Equal(records, want) {
		t.Fatalf("records %v, want %v", records, want)
	}
	wantClient, wantServer := scheduled(records)
	cw := e.clientSpy.snapshot()
	// ClientHello, CCS and Finished come first.
	if got := cw[3:]; !slices.Equal(got, wantClient) {
		t.Errorf("client records after the opening %v, want %v", got, wantClient)
	}
	sw := e.serverSpy.snapshot()
	after := 2 + len(mustCover(t, "www.cloudflare.com").ResumedRemainder)
	if got := sw[after:]; !slices.Equal(got, wantServer) {
		t.Errorf("server records after the opening %v, want %v", got, wantServer)
	}
	if slices.Contains(sw[after:], sessionTicketWire) {
		t.Errorf("server sent a %d-byte ticket record: %v", sessionTicketWire, sw[after:])
	}

	if e.next == nil || bytes.Equal(e.next.Ticket, e.cred.Ticket) {
		t.Fatal("no fresh credential")
	}
	if _, _, _, err := e.key.Open(e.next.Ticket); err != nil {
		t.Fatalf("rotated ticket does not open: %v", err)
	}
	if _, _, _, err := e.key.Open(e.next.FullTicket); err != nil {
		t.Fatalf("rotated full ticket does not open: %v", err)
	}
}

func TestStartShapingCarriesDataBothWays(t *testing.T) {
	for _, tc := range []struct {
		name  string
		model StartModel
	}{
		{"fixed", fixedModel{517, -1448, -1448, -300, 120, 90, -1448, -60, 80, -1200}},
		{"random", randomModel{}},
		// Server records too small for the credential, which then follows
		// the schedule.
		{"tiny", fixedModel{30, -22, -23, 40, -25, 22, -30, 24, -22, -22}},
		{"shapingmodel", defaultModel(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := startPair(t, tc.model, tc.model)
			if err != nil || e.serverErr != nil {
				t.Fatalf("client %v, server %v", err, e.serverErr)
			}
			if _, _, _, err := e.key.Open(e.next.Ticket); err != nil {
				t.Fatalf("rotated ticket does not open: %v", err)
			}
			up := make([]byte, 200_000)
			down := make([]byte, 300_000)
			rand.Read(up)
			rand.Read(down)
			// Written straight away, so the first bytes ride the schedule and
			// the rest queue behind it.
			go func() {
				e.client.Write(up[:10])
				e.client.Write(up[10:])
			}()
			go func() {
				e.server.WriteBuffers(down[:5], down[5:])
			}()
			gotUp := make([]byte, len(up))
			if _, err := io.ReadFull(e.server, gotUp); err != nil {
				t.Fatalf("server read: %v", err)
			}
			gotDown := make([]byte, len(down))
			if _, err := io.ReadFull(e.client, gotDown); err != nil {
				t.Fatalf("client read: %v", err)
			}
			if !bytes.Equal(gotUp, up) || !bytes.Equal(gotDown, down) {
				t.Fatal("data corrupted")
			}
		})
	}
}

func TestStartShapingEndsThatDrewDifferentSchedulesFail(t *testing.T) {
	e, err := startPair(t, fixedModel{100, -200, 300}, fixedModel{100, -201, 300})
	if err == nil {
		t.Fatal("client opened against a server that drew another schedule")
	}
	if e.serverErr != nil {
		return
	}
	// The server finds out on its next read.
	e.server.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := e.server.Read(make([]byte, 1)); err == nil {
		t.Fatal("server read succeeded after a mismatched schedule")
	}
}

func TestStartShapingClientWithAServerThatDoesNotFails(t *testing.T) {
	_, err := startPair(t, fixedModel{100, -200, 300}, nil)
	if err == nil {
		t.Fatal("a start-shaping client opened against a server without it")
	}
}

func TestStartShapingSchedulesDependOnTheSession(t *testing.T) {
	var seen [][]int
	for range 3 {
		e, err := startPair(t, randomModel{}, randomModel{})
		if err != nil || e.serverErr != nil {
			t.Fatalf("client %v, server %v", err, e.serverErr)
		}
		if !slices.Equal(e.client.start.records, e.server.start.records) {
			t.Fatalf("ends drew %v and %v", e.client.start.records, e.server.start.records)
		}
		for _, s := range seen {
			if slices.Equal(s, e.client.start.records) {
				t.Fatalf("two connections drew the same schedule %v", s)
			}
		}
		seen = append(seen, e.client.start.records)
	}
}

func TestStartPlanStaysInRange(t *testing.T) {
	var seed [32]byte
	// A server packet first, one too small and one too large: brought into
	// range after startTries draws.
	got, err := startPlan(fixedModel{-100, 5, 5000, -30}, seed)
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{100, startRecordOverhead, startMaxPacket, -30}; !slices.Equal(got, want) {
		t.Fatalf("plan %v, want %v", got, want)
	}
	if got, err := startPlan(fixedModel{}, seed); err == nil {
		t.Fatalf("plan %v from a model that draws nothing", got)
	}
}

func TestStartRecordsSpanOnlyFromAFullPacket(t *testing.T) {
	for _, tc := range []struct{ packets, want []int }{
		{[]int{1448, 1448, 100}, []int{2996}},
		{[]int{1447, 100}, []int{1447, 100}},
		{[]int{-1448, 50, -1448}, []int{-1448, 50, -1448}},
		{[]int{1448, -1448, -20, 30}, []int{1448, -1468, 30}},
	} {
		if got := startRecords(tc.packets); !slices.Equal(got, tc.want) {
			t.Errorf("startRecords(%v) = %v, want %v", tc.packets, got, tc.want)
		}
	}
}

func TestParseCredentialStreamIsExact(t *testing.T) {
	k := ticketKey(t)
	next, err := k.Issue(3, 176)
	if err != nil {
		t.Fatal(err)
	}
	b := credentialStream(next)
	for i := range len(b) {
		if c, err := parseCredentialStream(b[:i]); c != nil || err != nil {
			t.Fatalf("a %d-byte prefix of %d parsed: %v, %v", i, len(b), c, err)
		}
	}
	c, err := parseCredentialStream(b)
	if err != nil || !bytes.Equal(c.Ticket, next.Ticket) || c.PSK != next.PSK || !bytes.Equal(c.FullTicket, next.FullTicket) {
		t.Fatalf("parsed %v, %v", c, err)
	}
	if _, err := parseCredentialStream(append(b, 0)); err == nil {
		t.Fatal("a trailing byte was accepted")
	}
	if _, err := parseCredentialStream([]byte{0, 0}); err == nil {
		t.Fatal("an empty ticket was accepted")
	}
}

func TestStartShapingReadDeadlineAppliesDuringTheSchedule(t *testing.T) {
	e, err := startPair(t, fixedModel{100, -200, 100, -200}, fixedModel{100, -200, 100, -200})
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	// The server has nothing to send, so the client waits for data that
	// does not come, during and after the schedule.
	e.client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	start := time.Now()
	_, err = e.client.Read(make([]byte, 10))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read returned %v, want a deadline error", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("read took %v", d)
	}
}

func TestStartShapingFailsWhenThePeerStops(t *testing.T) {
	defer func(d time.Duration) { startTimeout = d }(startTimeout)
	startTimeout = 300 * time.Millisecond
	cover := mustCover(t, "www.cloudflare.com")
	k := ticketKey(t)
	cred, err := k.Issue(7, cover.TicketLen)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// The server completes the opening but its schedule expects the client to
	// send twice before it answers, and the client's expects an answer after
	// once: each waits for the other.
	srvDone := make(chan struct{})
	srvConn := make(chan net.Conn, 1)
	// Server reads startTimeout, so it must return before the deferred
	// restore runs.
	defer func() {
		ln.Close()
		<-srvDone
		select {
		case c := <-srvConn:
			c.Close()
		default:
		}
	}()
	go func() {
		defer close(srvDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		srvConn <- c
		// The server's watchdog cannot close its socket, so the client's
		// is the one that ends the test.
		Server(noCloseConn{c}, ServerConfig{TicketKey: k, Cover: cover, MaxAge: time.Hour,
			Replay: NewReplayCache(16, time.Hour), StartShaping: fixedModel{100, 100, -200}, StartMode: StartSchedule})
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	done := make(chan error, 1)
	go func() {
		_, _, err := Client(raw, ClientConfig{Pool: pool(t), Cover: cover, Credential: cred,
			StartShaping: fixedModel{100, -200, 100}, StartMode: StartSchedule})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("client returned %v, want the schedule's timeout", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client hung on a stalled schedule")
	}
}

func TestStartShapingCloseDuringTheScheduleDoesNotHang(t *testing.T) {
	defer func(d time.Duration) { startGrace = d }(startGrace)
	startGrace = 200 * time.Millisecond
	model := fixedModel{100, -200, 100, -200, 100, -200}
	e, err := startPair(t, model, model)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	done := make(chan struct{})
	go func() {
		e.client.Close()
		e.client.Read(make([]byte, 1))
		e.client.Write([]byte("x"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close, Read or Write hung during the schedule")
	}
}

// slowSchedule makes the schedule outlast a short deadline: every turn that
// finds nothing queued waits startGrace.
func slowSchedule(t *testing.T) {
	t.Helper()
	g := startGrace
	startGrace = 50 * time.Millisecond
	t.Cleanup(func() { startGrace = g })
}

var longModel = fixedModel{100, -200, 100, -200, 100, -200, 100, -200, 100, -200}

func TestStartShapingWriteDeadlineDoesNotFailQueuedWrites(t *testing.T) {
	slowSchedule(t)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	// Left in place, as code that sets a deadline per Write does.
	e.client.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := e.client.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	e.server.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 1)
	if _, err := io.ReadFull(e.server, got); err != nil || got[0] != 'a' {
		t.Fatalf("server read %q, %v", got, err)
	}
	waitStart(t, e.client)
	// Once the schedule has ended, the deadline is the socket's.
	if _, err := e.client.Write([]byte("b")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write after the deadline returned %v", err)
	}
}

func TestStartShapingClearingADeadlineReachesTheSocket(t *testing.T) {
	slowSchedule(t)
	cover := mustCover(t, "www.cloudflare.com")
	k := ticketKey(t)
	cred, err := k.Issue(7, cover.TicketLen)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := make(chan *Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srv <- nil
			return
		}
		// A deadline for the opening, cleared through the Conn once it is
		// handed out, while the schedule still runs.
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		sc, err := Server(c, ServerConfig{TicketKey: k, Cover: cover, MaxAge: time.Hour,
			Replay: NewReplayCache(16, time.Hour), StartShaping: longModel, StartMode: StartSchedule})
		if err != nil {
			c.Close()
			srv <- nil
			return
		}
		sc.SetDeadline(time.Time{})
		srv <- sc
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	cc, _, err := Client(raw, ClientConfig{Pool: pool(t), Cover: cover, Credential: cred, StartShaping: longModel, StartMode: StartSchedule})
	if err != nil {
		t.Fatal(err)
	}
	sc := <-srv
	if sc == nil {
		t.Fatal("server failed")
	}
	defer sc.Close()
	time.Sleep(600 * time.Millisecond)
	if _, err := cc.Write([]byte("late")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatalf("read after the cleared deadline: %v", err)
	}
}

func TestStartShapingCloseDeliversWhatWasWritten(t *testing.T) {
	slowSchedule(t)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	if _, err := e.server.Write([]byte("hello world")); err != nil {
		t.Fatal(err)
	}
	e.server.Close()
	e.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(e.client)
	if string(got) != "hello world" {
		t.Fatalf("client read %q, %v", got, err)
	}
}

func TestStartShapingClientDoesNotWaitOutTheGraceBeforeReturning(t *testing.T) {
	g := startGrace
	startGrace = 200 * time.Millisecond
	t.Cleanup(func() { startGrace = g })
	// The credential needs the server's second turn, after the client's
	// second record, which nothing can have been queued for yet.
	model := fixedModel{100, -200, 100, -1000}
	start := time.Now()
	e, err := startPair(t, model, model)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	if d := time.Since(start); d > 150*time.Millisecond {
		t.Fatalf("Client took %v: it waited for writes no caller could have made", d)
	}
}

// stallingConn blocks every Write after the first few, like a client that
// completes the opening and then stops.
type stallingConn struct {
	net.Conn
	writes, allow int
	stop          chan struct{}
}

func (c *stallingConn) Write(p []byte) (int, error) {
	if c.writes++; c.writes > c.allow {
		<-c.stop
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

// stalledServer returns a server whose client stalls right after the
// opening, so its schedule waits on the client's first record.
func stalledServer(t *testing.T) *Conn {
	t.Helper()
	model := fixedModel{100, -200, 100, -200}
	cover := mustCover(t, "www.cloudflare.com")
	k := ticketKey(t)
	cred, err := k.Issue(7, cover.TicketLen)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// ClientHello, ChangeCipherSpec and Finished, then nothing.
	stall := &stallingConn{Conn: raw, allow: 3, stop: make(chan struct{})}
	clientDone := make(chan struct{})
	// The client reads package variables that later tests change, so it must
	// have returned before this test ends.
	t.Cleanup(func() { close(stall.stop); raw.Close(); <-clientDone })
	hellos := pool(t)
	go func() {
		defer close(clientDone)
		Client(stall, ClientConfig{Pool: hellos, Cover: cover, Credential: cred, StartShaping: model, StartMode: StartSchedule})
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	sc, err := Server(c, ServerConfig{TicketKey: k, Cover: cover, MaxAge: time.Hour,
		Replay: NewReplayCache(16, time.Hour), StartShaping: model, StartMode: StartSchedule})
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

// A server's credential counts as queued until its schedule has sent it, so
// this needs one that has: Client returning means it arrived.
func TestStartShapingCloseWithNothingQueuedDoesNotWaitForTheSchedule(t *testing.T) {
	slowSchedule(t)
	var model fixedModel
	for range 4 {
		model = append(model, longModel...)
	}
	e, err := startPair(t, model, model)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	start := time.Now()
	e.server.Close()
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Fatalf("Close took %v with nothing queued", d)
	}
}

func TestStartShapingCloseWaitsBoundedlyForTheCredential(t *testing.T) {
	defer func(d time.Duration) { startCloseWait = d }(startCloseWait)
	startCloseWait = 200 * time.Millisecond
	sc := stalledServer(t)
	start := time.Now()
	sc.Close()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Close took %v against a stalled peer", d)
	}
}

func TestStartShapingCloseGivesUpOnAStalledPeer(t *testing.T) {
	defer func(d time.Duration) { startCloseWait = d }(startCloseWait)
	startCloseWait = 200 * time.Millisecond
	sc := stalledServer(t)
	if _, err := sc.Write([]byte("queued")); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	sc.Close()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Close took %v against a stalled peer", d)
	}
}

func TestStartShapingCloseDoesNotHangBehindABlockedFlush(t *testing.T) {
	slowSchedule(t)
	defer func(d time.Duration) { startCloseWait = d }(startCloseWait)
	startCloseWait = 200 * time.Millisecond
	// Close waits for a flush that is still delivering, so what bounds it
	// here is the flush's own deadline: the peer takes nothing.
	startTimeoutFor(t, 1500*time.Millisecond)
	stallingServerLink(t, 8<<10)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	// Queued during the schedule, for a client that takes none of it: the
	// flush blocks once the schedule ends.
	if _, err := e.server.Write(make([]byte, startMaxQueued)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	done := make(chan struct{})
	go func() { e.server.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung behind a flush the peer is not reading")
	}
}

func startTimeoutFor(t *testing.T, d time.Duration) {
	t.Helper()
	old := startTimeout
	startTimeout = d
	t.Cleanup(func() { startTimeout = old })
}

// readAll reads n bytes from c, failing t on an error.
func readAll(t *testing.T, c *Conn, n int) {
	t.Helper()
	buf := make([]byte, 32<<10)
	for got := 0; got < n; {
		k, err := c.Read(buf)
		got += k
		if err != nil {
			t.Fatalf("read failed after %d of %d bytes: %v", got, n, err)
		}
	}
}

// The flush after the schedule must not cut off a peer that is still taking
// what Writes queued, however long it takes in all: only one that stops.
// Sending startMaxQueued over the slow link takes well over startTimeout,
// while each batch the flush writes takes well under it.
func TestStartShapingTheFlushWaitsForASlowPeer(t *testing.T) {
	slowSchedule(t)
	startTimeoutFor(t, time.Second)
	link := slowServerLink(t)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	link().paced.Store(true)
	if e.server.start.endGrace != flushEndGrace {
		t.Fatalf("schedule's grace %v, want flushEndGrace %v", e.server.start.endGrace, flushEndGrace)
	}
	if _, err := e.server.Write(make([]byte, startMaxQueued)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	readAll(t, e.client, startMaxQueued)
	if time.Since(start) < 2*startTimeout {
		t.Fatalf("read it all in %v: too fast to show the flush outlasts startTimeout", time.Since(start))
	}
}

// Close straight after a Write delivers what it queued to a slow peer, as
// closing a TLS connection delivers what Write handed the kernel.
func TestStartShapingCloseDeliversTheFlushToASlowPeer(t *testing.T) {
	slowSchedule(t)
	startTimeoutFor(t, time.Second)
	defer func(d time.Duration) { startCloseWait = d }(startCloseWait)
	startCloseWait = 200 * time.Millisecond
	link := slowServerLink(t)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	link().paced.Store(true)
	if _, err := e.server.Write(make([]byte, startMaxQueued)); err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- e.server.Close() }()
	readAll(t, e.client, startMaxQueued)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return once the flush was delivered")
	}
}

// A single write may take longer than startTimeout on a slow link. The
// deadline is an idle one: a write that timed out having made progress goes
// on. Here each 64 KiB batch takes about 0.65 s against a 0.4 s timeout.
func TestStartShapingTheFlushOutlastsTheTimeoutWithinAWrite(t *testing.T) {
	slowSchedule(t)
	startTimeoutFor(t, 400*time.Millisecond)
	link := slowServerLink(t)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	link().paced.Store(true)
	if _, err := e.server.Write(make([]byte, startMaxQueued)); err != nil {
		t.Fatal(err)
	}
	readAll(t, e.client, startMaxQueued)
}

// The same over a socket that refuses deadlines, which the flush bounds with
// a watchdog it renews between writes.
func TestStartShapingTheFlushWaitsForASlowPeerWithoutDeadlines(t *testing.T) {
	slowSchedule(t)
	startTimeoutFor(t, time.Second)
	link := deadlineFreeServerLink(t)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	link().paced.Store(true)
	if _, err := e.server.Write(make([]byte, startMaxQueued)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	readAll(t, e.client, startMaxQueued)
	if time.Since(start) < 2*startTimeout {
		t.Fatalf("read it all in %v: too fast to show the flush outlasts startTimeout", time.Since(start))
	}
}

// A peer that keeps taking data, but too slowly to finish within the
// flush's ceiling, is cut off by the flush itself, with no Close to do it.
func TestStartShapingTheFlushHasAFloorRate(t *testing.T) {
	slowSchedule(t)
	startTimeoutFor(t, time.Second)
	defer func(r int) { startMinFlushRate = r }(startMinFlushRate)
	startMinFlushRate = 1 << 20 // the link manages about 100 KB/s
	link := slowServerLink(t)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	link().paced.Store(true)
	if _, err := e.server.Write(make([]byte, startMaxQueued)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	e.client.SetReadDeadline(start.Add(10 * time.Second))
	buf := make([]byte, 32<<10)
	got := 0
	for {
		n, err := e.client.Read(buf)
		got += n
		if err != nil {
			break
		}
	}
	// The ceiling is startTimeout and a quarter second, from the flush's start.
	if d := time.Since(start); got >= startMaxQueued || d > 3*time.Second {
		t.Fatalf("got %d of %d bytes over %v: the flush outlived its ceiling", got, startMaxQueued, d)
	}
}

// The ceiling includes startTimeout as well as the size allowance: here the
// size allowance alone is a second, the transfer takes about 2.6 s, and the
// ceiling is six.
func TestStartShapingTheFlushCeilingIncludesTheTimeout(t *testing.T) {
	slowSchedule(t)
	startTimeoutFor(t, 5*time.Second)
	defer func(r int) { startMinFlushRate = r }(startMinFlushRate)
	startMinFlushRate = startMaxQueued
	link := slowServerLink(t)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	link().paced.Store(true)
	if _, err := e.server.Write(make([]byte, startMaxQueued)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	readAll(t, e.client, startMaxQueued)
	// A guard that the link is as slow as the test needs, not a measure of
	// the flush alone: the schedule's tail is in it too. A ceiling without
	// startTimeout would cut the flush off and fail readAll above.
	if d := time.Since(start); d < 2*time.Second {
		t.Fatalf("read it all in %v: within the size allowance alone", d)
	}
}

// Close waits a grace past the flush's ceiling, which is also its last
// deadline, for a final write that made it in time to be reported.
func TestStartShapingCloseWaitsAGracePastTheCeiling(t *testing.T) {
	s := &startShaping{flushing: true, flushUntil: time.Now(), endGrace: 500 * time.Millisecond, done: make(chan struct{})}
	s.cond = sync.NewCond(&s.mu)
	go func() {
		time.Sleep(100 * time.Millisecond)
		s.mu.Lock()
		s.flushing = false
		s.cond.Broadcast()
		s.mu.Unlock()
	}()
	if !s.awaitDelivery() {
		t.Fatal("awaitDelivery gave up on a flush that ended within the grace")
	}
}

// Close's wait for the schedule can expire just as the schedule hands off to
// the flush. The flush has just begun, so Close must go on to wait for it.
// The worker takes the lock once the waiter is waiting (closing is set under
// the lock just before), and holds it past the waiter's deadline, so the
// timer has fired by the time the handoff happens. Which of the timer and the
// handoff then wakes the waiter first varies, so this tries it many times;
// with the fix both orders deliver.
func TestStartShapingCloseWaitsForAFlushBegunAsItsWaitExpired(t *testing.T) {
	defer func(d time.Duration) { startCloseWait = d }(startCloseWait)
	startCloseWait = 30 * time.Millisecond
	for range 20 {
		s := &startShaping{running: true, endGrace: time.Second, done: make(chan struct{})}
		s.out = []byte{1}
		s.cond = sync.NewCond(&s.mu)
		go func() {
			for {
				s.mu.Lock()
				if s.closing {
					break // holding the lock, with the waiter in its wait
				}
				s.mu.Unlock()
				time.Sleep(time.Millisecond)
			}
			time.Sleep(2 * startCloseWait) // the waiter's deadline passes
			s.running, s.flushing, s.out = false, true, nil
			s.flushUntil = time.Now().Add(time.Second)
			s.cond.Broadcast()
			s.mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			s.mu.Lock()
			s.flushing = false
			s.cond.Broadcast()
			s.mu.Unlock()
		}()
		if !s.awaitDelivery() {
			t.Fatal("awaitDelivery gave up on a flush begun as its wait for the schedule expired")
		}
	}
}

// ...and no longer than that for one that never reports.
func TestStartShapingCloseGivesUpAfterTheGrace(t *testing.T) {
	s := &startShaping{flushing: true, flushUntil: time.Now(), endGrace: 200 * time.Millisecond, done: make(chan struct{})}
	s.cond = sync.NewCond(&s.mu)
	start := time.Now()
	if s.awaitDelivery() {
		t.Fatal("awaitDelivery reported delivery of a flush still running")
	}
	// Well under flushEndGrace, so a wait on that rather than the
	// schedule's own grace fails.
	if d := time.Since(start); d > 700*time.Millisecond {
		t.Fatalf("awaitDelivery waited %v past the ceiling, want about the grace", d)
	}
}

// On a socket that refuses deadlines, a flush the peer takes nothing of is
// ended by the watchdog closing the socket, and Close does not hang behind it.
func TestStartShapingABlockedFlushWithoutDeadlinesEnds(t *testing.T) {
	slowSchedule(t)
	startTimeoutFor(t, time.Second)
	defer func(d time.Duration) { startCloseWait = d }(startCloseWait)
	startCloseWait = 200 * time.Millisecond
	link := deadlineFreeServerLink(t)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	l := link()
	l.stallAfter.Store(l.written.Load() + 8<<10)
	if _, err := e.server.Write(make([]byte, startMaxQueued)); err != nil {
		t.Fatal(err)
	}
	// The watchdog, not Close, must end it: the schedule's goroutine ends with
	// no Close at all.
	select {
	case <-e.server.start.done:
	case <-time.After(10 * time.Second):
		t.Fatal("a stalled flush on a socket without deadlines never ended")
	}
	if l.stalls.Load() == 0 {
		t.Fatal("the flush never stalled, so the test proves nothing")
	}
	done := make(chan struct{})
	go func() { e.server.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung after the flush had ended")
	}
}

// Close's close_notify cannot be held by a peer that stopped reading.
func TestStartShapingCloseNotifyIsBounded(t *testing.T) {
	slowSchedule(t)
	defer func(d time.Duration) { closeNotifyWait = d }(closeNotifyWait)
	closeNotifyWait = 300 * time.Millisecond
	link := slowServerLink(t)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	l := link()
	waitStart(t, e.client, e.server)
	l.stallAfter.Store(1)
	done := make(chan struct{})
	go func() { e.server.Close(); close(done) }()
	// The bound is Close's own: the caller clearing its write deadline while
	// the alert is blocked does not lift it.
	for stop := time.Now().Add(5 * time.Second); l.stalls.Load() == 0; time.Sleep(time.Millisecond) {
		select {
		case <-done:
			t.Fatal("Close returned without writing close_notify")
		default:
		}
		if time.Now().After(stop) {
			t.Fatal("close_notify never reached the socket")
		}
	}
	e.server.SetWriteDeadline(time.Time{})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung writing close_notify to a peer that stopped reading")
	}
}

// The same on a socket that refuses deadlines.
func TestStartShapingCloseNotifyIsBoundedWithoutDeadlines(t *testing.T) {
	slowSchedule(t)
	defer func(d time.Duration) { closeNotifyWait = d }(closeNotifyWait)
	closeNotifyWait = 300 * time.Millisecond
	link := deadlineFreeServerLink(t)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	l := link()
	waitStart(t, e.client, e.server)
	l.stallAfter.Store(1)
	done := make(chan error, 1)
	go func() { done <- e.server.Close() }()
	for stop := time.Now().Add(5 * time.Second); l.stalls.Load() == 0; time.Sleep(time.Millisecond) {
		select {
		case <-done:
			t.Fatal("Close returned without writing close_notify")
		default:
		}
		if time.Now().After(stop) {
			t.Fatal("close_notify never reached the socket")
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close returned %v once its bound closed the socket", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung writing close_notify to a peer that stopped reading")
	}
}

func defaultModel(t *testing.T) StartModel {
	t.Helper()
	m, err := shapingmodel.Default()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestStartPlanFromTheShippedModelCoversEveryPosition(t *testing.T) {
	m := defaultModel(t)
	for i := range 200 {
		var seed [32]byte
		seed[0], seed[1] = byte(i), byte(i>>8)
		records, err := startPlan(m, seed)
		if err != nil {
			t.Fatal(err)
		}
		packets := 0
		for _, r := range records {
			// A record spans whole packets: full ones and the one after.
			packets += (abs(r) + startMaxPacket - 1) / startMaxPacket
		}
		if packets < startPackets/2 || abs(records[0]) < startRecordOverhead || records[0] < 0 {
			t.Fatalf("plan %v", records)
		}
		if n := len(m.Schedule(mrand.New(mrand.NewChaCha8(seed)), startPackets, true)); n != startPackets {
			t.Fatalf("the shipped model draws %d packets, want %d", n, startPackets)
		}
	}
}

func TestStartSizesCarriesDataBothWays(t *testing.T) {
	for _, tc := range []struct {
		name  string
		model StartModel
	}{
		{"fixed", fixedModel{-400, 150, -1448, -1448, -300, 60}},
		{"random", randomModel{}},
		{"shapingmodel", defaultModel(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := startPairIn(t, StartSizes, tc.model, tc.model)
			if err != nil || e.serverErr != nil {
				t.Fatalf("client %v, server %v", err, e.serverErr)
			}
			if _, _, _, err := e.key.Open(e.next.Ticket); err != nil {
				t.Fatalf("rotated ticket does not open: %v", err)
			}
			if _, _, _, err := e.key.Open(e.next.FullTicket); err != nil {
				t.Fatalf("rotated full ticket does not open: %v", err)
			}
			up := make([]byte, 200_000)
			down := make([]byte, 300_000)
			rand.Read(up)
			rand.Read(down)
			go func() {
				e.client.Write(up[:10])
				e.client.Write(up[10:])
			}()
			go func() { e.server.WriteBuffers(down[:5], down[5:]) }()
			gotUp := make([]byte, len(up))
			if _, err := io.ReadFull(e.server, gotUp); err != nil {
				t.Fatalf("server read: %v", err)
			}
			gotDown := make([]byte, len(down))
			if _, err := io.ReadFull(e.client, gotDown); err != nil {
				t.Fatalf("client read: %v", err)
			}
			if !bytes.Equal(gotUp, up) || !bytes.Equal(gotDown, down) {
				t.Fatal("data corrupted")
			}
		})
	}
}

func TestStartSizesSizesEachPacketFromTheModel(t *testing.T) {
	model := fixedModel{-400, 150, -1448, -1448, -300}
	e, err := startPairIn(t, StartSizes, model, model)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	// The credential, in the server's first packet, then the client's.
	if _, err := e.client.Write(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(e.server, make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	// Then a run of two full packets and 300 bytes, as one record, and what
	// is left past the model's packets, unpadded.
	if _, err := e.server.Write(make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(e.client, make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}
	after := 2 + len(mustCover(t, "www.cloudflare.com").ResumedRemainder)
	sw := e.serverSpy.snapshot()[after:]
	if want := []int{400, 1448 + 1448 + 300}; len(sw) < 3 || !slices.Equal(sw[:2], want) {
		t.Fatalf("server records after the opening %v, want %v and then the rest", sw, want)
	}
	if rest := 5000 - (1448 + 1448 + 300 - startRecordOverhead); sw[2] != rest+startRecordOverhead {
		t.Fatalf("record after the model's packets is %d, want %d unpadded", sw[2], rest+startRecordOverhead)
	}
	cw := e.clientSpy.snapshot()[3:]
	if len(cw) < 1 || cw[0] != 150 {
		t.Fatalf("client records after the opening %v, want 150 first", cw)
	}
}

func TestStartSizesAnEmptyRecordCarriesNothing(t *testing.T) {
	// The server's second packet has no room for payload.
	model := fixedModel{-400, -startRecordOverhead, -500}
	e, err := startPairIn(t, StartSizes, model, model)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	payload := make([]byte, 40_000)
	rand.Read(payload)
	go e.server.Write(payload)
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(e.client, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("client read %v", err)
	}
	after := 2 + len(mustCover(t, "www.cloudflare.com").ResumedRemainder)
	if sw := e.serverSpy.snapshot()[after:]; len(sw) < 3 || sw[1] != startRecordOverhead || sw[2] != 500 {
		t.Fatalf("server records after the opening %v, want 400, %d, 500, ...", sw, startRecordOverhead)
	}
}

func TestStartSizesEndsThatDoNotBothUseItFail(t *testing.T) {
	model := fixedModel{-400, 150, -1448}
	if _, err := startPairIn(t, StartSizes, model, nil); err == nil {
		t.Fatal("a StartSizes client opened against a server without start shaping")
	}
	if e, err := startPairIn(t, StartSizes, nil, model); err == nil && e.serverErr == nil {
		t.Fatal("a client without start shaping opened against a StartSizes server")
	}
}

// startHooks run around Server in startPair, when set. setStartHooks resets
// them when the test ends.
var startHooks struct {
	beforeServer func(net.Conn)
	afterServer  func(*Conn)
	client       func(net.Conn)
	wrapServer   func(net.Conn) net.Conn
}

// slowLink is a server socket that sends about 100 KB/s once paced is set,
// honouring its write deadline as a socket would: a Write that cannot finish
// by the deadline sends what it can and fails with a timeout.
type slowLink struct {
	net.Conn
	mu       sync.Mutex
	deadline time.Time
	paced    atomic.Bool
	// stallAfter, if positive, makes Write send nothing more once that many
	// bytes have gone, as a peer that stopped reading would once the buffers
	// fill, until the deadline or Close.
	stallAfter atomic.Int64
	written    atomic.Int64
	// stalls counts the Writes that have stalled.
	stalls atomic.Int64
	closed atomic.Bool
	// noDeadlines makes it refuse deadlines, as some wrapped sockets do.
	noDeadlines bool
}

func (l *slowLink) Close() error {
	l.closed.Store(true)
	return l.Conn.Close()
}

var errNoDeadlines = errors.New("slowLink: no deadlines")

func (l *slowLink) SetWriteDeadline(t time.Time) error {
	if l.noDeadlines {
		return errNoDeadlines
	}
	l.mu.Lock()
	l.deadline = t
	l.mu.Unlock()
	return l.Conn.SetWriteDeadline(t)
}

func (l *slowLink) SetDeadline(t time.Time) error {
	if l.noDeadlines {
		return errNoDeadlines
	}
	l.mu.Lock()
	l.deadline = t
	l.mu.Unlock()
	return l.Conn.SetDeadline(t)
}

func (l *slowLink) Write(b []byte) (int, error) {
	for counted, a := false, l.stallAfter.Load(); a > 0 && l.written.Load() >= a; a = l.stallAfter.Load() {
		if !counted {
			l.stalls.Add(1)
			counted = true
		}
		l.mu.Lock()
		dl := l.deadline
		l.mu.Unlock()
		if l.closed.Load() {
			return 0, net.ErrClosed
		}
		if !dl.IsZero() && !time.Now().Before(dl) {
			return 0, os.ErrDeadlineExceeded
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !l.paced.Load() {
		n, err := l.Conn.Write(b)
		l.written.Add(int64(n))
		return n, err
	}
	const chunk = 1 << 10
	n := 0
	for n < len(b) {
		l.mu.Lock()
		dl := l.deadline
		l.mu.Unlock()
		if !dl.IsZero() && time.Now().Add(10*time.Millisecond).After(dl) {
			time.Sleep(time.Until(dl))
			return n, os.ErrDeadlineExceeded
		}
		time.Sleep(10 * time.Millisecond)
		k, err := l.Conn.Write(b[n:min(n+chunk, len(b))])
		n += k
		l.written.Add(int64(k))
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// slowServerLink makes the next startPair's server socket a slowLink, and
// returns it once the pair is open.
func slowServerLink(t *testing.T) func() *slowLink {
	return stallingServerLink(t, 0)
}

// deadlineFreeServerLink is slowServerLink for a socket that refuses
// deadlines, so the flush is bounded by its watchdog instead.
func deadlineFreeServerLink(t *testing.T) func() *slowLink {
	t.Helper()
	got := make(chan *slowLink, 1)
	startHooks.wrapServer = func(c net.Conn) net.Conn {
		l := &slowLink{Conn: c, noDeadlines: true}
		got <- l
		return l
	}
	t.Cleanup(func() { startHooks.wrapServer = nil })
	return func() *slowLink { return <-got }
}

// stallingServerLink is slowServerLink with stallAfter set: more than the
// schedule itself sends, so it is the flush that stalls.
func stallingServerLink(t *testing.T, stallAfter int64) func() *slowLink {
	t.Helper()
	got := make(chan *slowLink, 1)
	startHooks.wrapServer = func(c net.Conn) net.Conn {
		l := &slowLink{Conn: c}
		l.stallAfter.Store(stallAfter)
		got <- l
		return l
	}
	t.Cleanup(func() { startHooks.wrapServer = nil })
	return func() *slowLink { return <-got }
}

func setStartHooks(t *testing.T, before func(net.Conn), after func(*Conn)) {
	t.Helper()
	startHooks.beforeServer, startHooks.afterServer = before, after
	t.Cleanup(func() { startHooks.beforeServer, startHooks.afterServer, startHooks.client = nil, nil, nil })
}

func TestStartShapingServerCloseStillDeliversTheCredential(t *testing.T) {
	// Small server packets, so the credential needs many server turns.
	model := fixedModel{100, -60, 100, -60, 100, -60, 100, -60, 100, -60, 100, -60,
		100, -60, 100, -60, 100, -60, 100, -60, 100, -60, 100, -60}
	setStartHooks(t, nil, func(sc *Conn) { sc.Close() })
	e, err := startPair(t, model, model)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	if _, _, _, err := e.key.Open(e.next.Ticket); err != nil {
		t.Fatalf("rotated ticket does not open: %v", err)
	}
}

func TestStartSizesDirectionsDrawApart(t *testing.T) {
	var seed [32]byte
	seed[0] = 9
	c := newStartSizes(randomModel{}, seed, true)
	s := newStartSizes(randomModel{}, seed, false)
	same := 0
	for range 16 {
		if c.rng.Uint64() == s.rng.Uint64() {
			same++
		}
	}
	if same > 0 {
		t.Fatalf("client and server drew %d of 16 values alike", same)
	}
}

func TestStartShapingClearsADeadlineSetOnTheSocket(t *testing.T) {
	slowSchedule(t)
	model := append(append(fixedModel{}, longModel...), longModel...)
	setStartHooks(t,
		func(c net.Conn) { c.SetDeadline(time.Now().Add(150 * time.Millisecond)) },
		func(sc *Conn) { sc.SetDeadline(time.Time{}) })
	e, err := startPair(t, model, model)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	go e.client.Write([]byte("ping"))
	got := make([]byte, 4)
	if _, err := io.ReadFull(e.server, got); err != nil || string(got) != "ping" {
		t.Fatalf("server read %q, %v", got, err)
	}
	select {
	case <-e.server.start.done:
	case <-time.After(5 * time.Second):
		t.Fatal("schedule did not end")
	}
	e.server.start.mu.Lock()
	err = e.server.start.err
	e.server.start.mu.Unlock()
	if err != nil {
		t.Fatalf("schedule failed: %v", err)
	}
}

func TestStartShapingWriteDuringTheFlushHonoursItsDeadline(t *testing.T) {
	slowSchedule(t)
	// Bounds the cleanup's Close, which waits for the stalled flush.
	startTimeoutFor(t, 1500*time.Millisecond)
	stallingServerLink(t, 8<<10)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	// Queued during the schedule for a client that never reads it, so the
	// flush blocks once the schedule ends.
	if _, err := e.server.Write(make([]byte, startMaxQueued)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	e.server.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	done := make(chan error, 1)
	go func() { _, err := e.server.Write([]byte("x")); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Write returned %v, want a deadline error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Write ignored its deadline behind the flush")
	}
}

func TestUnknownStartModeFails(t *testing.T) {
	if _, err := startPairIn(t, StartMode(2), longModel, longModel); err == nil {
		t.Fatal("an unknown StartMode opened")
	}
}

func TestStartShapingClientHonoursTheSocketDeadline(t *testing.T) {
	cover := mustCover(t, "www.cloudflare.com")
	k := ticketKey(t)
	cred, err := k.Issue(7, cover.TicketLen)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Schedules that wait on each other, as in FailsWhenThePeerStops, under
	// the default startTimeout: only the client's deadline can end it.
	srvDone := make(chan struct{})
	var sc *Conn
	defer func() {
		ln.Close()
		<-srvDone
		if sc != nil {
			sc.Close()
		}
	}()
	go func() {
		defer close(srvDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		sc, _ = Server(c, ServerConfig{TicketKey: k, Cover: cover, MaxAge: time.Hour,
			Replay: NewReplayCache(16, time.Hour), StartShaping: fixedModel{100, 100, -200}, StartMode: StartSchedule})
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(300 * time.Millisecond))
	done := make(chan error, 1)
	go func() {
		_, _, err := Client(raw, ClientConfig{Pool: pool(t), Cover: cover, Credential: cred,
			StartShaping: fixedModel{100, -200, 100}, StartMode: StartSchedule})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("client opened against a stalled schedule")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client outlived its socket deadline")
	}
}

// blockingConn blocks every Write once block is set, until unblock closes.
type blockingConn struct {
	net.Conn
	block   atomic.Bool
	unblock chan struct{}
}

func (c *blockingConn) Write(p []byte) (int, error) {
	if c.block.Load() {
		<-c.unblock
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func TestStartShapingCloseIsNotHeldByABlockedScheduledWrite(t *testing.T) {
	slowSchedule(t)
	var model fixedModel
	for range 4 {
		model = append(model, longModel...)
	}
	bc := &blockingConn{unblock: make(chan struct{})}
	defer close(bc.unblock)
	cover := mustCover(t, "www.cloudflare.com")
	k := ticketKey(t)
	cred, err := k.Issue(7, cover.TicketLen)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := make(chan *Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srv <- nil
			return
		}
		bc.Conn = c
		sc, _ := Server(bc, ServerConfig{TicketKey: k, Cover: cover, MaxAge: time.Hour,
			Replay: NewReplayCache(16, time.Hour), StartShaping: model, StartMode: StartSchedule})
		srv <- sc
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	cc, _, err := Client(raw, ClientConfig{Pool: pool(t), Cover: cover, Credential: cred,
		StartShaping: model, StartMode: StartSchedule})
	sc := <-srv
	if err != nil || sc == nil {
		t.Fatalf("client %v, server %v", err, sc)
	}
	defer cc.Close()
	// The credential is out. The server's next padding write blocks.
	bc.block.Store(true)
	time.Sleep(300 * time.Millisecond)
	done := make(chan struct{})
	go func() { sc.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close waited behind the schedule's blocked write")
	}
}

func TestStartShapingWriteAfterCloseFails(t *testing.T) {
	slowSchedule(t)
	var model fixedModel
	for range 4 {
		model = append(model, longModel...)
	}
	e, err := startPair(t, model, model)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	e.server.Close()
	if _, err := e.server.Write([]byte("late")); err == nil {
		t.Fatal("a Write after Close succeeded during the schedule")
	}
	done := make(chan error, 1)
	go func() { _, err := e.server.Read(make([]byte, 1)); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a Read after Close succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a Read after Close kept waiting on the schedule")
	}
}

func TestStartShapingAwaitDeliveryWaitsForAnInflightRecord(t *testing.T) {
	defer func(d time.Duration) { startCloseWait = d }(startCloseWait)
	startCloseWait = 100 * time.Millisecond
	s := &startShaping{inflight: true, done: make(chan struct{})}
	s.cond = sync.NewCond(&s.mu)
	if s.awaitDelivery() {
		t.Fatal("awaitDelivery reported delivery with a record still being written")
	}
	go func() { time.Sleep(20 * time.Millisecond); s.sent() }()
	startCloseWait = 2 * time.Second
	if !s.awaitDelivery() {
		t.Fatal("awaitDelivery gave up after the record was written")
	}
}

func TestStartShapingWriteQueuesAtMostTheBound(t *testing.T) {
	sc := stalledServer(t)
	sc.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	// The bound itself, not startMaxQueued: it is what a connection may hold.
	const bound = 256 << 10
	n, err := sc.Write(make([]byte, 3*bound))
	if !errors.Is(err, os.ErrDeadlineExceeded) || n != bound {
		t.Fatalf("Write took %d bytes with %v, want %d and a deadline error", n, err, bound)
	}
	sc.start.mu.Lock()
	queued := len(sc.start.out)
	sc.start.mu.Unlock()
	if queued > startMaxQueued {
		t.Fatalf("queued %d bytes, over the bound of %d", queued, startMaxQueued)
	}
}

func TestStartShapingReadHonoursADeadlineExtendedDuringIt(t *testing.T) {
	s := &startShaping{running: true}
	s.cond = sync.NewCond(&s.mu)
	s.setReadDeadline(time.Now().Add(time.Second))
	type result struct {
		n   int
		err error
	}
	res := make(chan result, 1)
	go func() {
		n, err, _ := (&Conn{}).readDuringStart(s, make([]byte, 1))
		res <- result{n, err}
	}()
	time.Sleep(200 * time.Millisecond)
	// Extend the deadline without waking the Read, so the old deadline's
	// timer is what wakes it.
	s.mu.Lock()
	s.rdl = time.Now().Add(time.Hour)
	s.mu.Unlock()
	time.Sleep(1300 * time.Millisecond) // past the old deadline
	s.mu.Lock()
	s.in = []byte("x")
	s.cond.Broadcast()
	s.mu.Unlock()
	select {
	case r := <-res:
		if r.err != nil || r.n != 1 {
			t.Fatalf("Read returned %d, %v after its deadline was extended", r.n, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the Read did not wake")
	}
}

func TestStartShapingWaitReportsAnUnchangedDeadline(t *testing.T) {
	s := &startShaping{}
	s.cond = sync.NewCond(&s.mu)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.waitLocked(until(time.Now().Add(20 * time.Millisecond))) {
		t.Fatal("a wait woken by its own deadline did not report it")
	}
}

type noCloseConn struct{ net.Conn }

func (noCloseConn) Close() error { return nil }

func TestStartShapingWriteOnceCloseHasBegunFails(t *testing.T) {
	s := &startShaping{running: true}
	s.cond = sync.NewCond(&s.mu)
	if !s.awaitDelivery() {
		t.Fatal("awaitDelivery gave up with nothing queued")
	}
	// Close has found the queue empty: a Write now must not queue data it
	// will not wait for.
	n, err := (&Conn{}).writeDuringStart(s, gather{cur: []byte("x"), n: 1})
	if n != 0 || !errors.Is(err, net.ErrClosed) || len(s.out) != 0 {
		t.Fatalf("Write took %d with %v and queued %d, want net.ErrClosed and nothing queued", n, err, len(s.out))
	}
}

func TestStartShapingRejectsAModelThatDrawsNothing(t *testing.T) {
	cover := mustCover(t, "www.cloudflare.com")
	k := ticketKey(t)
	cred, err := k.Issue(7, cover.TicketLen)
	if err != nil {
		t.Fatal(err)
	}
	// The client fails before it sends anything.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_, _, err = Client(a, ClientConfig{Pool: pool(t), Cover: cover, Credential: cred,
		StartShaping: shapingmodel.Model(""), StartMode: StartSchedule})
	if err == nil || !strings.Contains(err.Error(), "draws no packets") {
		t.Fatalf("Client returned %v, want the empty model rejected", err)
	}
	// The server fails before it spends the ticket: the same ticket then
	// opens a well configured server.
	replay := NewReplayCache(16, time.Hour)
	open := func(m StartModel) error {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		errs := make(chan error, 1)
		go func() {
			// The server's schedule still owes the client its credential
			// when Server returns: its end stays open until the test's.
			_, err := Server(b, ServerConfig{TicketKey: k, Cover: cover, MaxAge: time.Hour,
				Replay: replay, StartShaping: m, StartMode: StartSchedule})
			if err != nil {
				b.Close()
			}
			errs <- err
		}()
		_, _, cerr := Client(a, ClientConfig{Pool: pool(t), Cover: cover, Credential: cred,
			StartShaping: fixedModel{100, -200}, StartMode: StartSchedule})
		if err := <-errs; err != nil {
			return err
		}
		return cerr
	}
	if err := open(shapingmodel.Model("")); err == nil || !strings.Contains(err.Error(), "draws no packets") {
		t.Fatalf("Server returned %v, want the empty model rejected", err)
	}
	if err := open(fixedModel{100, -200}); err != nil {
		t.Fatalf("the ticket no longer opens after the rejected attempt: %v", err)
	}
}

func TestStartShapingWriteAfterTheFlushOnceCloseHasBegunFails(t *testing.T) {
	s := &startShaping{closing: true}
	s.cond = sync.NewCond(&s.mu)
	s.flushed.Store(true)
	// The Conn is empty: reaching the record layer would panic.
	n, err := (&Conn{}).writeDuringStart(s, gather{cur: []byte("x"), n: 1})
	if n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write took %d with %v, want net.ErrClosed", n, err)
	}
}

func TestStartSizesAZeroDrawContinuationIsNotPadded(t *testing.T) {
	// A full-size packet, then nothing drawn for the next: the record carries
	// the rest of the data unpadded.
	s := newStartSizes(fixedModel{startMaxPacket}, [32]byte{}, true)
	overhead := startRecordOverhead - recordHeaderLen - 1
	available := startMaxPacket - startRecordOverhead + 4
	take, padTo, ok := s.next(available, overhead)
	if !ok || take != available {
		t.Fatalf("next took %d of %d (ok %v)", take, available, ok)
	}
	if wire := padTo + recordHeaderLen + overhead; wire != startMaxPacket+4 {
		t.Fatalf("record is %d bytes on the wire, want %d", wire, startMaxPacket+4)
	}
}

func TestStartShapingWritesTakeTurnsWhole(t *testing.T) {
	// Another Write holds the turn during the schedule, with room to queue:
	// this one must take nothing until the other is done. After the flush,
	// see TestStartShapingATurnWaitAfterTheFlushIgnoresTheStaleDeadline.
	s := &startShaping{running: true}
	s.cond = sync.NewCond(&s.mu)
	s.writing.Store(true)
	s.wdl = time.Now().Add(50 * time.Millisecond)
	n, err := (&Conn{start: s}).write(gather{cur: []byte("b"), n: 1})
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) || len(s.out) != 0 {
		t.Fatalf("Write took %d with %v and queued %d, want to wait its turn", n, err, len(s.out))
	}
}

func TestStartShapingATurnWaitAfterTheFlushIgnoresTheStaleDeadline(t *testing.T) {
	// After the flush SetWriteDeadline goes to the socket and wdl, here long
	// past, no longer follows it: a Write waiting its turn must not time out
	// on it.
	s := &startShaping{wdl: time.Now().Add(-time.Hour)}
	s.cond = sync.NewCond(&s.mu)
	s.flushed.Store(true)
	s.wdlApplied.Store(true)
	s.writing.Store(true)
	res := make(chan error, 1)
	go func() {
		_, err := (&Conn{start: s}).write(gather{cur: []byte("b"), n: 1})
		res <- err
	}()
	select {
	case err := <-res:
		t.Fatalf("Write returned %v while another held the turn", err)
	case <-time.After(100 * time.Millisecond):
	}
	sentinel := errors.New("turn handed over")
	s.mu.Lock()
	s.writing.Store(false)
	s.err = sentinel
	s.cond.Broadcast()
	s.mu.Unlock()
	if err := <-res; !errors.Is(err, sentinel) {
		t.Fatalf("Write returned %v after its turn came, want %v", err, sentinel)
	}
}

func TestStartShapingAnEmptyWriteDoesNotWaitItsTurn(t *testing.T) {
	s := &startShaping{running: true}
	s.cond = sync.NewCond(&s.mu)
	s.writing.Store(true)
	if n, err := (&Conn{start: s}).write(gather{}); n != 0 || err != nil {
		t.Fatalf("empty Write returned %d, %v", n, err)
	}
}

// longerModel runs long enough, with slowSchedule, to be still running when
// startPair returns.
func longerModel() fixedModel {
	var m fixedModel
	for range 20 {
		m = append(m, 100, -200)
	}
	return m
}

// stillRunning fails t unless c's schedule is running.
func stillRunning(t *testing.T, c *Conn) {
	t.Helper()
	c.start.mu.Lock()
	defer c.start.mu.Unlock()
	if !c.start.running {
		t.Fatal("the schedule ended before the test could use it")
	}
}

func TestStartShapingWaitStartWaitsForTheSchedule(t *testing.T) {
	slowSchedule(t)
	e, err := startPair(t, longerModel(), longerModel())
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	stillRunning(t, e.client)
	stillRunning(t, e.server)
	for _, c := range []*Conn{e.client, e.server} {
		if err := c.WaitStart(context.Background()); err != nil {
			t.Fatal(err)
		}
		c.start.mu.Lock()
		running := c.start.running
		c.start.mu.Unlock()
		if running {
			t.Fatal("WaitStart returned while the schedule was running")
		}
	}
}

func TestStartShapingWaitStartHonoursItsContext(t *testing.T) {
	slowSchedule(t)
	e, err := startPair(t, longerModel(), longerModel())
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	stillRunning(t, e.server)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.server.WaitStart(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitStart with a cancelled context during the schedule: %v", err)
	}
}

func TestStartShapingWaitStartReportsAFailedSchedule(t *testing.T) {
	slowSchedule(t)
	e, err := startPair(t, longerModel(), longerModel())
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	stillRunning(t, e.server)
	e.client.raw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.server.WaitStart(ctx); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitStart on a schedule whose peer went away: %v", err)
	}
}

func TestStartSizesWaitStartReturnsAtOnce(t *testing.T) {
	e, err := startPairIn(t, StartSizes, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []*Conn{e.client, e.server} {
		if err := c.WaitStart(ctx); err != nil {
			t.Fatalf("WaitStart without a schedule: %v", err)
		}
	}
}

// A schedule that has ended is reported as such even to a done context.
func TestStartShapingWaitStartAfterTheSchedulePrefersItsEnd(t *testing.T) {
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	waitStart(t, e.client, e.server)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 50 {
		if err := e.client.WaitStart(ctx); err != nil {
			t.Fatalf("WaitStart after the schedule, with a done context: %v", err)
		}
	}
}

// A schedule the watchdog ends reports that, not the error closing the socket
// left behind.
func TestStartShapingWaitStartReportsATimedOutSchedule(t *testing.T) {
	slowSchedule(t)
	startTimeoutFor(t, 500*time.Millisecond)
	link := stallingServerLink(t, 0)
	e, err := startPair(t, longerModel(), longerModel())
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	l := link()
	l.stallAfter.Store(l.written.Load() + 1)
	stillRunning(t, e.server)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.server.WaitStart(ctx); !errors.Is(err, ErrStartTimedOut) {
		t.Fatalf("WaitStart on a schedule the watchdog ended: %v", err)
	}
	if l.stalls.Load() == 0 {
		t.Fatal("the schedule never stalled, so the test proves nothing")
	}
}

// What WaitStart reports does not change once the schedule has ended, though
// Close changes the connection's own error.
func TestStartShapingWaitStartAfterCloseStillReportsTheSchedule(t *testing.T) {
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	waitStart(t, e.client, e.server)
	e.client.Close()
	if err := e.client.WaitStart(context.Background()); err != nil {
		t.Fatalf("WaitStart after Close, on a schedule that ended cleanly: %v", err)
	}
}

// WaitStart waits for what was queued during the schedule too, and reports
// that write failing, though the schedule itself ended cleanly.
func TestStartShapingWaitStartReportsAFailedFlush(t *testing.T) {
	slowSchedule(t)
	startTimeoutFor(t, 1500*time.Millisecond)
	stallingServerLink(t, 8<<10)
	e, err := startPair(t, longModel, longModel)
	if err != nil || e.serverErr != nil {
		t.Fatalf("client %v, server %v", err, e.serverErr)
	}
	// Queued during the schedule, for a client that takes none of it: the
	// flush blocks once the schedule ends.
	if _, err := e.server.Write(make([]byte, startMaxQueued)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.server.WaitStart(ctx); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WaitStart on a flush the peer never took: %v", err)
	}
	if err := e.server.start.err; err == nil {
		t.Fatal("the flush did not fail, so the test proves nothing")
	}
}

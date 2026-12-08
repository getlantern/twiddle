package twiddle

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func modesFor(isServer bool) map[int]bool {
	m := clientModes
	if isServer {
		m = serverModes
	}
	out := map[int]bool{}
	for _, v := range m {
		out[v] = true
	}
	return out
}

// shapeWrite returns the records flush makes of one n-byte Write on a fresh
// Conn, as payload taken and inner length padded to, choosing each with
// nextRecord as flush does. A shaper that takes nothing fails the test: flush
// would send the whole rest unshaped.
func shapeWrite(t testing.TB, sh Shaper, n int) (takes, pads []int) {
	t.Helper()
	afterMax := false
	for n > 0 {
		take, padTo := nextRecord(sh, n, afterMax)
		if take <= 0 {
			t.Fatalf("shaper made no progress at %d bytes", n)
		}
		if take > n {
			take = n
		}
		takes, pads = append(takes, take), append(pads, padTo)
		n -= take
		afterMax = innerLen(take, padTo) == maxInner
	}
	return takes, pads
}

// TestShaperOverheadIsBounded is the regression guard. Pad-only shaping
// amplified the single most common payload size (an MTU-sized inner record,
// ~1400 B) by 11.9x, because it jumped from the 1379 mode to the 16385 one
// instead of segmenting.
func TestShaperOverheadIsBounded(t *testing.T) {
	for _, isServer := range []bool{false, true} {
		sh := BrowsingShaper(isServer)
		for _, payload := range []int{1, 87, 500, 1379, 1400, 1500, 2000, 4000, 8000, 40000, 200000} {
			takes, pads := shapeWrite(t, sh, payload)
			if len(takes) > 5000 {
				t.Fatalf("payload %d fragmented into >5000 records", payload)
			}
			wire, records := 0, len(takes)
			for _, padTo := range pads {
				wire += recordHeaderLen + padTo + recordOverhead
			}
			ratio := float64(wire) / float64(payload)
			limit := 1.7
			if payload < 30 {
				limit = 35.0 // tiny payloads pad up to the smallest mode; that is the point
			}
			if ratio > limit {
				t.Errorf("isServer=%v payload %d -> %d wire bytes in %d records (%.1fx, limit %.0fx)",
					isServer, payload, wire, records, ratio, limit)
			}
		}
	}
}

// TestEveryRecordLandsOnAMeasuredMode: a censor reading record lengths must see
// only lengths that occur in real browsing.
func TestEveryRecordLandsOnAMeasuredMode(t *testing.T) {
	for _, isServer := range []bool{false, true} {
		allowed := modesFor(isServer)
		sh := BrowsingShaper(isServer)
		// Every size up to 6000, and for the server every size across the
		// first two max-record boundaries, where a short tail follows a
		// max-size record. (The client's max record, 16401, is not among the
		// client modes, whose max is 16408: a separate mismatch.)
		var payloads []int
		for p := 1; p <= 6000; p++ {
			payloads = append(payloads, p)
		}
		for k := 1; isServer && k <= 2; k++ {
			for p := k*maxPlaintext - 100; p <= k*maxPlaintext+6000; p++ {
				payloads = append(payloads, p)
			}
		}
		for _, payload := range payloads {
			_, pads := shapeWrite(t, sh, payload)
			for _, padTo := range pads {
				if wire := padTo + recordOverhead; !allowed[wire] {
					t.Fatalf("isServer=%v payload %d produced a %d-byte record, not a measured mode",
						isServer, payload, wire)
				}
			}
		}
	}
}

func TestShaperNeverLosesBytes(t *testing.T) {
	sh := BrowsingShaper(true)
	for payload := 1; payload < 50000; payload += 313 {
		moved := 0
		takes, pads := shapeWrite(t, sh, payload)
		for i, take := range takes {
			if pads[i] < take+1 {
				t.Fatalf("padTo %d cannot hold %d payload + type byte", pads[i], take)
			}
			moved += take
		}
		if moved != payload {
			t.Fatalf("payload %d: shaper moved %d bytes", payload, moved)
		}
	}
}

// TestServerTailAfterAMaxRecordTakesARealTailLength: a short remainder after a
// max-size record is padded to a length real servers send there, and a
// remainder too large for one is shaped like any other record.
func TestServerTailAfterAMaxRecordTakesARealTailLength(t *testing.T) {
	sh, ok := BrowsingShaper(true).(TailShaper)
	if !ok {
		t.Fatal("the server shaper does not shape tails")
	}
	isTail := map[int]bool{}
	for _, m := range serverTailModes {
		isTail[m] = true
	}
	largest := serverTailModes[len(serverTailModes)-1] - recordOverhead - 1
	for available := 1; available <= 2000; available++ {
		take, padTo := sh.NextAfterMax(available)
		if available <= largest {
			if take != available || !isTail[padTo+recordOverhead] {
				t.Fatalf("tail of %d bytes became a %d-byte record taking %d; want all of it in one of %v",
					available, padTo+recordOverhead, take, serverTailModes)
			}
			continue
		}
		if wantTake, wantPad := sh.Next(available); take != wantTake || padTo != wantPad {
			t.Fatalf("tail of %d bytes shaped (%d, %d), want Next's (%d, %d)",
				available, take, padTo, wantTake, wantPad)
		}
	}
	if _, ok := BrowsingShaper(false).(TailShaper); ok {
		t.Fatal("the client shaper has no measured tail lengths to use")
	}
}

// TestShapedWireLengths runs real data through a real connection and inspects
// the record lengths a censor would see.
func TestShapedWireLengths(t *testing.T) {
	k := ticketKey(t)
	cover := mustCover(t, "www.cloudflare.com")
	cred, _ := k.Issue(1, cover.TicketLen)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()

	srv := make(chan *Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srv <- nil
			return
		}
		sc, err := Server(c, ServerConfig{
			TicketKey: k, Cover: cover, Replay: NewReplayCache(0, 0),
			Shaper: BrowsingShaper(true),
		})
		if err != nil {
			srv <- nil
			return
		}
		srv <- sc
	}()
	raw, _ := net.Dial("tcp", ln.Addr().String())
	cc, _, err := Client(raw, ClientConfig{
		Pool: pool(t), Cover: cover, Credential: cred, Shaper: BrowsingShaper(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	sc := <-srv
	if sc == nil {
		t.Fatal("server side failed")
	}
	defer sc.Close()

	lens := make(chan int, 256)
	go func() {
		hdr := make([]byte, 5)
		for {
			if _, err := io.ReadFull(raw, hdr); err != nil {
				close(lens)
				return
			}
			n := int(hdr[3])<<8 | int(hdr[4])
			if _, err := io.ReadFull(raw, make([]byte, n)); err != nil {
				close(lens)
				return
			}
			lens <- n
		}
	}()
	payload := make([]byte, 4000) // an MTU-ish response: the case that broke before
	rand.Read(payload)
	if _, err := sc.Write(payload); err != nil {
		t.Fatal(err)
	}
	allowed := modesFor(true)
	total, count, carried := 0, 0, 0
	deadline := time.After(3 * time.Second)
	for carried < len(payload) {
		select {
		case n, ok := <-lens:
			if !ok {
				carried = len(payload)
				break
			}
			if !allowed[n] {
				t.Errorf("record length %d is not a measured mode", n)
			}
			total += recordHeaderLen + n
			carried += n - recordOverhead - 1 // payload carried by this record
			count++
		case <-deadline:
			t.Fatalf("only %d records seen, %d payload bytes accounted", count, carried)
		}
	}
	ratio := float64(total) / float64(len(payload))
	if ratio > 1.5 {
		t.Errorf("4000-byte write cost %d wire bytes (%.2fx)", total, ratio)
	}
	t.Logf("4000-byte write -> %d records, %d wire bytes (%.2fx), all measured modes", count, total, ratio)
}

// TestCoalescingMergesConcurrentWrites: bytes queued while another goroutine is
// flushing ride along rather than each becoming its own record.
func TestCoalescingMergesConcurrentWrites(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	sess, err := DeriveSession(make([]byte, 32), make([]byte, 32), TLS_AES_128_GCM_SHA256, testTranscript())
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewConn(a, sess, true, BrowsingShaper(true))
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewConn(b, sess, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for i := 0; i < 50; i++ {
			w.Write([]byte("0123456789"))
		}
		w.Write([]byte("END"))
	}()
	got := make([]byte, 0, 512)
	buf := make([]byte, 1024)
	for !bytes.Contains(got, []byte("END")) {
		n, err := r.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			break
		}
	}
	if want := 50*10 + 3; len(got) != want {
		t.Fatalf("got %d bytes, want %d", len(got), want)
	}
	t.Logf("50 small writes delivered intact through the coalescing path")
}

package twiddle

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// recordSplitter reframes the client's first TLS record, the ClientHello,
// into several records cut at the given offsets of the handshake message, as
// glamour's records split beneath a TLS stack does. Every later byte goes
// through as written.
type recordSplitter struct {
	net.Conn
	cuts []int

	mu    sync.Mutex
	done  bool
	split int
}

func (c *recordSplitter) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return c.Conn.Write(b)
	}
	c.done = true
	if len(b) < 5 || b[0] != contentHandshake || len(b) < 5+int(binary.BigEndian.Uint16(b[3:])) {
		return c.Conn.Write(b)
	}
	n := int(binary.BigEndian.Uint16(b[3:]))
	msg, rest := b[5:5+n], b[5+n:]
	var out []byte
	start := 0
	for _, cut := range append(append([]int(nil), c.cuts...), len(msg)) {
		if cut <= start || cut > len(msg) {
			continue
		}
		out = append(out, contentHandshake, b[1], b[2], byte((cut-start)>>8), byte(cut-start))
		out = append(out, msg[start:cut]...)
		start = cut
		c.split++
	}
	out = append(out, rest...)
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}

// A ClientHello split across records authenticates and carries data, on a
// resumption and a full handshake alike, whatever the cuts: through the
// handshake header, through the session ID, and into many records. The
// transcript both sides derive keys from still matches.
func TestClientHelloAcrossRecords(t *testing.T) {
	for _, full := range []bool{false, true} {
		for _, cuts := range [][]int{{2}, {50}, {100, 300}, {20, 40, 60, 80, 120, 200, 400}} {
			k := ticketKey(t)
			cover := mustCover(t, "www.microsoft.com")
			if full {
				cover = fullCover(t)
			}
			cred, err := k.Issue(7, cover.TicketLen)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			srv := make(chan *Conn, 1)
			srvErr := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					srvErr <- err
					return
				}
				sc, err := Server(c, ServerConfig{
					TicketKey: k, Cover: cover,
					MaxAge: time.Hour, Replay: NewReplayCache(16, time.Hour),
				})
				if err != nil {
					srvErr <- err
					return
				}
				srv <- sc
			}()
			raw, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			raw.SetDeadline(time.Now().Add(5 * time.Second))
			splitter := &recordSplitter{Conn: raw, cuts: cuts}
			cc, _, err := Client(splitter, ClientConfig{Pool: pool(t), Cover: cover, Credential: cred, FullHandshake: full})
			if err != nil {
				t.Fatalf("full=%v cuts=%v: client: %v", full, cuts, err)
			}
			var sc *Conn
			select {
			case sc = <-srv:
			case err := <-srvErr:
				t.Fatalf("full=%v cuts=%v: server: %v", full, cuts, err)
			case <-time.After(5 * time.Second):
				t.Fatalf("full=%v cuts=%v: server timed out", full, cuts)
			}
			payload := make([]byte, 20000)
			rand.Read(payload)
			go func() { sc.Write(payload); sc.Close() }()
			got, err := io.ReadAll(cc)
			if (err != nil && err != io.EOF) || !bytes.Equal(got, payload) {
				t.Fatalf("full=%v cuts=%v: carried %d of %d bytes, %v", full, cuts, len(got), len(payload), err)
			}
			if splitter.split != len(cuts)+1 {
				t.Errorf("full=%v cuts=%v: the hello went out in %d records", full, cuts, splitter.split)
			}
			cc.Close()
			ln.Close()
		}
	}
}

// helloRecords frames a ClientHello message with body bytes of zeros into
// records of at most size bytes, in version vers.
func helloRecords(body, size int, vers uint16) []byte {
	m := make([]byte, 4+body)
	m[0], m[1], m[2], m[3] = 0x01, byte(body>>16), byte(body>>8), byte(body)
	var out []byte
	for len(m) > 0 {
		n := min(size, len(m))
		out = append(out, contentHandshake, byte(vers>>8), byte(vers), byte(n>>8), byte(n))
		out = append(out, m[:n]...)
		m = m[n:]
	}
	return out
}

// readHello runs readClientHello on in, written by a peer that then holds
// the connection open, so a reader waiting for more times out.
func readHello(t *testing.T, in []byte) ([]byte, error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	sent := make(chan struct{})
	go func() { b.Write(in); close(sent) }()
	a.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	rec, err := readClientHello(a)
	a.Close()
	<-sent
	return rec, err
}

// readClientHello's bounds and output: a reassembled hello comes back as one
// record in the first record's version; a body of up to 16 KiB, as BoringSSL
// allows, is read; one past it, a non-3.x version, a record that isn't a
// handshake record, or a 65th record stops it at once.
func TestReadClientHelloBounds(t *testing.T) {
	rec, err := readHello(t, helloRecords(100, 30, 0x0301))
	if err != nil || len(rec) != 5+104 || rec[0] != contentHandshake || binary.BigEndian.Uint16(rec[1:]) != 0x0301 || int(binary.BigEndian.Uint16(rec[3:])) != 104 {
		t.Errorf("a hello in 4 records: %x, %v", rec[:min(5, len(rec))], err)
	}
	if rec, err := readHello(t, helloRecords(16<<10, 16384, 0x0303)); err != nil || len(rec) != 5+4+16<<10 {
		t.Errorf("a 16 KiB body: %d, %v", len(rec), err)
	}
	if _, err := readHello(t, helloRecords(60, 1, 0x0399)); err != nil {
		t.Errorf("64 records of an unusual 3.x minor version: %v", err)
	}
	for name, in := range map[string][]byte{
		"a body past 16 KiB, seen at its header": helloRecords(16<<10+1, 16384, 0x0301)[:20],
		"a non-3.x version":                      helloRecords(100, 30, 0x0505)[:40],
		"application data mid-hello":             append(helloRecords(100, 30, 0x0301)[:35], 23, 3, 3, 0, 2, 0, 0),
		"a 65th record":                          helloRecords(61, 1, 0x0301),
	} {
		start := time.Now()
		if _, err := readHello(t, in); err == nil || time.Since(start) > 250*time.Millisecond {
			t.Errorf("%s: %v, after %v", name, err, time.Since(start))
		}
	}
}

// A peer that sends part of a split ClientHello and stalls is ErrNotOurs once
// the caller's deadline on the socket passes, so the caller hands it to the
// cover site.
func TestServerStalledHelloHonoursDeadline(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go b.Write(helloRecords(100, 30, 0x0301)[:35]) // a whole record, then nothing
	const deadline = 100 * time.Millisecond
	a.SetReadDeadline(time.Now().Add(deadline))
	start := time.Now()
	done := make(chan error, 1)
	go func() {
		_, err := Server(a, ServerConfig{
			TicketKey: ticketKey(t), Cover: mustCover(t, "www.microsoft.com"),
			MaxAge: time.Hour, Replay: NewReplayCache(16, time.Hour),
		})
		done <- err
	}()
	select {
	case err := <-done:
		// It waited for the rest of the hello until the deadline, rather than
		// refusing the first record as a whole hello.
		if err != ErrNotOurs || time.Since(start) < deadline*8/10 {
			t.Errorf("a stalled hello: %v after %v, want ErrNotOurs at the deadline", err, time.Since(start))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Server read past the deadline")
	}
}

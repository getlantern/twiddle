//go:build !race

package twiddle

import (
	"bytes"
	"net"
	"testing"
)

type discardConn struct{ net.Conn }

func (discardConn) Write(b []byte) (int, error) { return len(b), nil }

// TestWriteBuffersAllocatesNothing: gathering a header and its body costs no
// allocation per call. (sync.Pool drops Puts under -race, hence the build tag.)
func TestWriteBuffersAllocatesNothing(t *testing.T) {
	c, err := NewConn(discardConn{}, testSession(t), false, BrowsingShaper(true))
	if err != nil {
		t.Fatal(err)
	}
	head, body := make([]byte, 12), make([]byte, 32<<10)
	if allocs := testing.AllocsPerRun(100, func() {
		if _, err := c.WriteBuffers(head, body); err != nil {
			t.Fatal(err)
		}
	}); allocs != 0 {
		t.Fatalf("WriteBuffers allocates %.1f times per call, want 0", allocs)
	}
}

// TestReadingARecordAllocatesNothing: opening a record allocates nothing for
// its header or nonce. Both reach interfaces (the reader, the AEAD), so a
// slice of a local array would escape, once per record.
func TestReadingARecordAllocatesNothing(t *testing.T) {
	gate := newGateConn()
	close(gate.release)
	w, err := NewConn(gate, testSession(t), false, BrowsingShaper(true))
	if err != nil {
		t.Fatal(err)
	}
	const runs = 100
	msg := make([]byte, 87) // the median client record
	for range runs + 1 {    // AllocsPerRun warms up with one extra call
		if _, err := w.Write(msg); err != nil {
			t.Fatal(err)
		}
	}
	peer, err := NewConn(&replayConn{r: bytes.NewReader(gate.wire())}, testSession(t), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, maxPlaintext)
	if allocs := testing.AllocsPerRun(runs, func() {
		if n, err := peer.Read(buf); err != nil || n != len(msg) {
			t.Fatalf("Read = %d, %v", n, err)
		}
	}); allocs != 0 {
		t.Fatalf("reading a record allocates %.1f times, want 0", allocs)
	}
}

package twiddle

import (
	"bytes"
	"testing"
)

// writes returns what reached the socket, one entry per socket write.
func writes(t *testing.T, write func(*Conn)) [][]byte {
	t.Helper()
	gate := newGateConn()
	close(gate.release)
	c, err := NewConn(gate, testSession(t), false, BrowsingShaper(true))
	if err != nil {
		t.Fatal(err)
	}
	write(c)
	return gate.records
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + n)
	}
	return b
}

// TestWriteBuffersMatchesOneWrite: WriteBuffers puts exactly the bytes on the
// wire, in exactly the socket writes, that one Write of the joined buffers
// would -- including records that span a boundary between buffers.
func TestWriteBuffersMatchesOneWrite(t *testing.T) {
	for _, sizes := range [][]int{
		{12, 32 << 10},      // a yamux data frame: header, then body
		{12, 256 << 10},     // a full-window frame, several socket writes
		{12, 9},             // fits one small record
		{0, 12, 0, 4000, 0}, // empty buffers are skipped
		{16383, 2, 16383},   // a max-size record spans all three
		{1, 1, 1, 1, 1, 1},
		{},
	} {
		var parts [][]byte
		for _, n := range sizes {
			parts = append(parts, pattern(n))
		}
		joined := bytes.Join(parts, nil)
		want := writes(t, func(c *Conn) {
			if len(joined) > 0 {
				if _, err := c.Write(joined); err != nil {
					t.Fatal(err)
				}
			}
		})
		got := writes(t, func(c *Conn) {
			n, err := c.WriteBuffers(parts...)
			if err != nil || n != len(joined) {
				t.Fatalf("sizes %v: WriteBuffers = %d, %v, want %d", sizes, n, err, len(joined))
			}
		})
		if len(got) != len(want) {
			t.Fatalf("sizes %v: %d socket writes, want %d", sizes, len(got), len(want))
		}
		for i := range want {
			if !bytes.Equal(got[i], want[i]) {
				t.Fatalf("sizes %v: socket write %d differs from one Write of the joined buffers", sizes, i)
			}
		}
	}
}

// TestWriteBuffersCoalescesUnderContention: buffers handed in while another
// Write is flushing are queued whole and go out in the next flush, as one
// Write's bytes would.
func TestWriteBuffersCoalescesUnderContention(t *testing.T) {
	head, body := pattern(12), pattern(20000)
	first := pattern(100)

	gate := newGateConn()
	c, err := NewConn(gate, testSession(t), false, BrowsingShaper(true))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := c.Write(first); done <- err }()
	<-gate.entered
	if n, err := c.WriteBuffers(head, body); err != nil || n != len(head)+len(body) {
		t.Fatalf("queued WriteBuffers = %d, %v", n, err)
	}
	close(gate.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	want := writes(t, func(c *Conn) {
		for _, b := range [][]byte{first, bytes.Join([][]byte{head, body}, nil)} {
			if _, err := c.Write(b); err != nil {
				t.Fatal(err)
			}
		}
	})
	if len(gate.records) != len(want) {
		t.Fatalf("%d socket writes, want %d", len(gate.records), len(want))
	}
	for i := range want {
		if !bytes.Equal(gate.records[i], want[i]) {
			t.Fatalf("socket write %d differs: queued buffers did not go out as one Write of them would", i)
		}
	}
}

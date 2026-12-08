package twiddle

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"
)

// testTranscript is a fixed stand-in for the opening, for tests that only need
// two Sessions whose keys agree. DeriveSession refuses an empty transcript, so
// there is no unbound derivation anywhere -- including in tests, where one
// would quietly become the example everyone copies.
func testTranscript() []byte { return []byte("twiddle test transcript") }

func TestDeriveSessionBindsChangeCipherSpecPayload(t *testing.T) {
	// Fixed hello payloads isolate key derivation from handshake parsing. An
	// altered CCS value is rejected by Client before it reaches this layer.
	clientHello := []byte{0x16, 0x03, 0x01, 0, 4, 1, 0, 0, 0}
	serverHello := []byte{0x16, 0x03, 0x03, 0, 4, 2, 0, 0, 0}
	ccs := ChangeCipherSpec()
	alteredCCS := bytes.Clone(ccs)
	alteredCCS[recordHeaderLen] ^= 0x01
	for _, tc := range []struct {
		name  string
		suite uint16
	}{
		{"AES128_SHA256", TLS_AES_128_GCM_SHA256},
		{"AES256_SHA384", TLS_AES_256_GCM_SHA384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			derive := func(record []byte) *Session {
				t.Helper()
				s, err := DeriveSession(make([]byte, 32), make([]byte, 32), tc.suite,
					Transcript(clientHello, serverHello, record))
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			original, altered := derive(ccs), derive(alteredCCS)
			for _, direction := range []struct {
				name              string
				original, altered Keys
			}{
				{"client", original.Client, altered.Client},
				{"server", original.Server, altered.Server},
			} {
				if bytes.Equal(direction.original.Key, direction.altered.Key) {
					t.Errorf("%s key did not change with the CCS payload", direction.name)
				}
				if direction.original.IV == direction.altered.IV {
					t.Errorf("%s IV did not change with the CCS payload", direction.name)
				}
			}
		})
	}
}

func TestTranscriptRejectsMissingRecordPayloads(t *testing.T) {
	for _, missing := range []struct {
		name string
		wire []byte
	}{
		{"nil", nil},
		{"short header", []byte{0x16, 0x03}},
		{"empty payload", []byte{0x16, 0x03, 0x03, 0, 0}},
	} {
		for i, name := range []string{"ClientHello", "ServerHello", "ChangeCipherSpec"} {
			t.Run(name+"/"+missing.name, func(t *testing.T) {
				records := [3][]byte{
					{0x16, 0x03, 0x01, 0, 4, 1, 0, 0, 0},
					{0x16, 0x03, 0x03, 0, 4, 2, 0, 0, 0},
					ChangeCipherSpec(),
				}
				records[i] = missing.wire
				transcript := Transcript(records[0], records[1], records[2])
				if _, err := DeriveSession(make([]byte, 32), make([]byte, 32), TLS_AES_128_GCM_SHA256, transcript); err == nil {
					t.Fatal("derived keys despite a missing opening record payload")
				}
			})
		}
	}
}

// connPair is a connected record-layer pair over loopback TCP, so tests and
// benchmarks exercise the syscalls a deployed egress pays.
func connPair(t testing.TB, serverShaper, clientShaper Shaper) (server, client *Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sraw := <-accepted
	if sraw == nil {
		t.Fatal("accept failed")
	}
	s := testSession(t)
	if server, err = NewConn(sraw, s, false, serverShaper); err != nil {
		t.Fatal(err)
	}
	if client, err = NewConn(raw, s, true, clientShaper); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.raw.Close(); client.raw.Close() })
	return server, client
}

// Read has two paths: a record that fits the caller's buffer is decrypted in
// it, and one that does not is decrypted in a pooled buffer and handed out
// across calls. Both must deliver the stream intact, at every buffer size
// either side of a record.
func TestReadDeliversTheStreamAtEveryBufferSize(t *testing.T) {
	payload := make([]byte, 200_000)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1, 7, 100, 4096, 16 << 10, maxCiphertext, 64 << 10} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			server, client := connPair(t, BrowsingShaper(true), BrowsingShaper(false))
			go func() {
				for p := payload; len(p) > 0; {
					n := min(len(p), 3001)
					if _, err := server.Write(p[:n]); err != nil {
						return
					}
					p = p[n:]
				}
				server.Close()
			}()
			got := make([]byte, 0, len(payload))
			buf := make([]byte, size)
			for {
				n, err := client.Read(buf)
				got = append(got, buf[:n]...)
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("read %d bytes, want %d intact", len(got), len(payload))
			}
		})
	}
}

// The records one Write produces reach the socket in one write, which is the
// syscall saving, and each still has the length the shaper chose for it.
func TestOneWriteSealsItsRecordsIntoOneSocketWrite(t *testing.T) {
	sess := testSession(t)
	gate := newGateConn()
	close(gate.release)
	w, err := NewConn(gate, sess, false, BrowsingShaper(true))
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 40_000)
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if n := gate.count(); n != 1 {
		t.Fatalf("one Write took %d socket writes, want 1", n)
	}

	wire := gate.wire()
	_, pads := shapeWrite(t, BrowsingShaper(true), len(payload))
	for _, padTo := range pads {
		if len(wire) < recordHeaderLen {
			t.Fatal("wire ended before the shaper's records did")
		}
		if got, want := int(binary.BigEndian.Uint16(wire[3:5])), padTo+recordOverhead; got != want {
			t.Fatalf("record length %d, want the shaped %d", got, want)
		}
		wire = wire[recordHeaderLen+padTo+recordOverhead:]
	}
	if len(wire) != 0 {
		t.Fatalf("%d bytes after the shaped records", len(wire))
	}
}

// recordLengths returns the length field of each record on wire, failing on a
// record cut short or bytes left after the last one.
func recordLengths(t testing.TB, wire []byte) []int {
	t.Helper()
	var lens []int
	for len(wire) > 0 {
		if len(wire) < recordHeaderLen {
			t.Fatalf("%d stray bytes after the last record", len(wire))
		}
		n := int(binary.BigEndian.Uint16(wire[3:5]))
		if len(wire) < recordHeaderLen+n {
			t.Fatalf("a %d-byte record is cut short at %d bytes", n, len(wire)-recordHeaderLen)
		}
		lens = append(lens, n)
		wire = wire[recordHeaderLen+n:]
	}
	return lens
}

// TestABulkFrameEndsInARealServerTail writes what yamux sends for a 32 KiB
// body, its 12-byte header and the body in one Write, and other runs, and
// reads the record lengths off the wire. A real server's run of max-size
// records ends in a 26- or 53-byte record; a short remainder must land on one
// of those, not on 34, whether it shares the run's Write or follows it.
func TestABulkFrameEndsInARealServerTail(t *testing.T) {
	for _, tc := range []struct {
		writes []int
		want   []int
	}{
		{[]int{32<<10 + 12}, []int{16401, 16401, 53}},
		{[]int{16<<10 + 12}, []int{16401, 53}},
		{[]int{16<<10 + 9}, []int{16401, 26}},
		{[]int{16<<10 + 4000}, []int{16401, 4246}},
		// A short Write after a bulk one ends the same run: a 32 KiB copy
		// buffer, or yamux's window update after a data frame.
		{[]int{32 << 10, 12}, []int{16401, 16401, 53}},
		// Only the record right after a max-size one is a tail.
		{[]int{32 << 10, 12, 12}, []int{16401, 16401, 53, 34}},
	} {
		gate := newGateConn()
		close(gate.release)
		w, err := NewConn(gate, testSession(t), false, BrowsingShaper(true))
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range tc.writes {
			if _, err := w.Write(make([]byte, n)); err != nil {
				t.Fatal(err)
			}
		}
		if got := recordLengths(t, gate.wire()); !slices.Equal(got, tc.want) {
			t.Errorf("writes %v went out as records %v, want %v", tc.writes, got, tc.want)
		}
	}
}

// padToMax takes less than a full record but pads it to max size, as a custom
// shaper may.
type padToMax struct{ TailShaper }

func (p padToMax) Next(available int) (int, int) {
	if available > 16000 {
		return 16000, maxInner
	}
	return p.TailShaper.Next(available)
}

// TestAPaddedMaxRecordStartsARun: whether a record is max-size is decided by
// its length on the wire, not by how much payload it carries.
func TestAPaddedMaxRecordStartsARun(t *testing.T) {
	gate := newGateConn()
	close(gate.release)
	sh := padToMax{BrowsingShaper(true).(TailShaper)}
	w, err := NewConn(gate, testSession(t), false, sh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(make([]byte, 16000+12)); err != nil {
		t.Fatal(err)
	}
	if got, want := recordLengths(t, gate.wire()), []int{16401, 53}; !slices.Equal(got, want) {
		t.Fatalf("records %v, want %v", got, want)
	}
}

// TestARecordSentOutsideFlushEndsTheRun: after a max-size record, a record
// written directly (a handshake stand-in, close_notify) is what follows it on
// the wire, so the next Write is no longer its tail.
func TestARecordSentOutsideFlushEndsTheRun(t *testing.T) {
	gate := newGateConn()
	close(gate.release)
	w, err := NewConn(gate, testSession(t), false, BrowsingShaper(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(make([]byte, 32<<10)); err != nil {
		t.Fatal(err)
	}
	if err := w.writeRecord(contentAppData, make([]byte, 100), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	got := recordLengths(t, gate.wire())
	if want := []int{16401, 16401, 117, 34}; !slices.Equal(got, want) {
		t.Fatalf("records %v, want %v", got, want)
	}
}

// A Write larger than writeBatch goes out in several bounded socket writes. The
// sequence must run on across them, or the peer fails to decrypt the first
// record of the second batch.
func TestAWriteSpanningSeveralBatchesArrivesIntact(t *testing.T) {
	sess := testSession(t)
	gate := newGateConn()
	close(gate.release)
	w, err := NewConn(gate, sess, false, BrowsingShaper(true))
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 3*writeBatch+12345)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	// flush appends whole records and writes once a batch reaches writeBatch.
	// So each write holds whole records, every write but the last is at least
	// writeBatch long, and each was still short of it before its final record
	// went in. That holds whatever sizes the shaper picks.
	gate.mu.Lock()
	batches := append([][]byte(nil), gate.records...)
	gate.mu.Unlock()
	if len(batches) < 2 {
		t.Fatalf("a %d-byte Write took %d socket writes, want several", len(payload), len(batches))
	}
	for i, b := range batches {
		lastRecord, p := 0, 0
		for p < len(b) {
			if p+recordHeaderLen > len(b) {
				t.Fatalf("write %d of %d ends mid-header", i+1, len(batches))
			}
			lastRecord = recordHeaderLen + int(binary.BigEndian.Uint16(b[p+3:p+5]))
			p += lastRecord
		}
		if p != len(b) {
			t.Fatalf("write %d of %d ends mid-record", i+1, len(batches))
		}
		if i < len(batches)-1 && len(b) < writeBatch {
			t.Fatalf("write %d of %d carried %d bytes, below writeBatch %d", i+1, len(batches), len(b), writeBatch)
		}
		if len(b)-lastRecord >= writeBatch {
			t.Fatalf("write %d had %d bytes before its last record; it should have gone out at writeBatch %d", i+1, len(b)-lastRecord, writeBatch)
		}
	}
	writes := len(batches)
	// Ends the stream the way a peer would, so the read below stops on
	// close_notify rather than on the recording running out.
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	gate.mu.Lock()
	last := len(gate.records[len(gate.records)-1])
	gate.mu.Unlock()
	if gate.count() != writes+1 || last != closeNotifyWire {
		t.Fatalf("Close added %d writes, the last %d bytes; want one %d-byte close_notify", gate.count()-writes, last, closeNotifyWire)
	}

	peer, err := NewConn(&replayConn{r: bytes.NewReader(gate.wire())}, sess, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(peer)
	if err != nil {
		t.Fatalf("peer read failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("peer read %d bytes, want %d intact", len(got), len(payload))
	}
}

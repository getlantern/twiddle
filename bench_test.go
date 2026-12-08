package twiddle

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// BenchmarkServerHandshake measures one full opening from the egress's side,
// against a replay gate already holding `tracked` clients, which is what a busy
// egress looks like.
func BenchmarkServerHandshake(b *testing.B) {
	for _, tracked := range []int{0, 10000, 60000} {
		b.Run(fmt.Sprintf("tracked=%d", tracked), func(b *testing.B) {
			k := ticketKey(b)
			cover := mustCover(b, "www.microsoft.com")
			p := pool(b)
			replay := NewReplayCache(0, time.Hour)
			now := time.Now()
			for i := range tracked {
				replay.Consume(uint64(1_000_000+i), now, []byte{byte(i), byte(i >> 8), byte(i >> 16)})
			}
			cred, err := k.Issue(1, cover.TicketLen)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				cr, sr := net.Pipe()
				done := make(chan error, 1)
				go func() {
					_, err := Server(sr, ServerConfig{TicketKey: k, Cover: cover, MaxAge: time.Hour, Replay: replay})
					done <- err
				}()
				_, next, err := Client(cr, ClientConfig{Pool: p, Cover: cover, Credential: cred})
				if err != nil {
					b.Fatal(err)
				}
				if err := <-done; err != nil {
					b.Fatal(err)
				}
				cred = next
				cr.Close()
				sr.Close()
			}
		})
	}
}

func BenchmarkReplayConsume(b *testing.B) {
	for _, tracked := range []int{100, 10000, 60000} {
		b.Run(fmt.Sprintf("tracked=%d", tracked), func(b *testing.B) {
			c := NewReplayCache(0, time.Hour)
			now := time.Now()
			for i := range tracked {
				c.Consume(uint64(i), now, []byte{byte(i), byte(i >> 8), byte(i >> 16)})
			}
			ticket := make([]byte, 256)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ticket[0], ticket[1], ticket[2], ticket[3] = byte(i), byte(i>>8), byte(i>>16), byte(i>>24)
				c.Consume(uint64(i%tracked), now.Add(time.Duration(i)*time.Second), ticket)
			}
		})
	}
}

// benchPair is a connected record-layer pair over loopback TCP, so the numbers
// include the syscalls a deployed egress pays.
func benchPair(b *testing.B, serverShaper, clientShaper Shaper) (server, client *Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	sraw := <-accepted
	s := testSession(b)
	server, err = NewConn(sraw, s, false, serverShaper)
	if err != nil {
		b.Fatal(err)
	}
	client, err = NewConn(raw, s, true, clientShaper)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { server.raw.Close(); client.raw.Close() })
	return server, client
}

// BenchmarkConnDownload is the egress's dominant cost: server-to-client bulk,
// shaped as the egress ships it. The write size is what an io.Copy from the
// upstream socket hands in.
func BenchmarkConnDownload(b *testing.B) {
	for _, size := range []int{1400, 32 << 10} {
		b.Run(fmt.Sprintf("write=%d", size), func(b *testing.B) {
			server, client := benchPair(b, BrowsingShaper(true), BrowsingShaper(false))
			buf := make([]byte, size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			go io.Copy(io.Discard, client)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := server.Write(buf); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkConnUpload is the egress's read side: many small client records,
// which is where per-record and per-syscall overhead dominates.
func BenchmarkConnUpload(b *testing.B) {
	for _, size := range []int{87, 1400} {
		b.Run(fmt.Sprintf("write=%d", size), func(b *testing.B) {
			server, client := benchPair(b, BrowsingShaper(true), BrowsingShaper(false))
			buf := make([]byte, size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			total := int64(size) * int64(b.N)
			go func() {
				for i := 0; i < b.N; i++ {
					if _, err := client.Write(buf); err != nil {
						return
					}
				}
			}()
			b.ResetTimer()
			if _, err := io.CopyN(io.Discard, server, total); err != nil {
				b.Fatal(err)
			}
		})
	}
}

package twiddle

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"time"
)

// The record layer mirrors TLS 1.3's own construction rather than inventing
// framing, because the overhead IS the observable. A real TLS 1.3 record costs
// one content-type byte plus a 16-byte tag and nothing else, so matching it
// exactly means our record lengths are natively TLS-shaped. Any inner header we
// added would offset every record by a fixed amount -- a free structural
// signature. See docs/framing.md.
//
//	record = 0x17 0x03 0x03 ‖ len:u16 ‖ AEAD(key, nonce, aad, inner)
//	nonce  = static_iv XOR seq64          -- never on the wire
//	aad    = the 5-byte record header      -- binds the length
//	inner  = payload ‖ content_type:1 ‖ zeros(padding)

const (
	recordHeaderLen = 5
	// maxPlaintext is the largest content a record may carry. TLSInnerPlaintext
	// adds the content-type byte on top, so inner tops out at maxPlaintext+1 and
	// the wire record at maxPlaintext+1+16 = 16401 -- which is exactly the
	// max-size mode observed in real traffic.
	maxPlaintext     = 1 << 14
	maxInner         = maxPlaintext + 1
	maxCiphertext    = maxPlaintext + 256
	contentAppData   = 0x17
	contentAlert     = 0x15
	contentHandshake = 0x16

	alertWarning     = 0x01
	alertCloseNotify = 0x00

	// closeNotifyWire is what a real endpoint puts on the wire at teardown:
	// 5-byte header + 2-byte alert + 1 inner content type + 16-byte AEAD tag.
	// Measured at exactly 24 B from all three covers, in both AES-128-GCM and
	// AES-256-GCM (harvest/testdata/postflight-resumed.log).
	closeNotifyWire = 24

	// writeBatch is how many sealed wire bytes a flush accumulates before
	// handing them to the socket. Records that one flush produces would reach
	// the wire back to back anyway, so batching them changes no record length
	// and no timing -- it only stops paying a syscall per record.
	writeBatch = 64 << 10
	// readBuffer is sized for the small records that dominate the
	// client-to-server direction (median 87 B), so a burst of them costs one
	// read syscall rather than two per record. A record larger than the
	// buffer is read straight into its destination and does not pass through
	// it.
	readBuffer = 4 << 10
)

// recordPool holds one max-size wire record, for reads that cannot decrypt in
// place in the caller's buffer.
var recordPool = sync.Pool{New: func() any { b := make([]byte, maxCiphertext); return &b }}

// sealPool holds a flush's batch of sealed records.
var sealPool = sync.Pool{New: func() any { b := make([]byte, 0, writeBatch+recordHeaderLen+maxCiphertext); return &b }}

// Keys is one direction's traffic secret material.
type Keys struct {
	Key []byte
	IV  [12]byte
}

// Session holds both directions' keys.
type Session struct {
	Client, Server Keys
	Suite          uint16
	// StartSeed seeds the start-shaping schedule, so both ends draw the same
	// one without sending it.
	StartSeed [32]byte
}

// Transcript binds the opening record payloads in wire order, including the
// handshake message headers. It excludes the five-byte plaintext record
// headers: TLS 1.3 ignores legacy_record_version (RFC 8446 section 5.1), so
// binding that field would let an observer distinguish us by changing it.
//
// ServerHello fields remain bound, so changing its random, session_id echo,
// cipher suite or key share causes the first encrypted record to fail. The
// ChangeCipherSpec payload remains bound too, so altering its fixed value is
// rejected. Unlike TLS's handshake transcript, this includes that CCS payload.
//
// Each argument must be a complete opening record with a non-empty payload.
// A missing payload returns nil, which DeriveSession refuses, rather than
// silently deriving keys from an incomplete transcript.
func Transcript(clientHello, serverHello, changeCipherSpec []byte) []byte {
	if len(clientHello) <= recordHeaderLen || len(serverHello) <= recordHeaderLen || len(changeCipherSpec) <= recordHeaderLen {
		return nil
	}
	t := make([]byte, 0, len(clientHello)+len(serverHello)+len(changeCipherSpec)-3*recordHeaderLen)
	t = append(t, clientHello[recordHeaderLen:]...)
	t = append(t, serverHello[recordHeaderLen:]...)
	return append(t, changeCipherSpec[recordHeaderLen:]...)
}

// DeriveSession builds traffic keys from the pre-shared key, the ECDH shared
// secret, and the opening transcript. Authentication comes from the psk and
// forward secrecy from the DH -- the same division of labour as TLS 1.3
// psk_dhe_ke -- while the transcript is what binds those keys to the opening
// that produced them.
//
// transcript must be Transcript(ClientHello, ServerHello, ChangeCipherSpec)
// over the opening record payloads, and an empty one is REFUSED.
//
// Refusing it matters for the same reason Transcript has fixed arity: an
// unbound derivation still compiles and still produces working keys, so a call
// site that lost its transcript would keep passing tests while silently
// reinstating the tampering this exists to stop. There is no legitimate unbound
// caller -- tests that only need a matched key pair supply a fixed transcript
// of their own -- so the case is removed rather than documented.
func DeriveSession(psk, shared []byte, suite uint16, transcript []byte) (*Session, error) {
	if len(transcript) == 0 {
		return nil, errors.New("twiddle: empty transcript; keys must be bound to the opening")
	}
	var keyLen int
	var transcriptHash string
	switch suite {
	case TLS_AES_128_GCM_SHA256:
		keyLen = 16
		sum := sha256.Sum256(transcript)
		transcriptHash = string(sum[:])
	case TLS_AES_256_GCM_SHA384:
		keyLen = 32
		sum := sha512.Sum384(transcript)
		transcriptHash = string(sum[:])
	default:
		return nil, fmt.Errorf("twiddle: unsupported cipher suite %#04x", suite)
	}
	s := &Session{Suite: suite}
	for _, d := range []struct {
		label string
		out   *Keys
	}{
		{"twiddle c ap traffic", &s.Client},
		{"twiddle s ap traffic", &s.Server},
	} {
		// psk is the salt and the ECDH secret the input keying material, so both
		// must be present to derive traffic keys: authentication from the
		// pre-shared key, forward secrecy from the Diffie-Hellman.
		// The transcript hash rides in the HKDF info alongside the label,
		// which is where TLS 1.3 puts it too: Derive-Secret binds each secret
		// to the handshake messages that produced it.
		var out []byte
		var err error
		if suite == TLS_AES_256_GCM_SHA384 {
			out, err = hkdf.Key(sha512.New384, shared, psk, d.label+transcriptHash, keyLen+12)
		} else {
			out, err = hkdf.Key(sha256.New, shared, psk, d.label+transcriptHash, keyLen+12)
		}
		if err != nil {
			return nil, err
		}
		d.out.Key = out[:keyLen]
		copy(d.out.IV[:], out[keyLen:])
	}
	var seed []byte
	var err error
	if suite == TLS_AES_256_GCM_SHA384 {
		seed, err = hkdf.Key(sha512.New384, shared, psk, "twiddle start shaping"+transcriptHash, len(s.StartSeed))
	} else {
		seed, err = hkdf.Key(sha256.New, shared, psk, "twiddle start shaping"+transcriptHash, len(s.StartSeed))
	}
	if err != nil {
		return nil, err
	}
	copy(s.StartSeed[:], seed)
	return s, nil
}

func (k Keys) aead() (cipher.AEAD, error) {
	b, err := aes.NewCipher(k.Key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Conn is an authenticated, encrypted stream framed as TLS application_data.
type Conn struct {
	raw net.Conn
	// r buffers raw's read side. Every read after NewConn must go through it,
	// or bytes it has already pulled off the socket are skipped.
	r *bufio.Reader

	wmu     sync.Mutex
	send    cipher.AEAD
	sendIV  [12]byte
	sendSeq uint64
	shaper  Shaper
	// wbuf holds bytes from Writes that arrived while another goroutine was
	// flushing. Uncontended Writes are sealed straight from the caller's
	// slice and never touch it.
	wbuf     []byte
	flushing bool
	werr     error

	// wireMu serializes record emission, covering the seal and the socket write
	// as one step.
	//
	// It cannot be folded into wmu. Write deliberately RELEASES wmu around each
	// flush so a slow socket does not block other writers, and guards
	// re-entry with the flushing flag -- but that flag only excludes Write from
	// Write. Close takes the freed wmu and reaches writeRecord through
	// writeSized, so a close_notify could seal concurrently with a data flush.
	//
	// Both halves of emission -- appendRecord's seal and the socket write --
	// need the same lock, and for different reasons.
	// The sequence number IS the AEAD nonce, so two sealers taking the same
	// sendSeq is nonce reuse under one key -- for AES-GCM that is authentication
	// key recovery, not a decrypt failure. And even with distinct numbers the
	// records must reach the wire in that order, because the peer decrypts
	// against its own monotonic counter.
	wireMu sync.Mutex
	// sendNonce is the nonce of the record being sealed, kept here rather
	// than on the stack for the reason recvNonce is. Guarded by wireMu.
	sendNonce [12]byte
	// afterMax records whether the last record sent was a max-size one from
	// flush, so the next flush's first record is shaped as the tail of that
	// run. It has no timer: see "The record after a max run" in
	// docs/framing.md. Records sent outside flush clear it. Guarded by
	// wireMu.
	afterMax bool
	// beforeWrite, if set, runs before each write to the socket, and again
	// when a write timed out having made progress; the write fails if it
	// reports false. The start-shaping flush uses it to renew its idle
	// deadline. Guarded by wireMu.
	beforeWrite func() bool

	// closeOnce guards the close_notify alert: Close may be called more than
	// once, and a second alert would itself be the anomaly.
	closeOnce sync.Once

	rmu     sync.Mutex
	recv    cipher.AEAD
	recvIV  [12]byte
	recvSeq uint64
	// recvHdr and recvNonce are the header and nonce of the record being
	// opened. They live here, not on the stack, because the AEAD and the
	// reader are interfaces: a slice of a local array passed to either
	// escapes, and would cost an allocation per record. Guarded by rmu.
	recvHdr   [recordHeaderLen]byte
	recvNonce [12]byte
	pending   []byte
	// pendingBuf is the pooled record pending points into, returned to the
	// pool once pending drains.
	pendingBuf *[]byte
	rerr       error

	// fullHandshake records which opening shape this connection used. Set once
	// by Client or Server before the connection is handed out, and read-only
	// after, so it needs no lock.
	fullHandshake bool

	// start runs the start-shaping schedule, when the connection has one. Set
	// before the connection is handed out and never changed.
	start *startShaping
	// sizes shapes the first packets' sizes under StartSizes. Set like start.
	sizes *startSizes
}

// FullHandshake reports whether this connection opened with a full handshake
// rather than a resumption.
//
// Exposed for measurement. The point of the full-handshake carrier is to stop
// emitting 100% resumptions (see docs/full-handshake-carrier.md), and the only
// way to know the deployed mix is to count it -- a ContactMemory that silently
// degraded on every connection, because no cover was ever probed, would
// otherwise look exactly like one that was working.
func (c *Conn) FullHandshake() bool { return c.fullHandshake }

// NewConn wraps raw. isClient selects which direction's keys are used to send.
func NewConn(raw net.Conn, s *Session, isClient bool, sh Shaper) (*Conn, error) {
	sendKeys, recvKeys := s.Client, s.Server
	if !isClient {
		sendKeys, recvKeys = s.Server, s.Client
	}
	sa, err := sendKeys.aead()
	if err != nil {
		return nil, err
	}
	ra, err := recvKeys.aead()
	if err != nil {
		return nil, err
	}
	if sh == nil {
		sh = PlainShaper()
	}
	return &Conn{
		raw: raw, r: bufio.NewReaderSize(raw, readBuffer), send: sa, sendIV: sendKeys.IV,
		recv: ra, recvIV: recvKeys.IV, shaper: sh,
	}, nil
}

func nonceFor(iv [12]byte, seq uint64) [12]byte {
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seq)
	for i := range 8 {
		iv[4+i] ^= s[i]
	}
	return iv
}

// Write queues b and drains the pending buffer through the shaper.
//
// Coalescing is opportunistic and adds NO delay: a caller whose bytes arrive
// while another goroutine is mid-flush simply appends and returns, and the
// in-flight flush carries them. So merging happens under real write pressure and
// not on a clock. That distinction matters -- a fixed flush interval would be
// exactly the "synchronized batching" that flow-physics classifiers key on, and
// the human timing already in the stream is a better defence than any we could
// synthesise (docs/traffic-analysis.md).
//
// A consequence: an error caused by bytes merged into someone else's flush is
// reported to a later Write, as with any buffered writer.
func (c *Conn) Write(b []byte) (int, error) {
	return c.write(gather{cur: b, n: len(b)})
}

// WriteBuffers writes bufs as one Write of their concatenation would: the same
// records, padding and socket writes, with the same coalescing. It saves the
// caller joining them first. Each record's payload is gathered straight from
// bufs into the buffer it is sealed in, so a framing header written with its
// body costs no copy beyond the one sealing makes anyway.
//
// It returns the total length of bufs on success.
func (c *Conn) WriteBuffers(bufs ...[]byte) (int, error) {
	g := gather{rest: bufs}
	for _, b := range bufs {
		g.n += len(b)
	}
	return c.write(g)
}

func (c *Conn) write(src gather) (int, error) {
	// A Write still taking its turn there may have queued part of its data
	// before the schedule ended, so later ones wait their turn behind it.
	if s := c.start; s != nil && (!s.flushed.Load() || s.writing.Load()) {
		return c.writeDuringStart(s, src)
	}
	return c.writeRecords(src)
}

// writeRecords is write without the start-shaping schedule.
func (c *Conn) writeRecords(src gather) (int, error) {
	return c.writeRecordsThen(src, nil)
}

// writeRecordsThen is writeRecords, calling inLine, if not nil, once src's
// place on the wire is fixed: any later writeRecords goes out after it.
func (c *Conn) writeRecordsThen(src gather, inLine func()) (int, error) {
	total := src.n
	c.wmu.Lock()
	if c.werr != nil {
		err := c.werr
		c.wmu.Unlock()
		callIf(inLine)
		return 0, err
	}
	if c.flushing {
		c.wbuf = src.appendTo(c.wbuf)
		c.wmu.Unlock()
		callIf(inLine)
		return total, nil
	}
	c.flushing = true
	// Nobody else is flushing, so wbuf is empty and src can be sealed where it
	// lies: the caller's slices are only read, and only until this call returns.
	data := src
	var spare []byte
	for data.n > 0 {
		c.wmu.Unlock()
		callIf(inLine)
		inLine = nil
		err := c.flush(&data)
		c.wmu.Lock()
		if err != nil {
			c.flushing = false
			c.werr = err
			c.wmu.Unlock()
			return 0, err
		}
		if spare != nil {
			spare = spare[:0]
		}
		// Whatever arrived during that flush goes out next. The two buffers
		// trade places so a contended connection stops allocating.
		data = gather{cur: c.wbuf, n: len(c.wbuf)}
		c.wbuf, spare = spare, c.wbuf
	}
	// Both are empty now. Keep whichever has room, or the next contended Write
	// allocates afresh.
	if cap(spare) > cap(c.wbuf) {
		c.wbuf = spare
	}
	c.flushing = false
	c.wmu.Unlock()
	return total, nil
}

func callIf(f func()) {
	if f != nil {
		f()
	}
}

// gather reads a payload that may span several slices: cur first, then each
// of rest in turn. n is how many bytes are left in all of them.
type gather struct {
	cur  []byte
	rest [][]byte
	n    int
}

// read fills dst from the front of g and advances past it. dst must be no
// longer than g.n.
func (g *gather) read(dst []byte) {
	for len(dst) > 0 {
		for len(g.cur) == 0 {
			g.cur, g.rest = g.rest[0], g.rest[1:]
		}
		k := copy(dst, g.cur)
		dst, g.cur, g.n = dst[k:], g.cur[k:], g.n-k
	}
}

// appendTo appends what is left of g to b, leaving g unchanged.
func (g gather) appendTo(b []byte) []byte {
	b = append(b, g.cur...)
	for _, r := range g.rest {
		b = append(b, r...)
	}
	return b
}

// flush segments data through the shaper, seals every resulting record into
// one buffer, and writes it with as few socket writes as writeBatch allows.
func (c *Conn) flush(data *gather) error {
	return c.flushAs(contentAppData, data)
}

// flushAs is flush for records of content type typ.
//
// Under StartSizes the first records are sized by it instead of the shaper,
// and each goes to the socket on its own, so that TCP sends it as the packets
// it was sized as rather than packing it with the next.
func (c *Conn) flushAs(typ byte, data *gather) error {
	c.wireMu.Lock()
	defer c.wireMu.Unlock()
	bp := sealPool.Get().(*[]byte)
	out := (*bp)[:0]
	defer func() { *bp = out[:0]; sealPool.Put(bp) }()
	for data.n > 0 {
		var take, padTo int
		shaped := false
		if c.sizes != nil {
			take, padTo, shaped = c.sizes.next(data.n, c.send.Overhead())
		}
		if !shaped {
			take, padTo = nextRecord(c.shaper, data.n, c.afterMax)
			if take <= 0 || take > data.n {
				take = data.n
			}
		}
		// A shaped record may carry nothing: a drawn packet the size of the
		// record overhead has no room, and goes out as padding alone.
		out = c.appendRecord(out, typ, data, take, padTo)
		c.afterMax = !shaped && innerLen(take, padTo) == maxInner
		if shaped || len(out) >= writeBatch || data.n == 0 {
			if err := c.writeRaw(out); err != nil {
				return err
			}
			out = out[:0]
		}
	}
	return nil
}

// writeRaw writes b to the socket. With beforeWrite set, a write that times out
// having made progress goes on with the rest, so the deadline bounds how long
// the peer takes nothing, give or take one deadline, rather than how long b
// takes. The caller must hold wireMu.
func (c *Conn) writeRaw(b []byte) error {
	if c.beforeWrite != nil && !c.beforeWrite() {
		return os.ErrDeadlineExceeded
	}
	for {
		n, err := c.raw.Write(b)
		if err == nil || c.beforeWrite == nil || n == 0 || !errors.Is(err, os.ErrDeadlineExceeded) || !c.beforeWrite() {
			return err
		}
		b = b[n:]
	}
}

// closeNotifyWait bounds Close's write of close_notify. A variable for tests.
var closeNotifyWait = 5 * time.Second

// innerLen is the inner length appendRecord gives a record of take payload
// bytes padded to padTo: what the record's size on the wire follows from.
func innerLen(take, padTo int) int {
	if padTo > take+1 && padTo <= maxInner {
		return padTo
	}
	return take + 1
}

// appendRecord seals the next take bytes of payload onto out as one record and
// advances the send sequence. The caller must hold wireMu, and must put the
// records on the wire in the order they were appended: the sequence number IS
// the nonce the peer expects next.
func (c *Conn) appendRecord(out []byte, typ byte, payload *gather, take, padTo int) []byte {
	innerLen := innerLen(take, padTo)
	overhead := c.send.Overhead()
	start := len(out)
	out = slices.Grow(out, recordHeaderLen+innerLen+overhead)
	out = out[:start+recordHeaderLen+innerLen]
	hdr := out[start : start+recordHeaderLen]
	hdr[0], hdr[1], hdr[2] = contentAppData, 0x03, 0x03
	binary.BigEndian.PutUint16(hdr[3:5], uint16(innerLen+overhead))
	inner := out[start+recordHeaderLen:]
	payload.read(inner[:take])
	inner[take] = typ
	clear(inner[take+1:])
	c.sendNonce = nonceFor(c.sendIV, c.sendSeq)
	c.send.Seal(inner[:0], c.sendNonce[:], inner, hdr)
	c.sendSeq++
	return out[:start+recordHeaderLen+innerLen+overhead]
}

func (c *Conn) writeRecord(typ byte, payload []byte, padTo int) error {
	c.wireMu.Lock()
	defer c.wireMu.Unlock()
	c.afterMax = false
	bp := sealPool.Get().(*[]byte)
	g := gather{cur: payload, n: len(payload)}
	out := c.appendRecord((*bp)[:0], typ, &g, len(payload), padTo)
	err := c.writeRaw(out)
	*bp = out[:0]
	sealPool.Put(bp)
	return err
}

// writeSized emits one application_data record of exactly wireLen bytes,
// bypassing the browsing shaper. The opening EncryptedExtensions/Finished
// stand-ins have to hit the measured remainder (64 or 106 B), not a 1395-byte
// browsing mode.
func (c *Conn) writeSized(typ byte, payload []byte, wireLen int) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	padTo := wireLen - recordHeaderLen - c.send.Overhead()
	if padTo < len(payload)+1 {
		return fmt.Errorf("twiddle: wire length %d too small for %d-byte payload", wireLen, len(payload))
	}
	if padTo > maxInner {
		return fmt.Errorf("twiddle: wire length %d exceeds max inner", wireLen)
	}
	return c.writeRecord(typ, payload, padTo)
}

// consumeRecord decrypts the next record and returns its inner content type
// and payload, without queuing application data. Handshake-shaped opening
// records are consumed this way so they never mix with tunnel bytes.
func (c *Conn) consumeRecord() (typ byte, payload []byte, err error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	n, err := c.readHeader()
	if err != nil {
		return 0, nil, err
	}
	return c.openRecord(c.recvHdr[:], make([]byte, n))
}

// consumeSizedRecord is consumeRecord that also returns the record's length on
// the wire, header included.
func (c *Conn) consumeSizedRecord() (typ byte, payload []byte, wire int, err error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	n, err := c.readHeader()
	if err != nil {
		return 0, nil, 0, err
	}
	typ, payload, err = c.openRecord(c.recvHdr[:], make([]byte, n))
	return typ, payload, recordHeaderLen + n, err
}

// readPlainRecord reads one unencrypted record, header included, through the
// connection's read buffer.
func (c *Conn) readPlainRecord() ([]byte, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	return readRecord(c.r)
}

// readHeader reads the next record's header into c.recvHdr and returns the
// length of the record body. The caller must hold rmu.
func (c *Conn) readHeader() (int, error) {
	if _, err := io.ReadFull(c.r, c.recvHdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(c.recvHdr[3:5]))
	if n > maxCiphertext || n < c.recv.Overhead() {
		return 0, fmt.Errorf("twiddle: implausible record length %d", n)
	}
	if c.sizes != nil {
		c.sizes.received(recordHeaderLen + n)
	}
	return n, nil
}

// openRecord reads the body of the record whose header is hdr into buf, which
// must be exactly its length, and decrypts it in place. The payload aliases
// buf. The caller must hold rmu.
func (c *Conn) openRecord(hdr, buf []byte) (byte, []byte, error) {
	if _, err := io.ReadFull(c.r, buf); err != nil {
		return 0, nil, err
	}
	c.recvNonce = nonceFor(c.recvIV, c.recvSeq)
	inner, err := c.recv.Open(buf[:0], c.recvNonce[:], buf, hdr)
	if err != nil {
		return 0, nil, errors.New("twiddle: record failed to decrypt")
	}
	c.recvSeq++

	i := len(inner) - 1
	for i >= 0 && inner[i] == 0 {
		i--
	}
	if i < 0 {
		return 0, nil, errors.New("twiddle: record has no content type")
	}
	return inner[i], inner[:i], nil
}

// Read returns decrypted application data.
//
// When b can hold the whole wire record, the record is read and decrypted in
// b itself -- io.Reader allows a call to use all of b as scratch -- so the
// common io.Copy path copies each byte once. Otherwise it is decrypted in a
// pooled buffer and handed out across as many calls as b needs.
func (c *Conn) Read(b []byte) (int, error) {
	if s := c.start; s != nil && !s.readOver.Load() {
		if n, err, done := c.readDuringStart(s, b); done {
			return n, err
		}
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.pending) == 0 {
		if c.rerr != nil {
			return 0, c.rerr
		}
		if len(b) == 0 {
			return 0, nil
		}
		n, err := c.readHeader()
		if err != nil {
			c.rerr = err
			return 0, err
		}
		var bp *[]byte
		buf := b
		if n > len(b) {
			bp = recordPool.Get().(*[]byte)
			buf = *bp
		}
		typ, payload, err := c.openRecord(c.recvHdr[:], buf[:n])
		if err != nil {
			c.rerr = err
			c.release(bp)
			return 0, err
		}
		switch typ {
		case contentAppData:
			if len(payload) == 0 {
				c.release(bp)
				continue
			}
			if bp == nil {
				return len(payload), nil
			}
			c.pending, c.pendingBuf = payload, bp
		case contentAlert:
			c.release(bp)
			c.rerr = io.EOF
		default:
			// handshake or unknown inner types are not carried post-opening
			c.release(bp)
		}
	}
	n := copy(b, c.pending)
	c.pending = c.pending[n:]
	if len(c.pending) == 0 {
		c.release(c.pendingBuf)
		c.pending, c.pendingBuf = nil, nil
	}
	return n, nil
}

func (c *Conn) release(bp *[]byte) {
	if bp != nil {
		recordPool.Put(bp)
	}
}

// Close sends close_notify, then closes the socket.
//
// Every real TLS 1.3 endpoint measured emits exactly one 24-byte alert record
// at teardown. Closing bare put a sequence on the wire that no TLS endpoint
// produces, on the LAST record of the connection -- which is as cheap for an
// observer to watch as the first, and was the only record of ours that was
// unconditionally wrong.
//
// Best-effort: if the peer is already gone the write fails, and that is not a
// reason to fail Close. Once only, because Close may be called twice and a
// second alert would itself be the anomaly.
//
// During the start-shaping schedule Close first waits for the schedule to
// write what Writes queued and the credential the server owes (see
// awaitDelivery), then fails later Writes and wakes Reads. If the peer has not
// taken it all, or the schedule is still running, Close skips close_notify,
// which would wait behind the schedule's own writes, and closing the socket
// ends the schedule.
func (c *Conn) Close() error {
	var forced bool
	var forcedErr error
	c.closeOnce.Do(func() {
		if s := c.start; s != nil {
			delivered := s.awaitDelivery()
			if running := s.close(); !delivered || running {
				return
			}
		}
		// Bounded, so a peer that stopped reading cannot hold Close. A timer
		// that closes the socket rather than a write deadline, which is the
		// caller's and which it could change meanwhile.
		closed := make(chan struct{})
		t := time.AfterFunc(closeNotifyWait, func() {
			forcedErr = c.raw.Close()
			close(closed)
		})
		_ = c.writeSized(contentAlert, []byte{alertWarning, alertCloseNotify}, closeNotifyWire)
		if !t.Stop() {
			<-closed
			forced = true
		}
	})
	if forced {
		// The timer closed the socket, and its result is Close's.
		return forcedErr
	}
	return c.raw.Close()
}

func (c *Conn) LocalAddr() net.Addr  { return c.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

func (c *Conn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

// SetReadDeadline applies to Read. While the start-shaping schedule runs, its
// own reads run without it, bounded by startTimeout instead, and it reaches
// the socket when the schedule ends. The schedule also clears any deadline
// set on the socket before the opening.
func (c *Conn) SetReadDeadline(t time.Time) error {
	if s := c.start; s != nil && !s.rdlApplied.Load() && s.setReadDeadline(t) {
		return nil
	}
	return c.raw.SetReadDeadline(t)
}

// SetWriteDeadline applies to Write, and is deferred like SetReadDeadline: a
// Write during the schedule only queues, and the schedule's own writes of
// what it queued must not fail on the caller's deadline after that Write has
// already returned success.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	if s := c.start; s != nil && !s.wdlApplied.Load() && s.setWriteDeadline(t) {
		return nil
	}
	return c.raw.SetWriteDeadline(t)
}

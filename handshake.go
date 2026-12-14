package twiddle

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"
)

// ErrNotOurs reports that a connection did not authenticate. The sing-box
// adapter forwards these verbatim to the cover site rather than answering --
// under theater we cannot complete a real handshake, so the splitting egress is
// load-bearing rather than optional.
var ErrNotOurs = errors.New("twiddle: connection did not authenticate")

// ClientConfig is what a client needs to open a connection.
type ClientConfig struct {
	// Pool holds harvested ClientHello records. One is chosen per connection.
	Pool [][]byte
	// Cover is the impersonated identity. Unknown or partial profiles are
	// rejected: a microsoft SNI with a 32-byte binder is a different identity.
	Cover CoverProfile
	// Credential is the ticket and psk to present. Replaced after each
	// connection with the one the server issues as a post-handshake ticket.
	Credential *Credential
	// FullHandshake FORCES a full-handshake opening: no pre_shared_key, the
	// ticket in the ECH payload, and a server flight carrying a
	// certificate-sized remainder.
	//
	// It exists because emitting only resumption hellos is itself a
	// distinguisher -- measured at 4.1% of real browsing -- and because a
	// resumption to an address the client was never seen completing a full
	// handshake with is structurally impossible in real TLS. See
	// docs/full-handshake-carrier.md.
	//
	// Prefer Contacts, which decides per connection. Setting this is a hard
	// request: a cover with no measured full profile fails rather than
	// degrading, because a caller who asked for the shape explicitly wants to
	// know it is unavailable.
	FullHandshake bool
	// Contacts, when set, chooses the shape per connection: full on first
	// contact with an egress, resumed afterwards, full again once the censor
	// can no longer be assumed to remember. See ContactMemory.
	//
	// It lives here rather than in the caller so the decision cannot be
	// forgotten, and so recording a completed handshake cannot be missed --
	// both of which fail toward emitting resumptions, the direction that hurts.
	//
	// Nil means today's behaviour: resumption unless FullHandshake is set. That
	// is the only workable default, since the cover table ships no full profile
	// until one has been probed.
	Contacts *ContactMemory
	Shaper   Shaper
	// StartShaping, when set, shapes the connection's first packets after the
	// opening on draws from it, in StartMode. The server must use the same
	// model and mode: see StartModel.
	//
	// Under StartSchedule, a deadline set on the socket for the opening
	// bounds Client, including its wait for the next credential, and is then
	// cleared: startTimeout bounds the rest of the schedule. A deadline meant
	// to outlast the opening must be set on the returned Conn, which holds it
	// until the schedule ends.
	StartShaping StartModel
	StartMode    StartMode
}

// ServerConfig is what an egress needs to accept one.
type ServerConfig struct {
	TicketKey *TicketKey
	Cover     CoverProfile
	// MaxAge bounds ticket lifetime. Zero means DefaultTicketMaxAge; the check
	// is never skipped on this path.
	MaxAge time.Duration
	// Replay spends tickets atomically. Duplicate tickets take the cover path.
	// It must be shared by every Server call using this TicketKey.
	Replay *ReplayCache
	Shaper Shaper
	// StartShaping and StartMode are ClientConfig's, and the client must use
	// the same. Under StartSchedule, a deadline set on the socket for the opening
	// is cleared when Server returns.
	StartShaping StartModel
	StartMode    StartMode
}

// Client opens a twiddle connection over raw.
//
// The opening is a harvested Chrome ClientHello with the cover SNI, a fresh
// key_share ephemeral and the ticket authenticator, answered by a synthesised
// ServerHello and an opaque flight. Everything after is the record layer.
func Client(raw net.Conn, cfg ClientConfig) (*Conn, *Credential, error) {
	if len(cfg.Pool) == 0 {
		return nil, nil, errors.New("twiddle: empty hello pool")
	}
	if err := cfg.Cover.Valid(); err != nil {
		return nil, nil, err
	}
	if cfg.Credential == nil {
		return nil, nil, errors.New("twiddle: missing credential")
	}
	if err := cfg.StartMode.check(); err != nil {
		return nil, nil, err
	}
	if err := checkStartModel(cfg.StartShaping, cfg.StartMode); err != nil {
		return nil, nil, err
	}
	if len(cfg.Credential.Ticket) != cfg.Cover.TicketLen {
		return nil, nil, fmt.Errorf("twiddle: credential ticket length %d does not match cover %d", len(cfg.Credential.Ticket), cfg.Cover.TicketLen)
	}
	// An EXPLICIT request is validated here rather than on the wire, and it
	// fails where a Contacts-driven choice degrades. A client that opened a full
	// handshake against a cover with no measured full profile would get a
	// guessed certificate flight back, which is worse than not offering the
	// shape at all.
	if cfg.FullHandshake {
		if !cfg.Cover.CanEmitFullHandshake() {
			return nil, nil, fmt.Errorf("twiddle: cover %s has no measured full-handshake profile", cfg.Cover.Host)
		}
		if len(FullHandshakeCarriers(cfg.Pool)) == 0 {
			return nil, nil, errors.New("twiddle: no hello in the pool has an ECH payload large enough to carry a full-handshake ticket")
		}
	}

	// raw is dereferenced from here on, so a nil one becomes an error rather
	// than a panic. Deliberately AFTER every config check: Client(nil, cfg) is
	// how several tests exercise config validation without a socket, and that
	// ordering keeps a config error reported as a config error. It matters
	// because the Contacts decision below reads raw.LocalAddr().
	if raw == nil {
		return nil, nil, errors.New("twiddle: nil connection")
	}

	// An explicit request is honoured; otherwise the contact memory decides.
	// A Contacts-driven choice DEGRADES to resumption when the cover or the
	// pool cannot back a full handshake, where an explicit one fails: the
	// caller asked for the right shape, not for the connection to be refused,
	// and refusing would make enabling Contacts depend on every cover having
	// been probed first. The degradation is not recorded, so it keeps trying
	// rather than latching.
	full := cfg.FullHandshake
	// contactGen is the generation the shape was decided under. record refuses a
	// write from a different one, so a Reset during the handshake cannot be
	// undone by the recording that follows it.
	var contactGen uint64
	if cfg.Contacts != nil {
		wantFull, gen := cfg.Contacts.needsFull(raw.LocalAddr(), raw.RemoteAddr(), time.Now())
		contactGen = gen
		if !full && wantFull {
			// All three have to be able to back the shape, and the CREDENTIAL
			// is the one that will be missing in practice: CredentialFromWire
			// leaves the companion nil, so every client provisioned before
			// lantern-cloud emits full_ticket is resumption-only. Omitting this
			// check made Contacts flip full to true and then fail in Twiddle,
			// refusing the connection instead of degrading -- which would have
			// broken every connection the moment Contacts was enabled ahead of
			// provisioning.
			full = cfg.Cover.CanEmitFullHandshake() &&
				len(FullHandshakeCarriers(cfg.Pool)) > 0 &&
				len(cfg.Credential.FullTicket) == FullTicketLen
		}
	}

	// The remainder record COUNT is what the client reads, so the two shapes
	// are read differently and picking the wrong sequence misaligns every
	// later read.
	remainder := cfg.Cover.ResumedRemainder
	if full {
		remainder = cfg.Cover.FullRemainder
	}
	// The full path can only use hellos whose ECH payload holds a ticket, and a
	// pool is not uniform -- a device tap copies whatever the browser emitted.
	// Drawing from the whole pool would fail on some connections and succeed on
	// others, depending on the draw.
	candidates := cfg.Pool
	if full {
		// Non-empty either way by now: an explicit request was checked above,
		// and a Contacts-driven one only set full when carriers exist.
		if candidates = FullHandshakeCarriers(cfg.Pool); len(candidates) == 0 {
			return nil, nil, errors.New("twiddle: no hello in the pool has an ECH payload large enough to carry a full-handshake ticket")
		}
	}
	pick, err := rand.Int(rand.Reader, bigLen(len(candidates)))
	if err != nil {
		return nil, nil, err
	}

	wire, eph, err := Twiddle(candidates[pick.Int64()], Options{
		CoverSNI:      cfg.Cover.Host,
		Credential:    cfg.Credential,
		BinderLen:     cfg.Cover.BinderLen,
		FullHandshake: full,
	})
	if err != nil {
		return nil, nil, err
	}
	if _, err := raw.Write(wire); err != nil {
		return nil, nil, err
	}

	sh, err := readRecord(raw)
	if err != nil {
		return nil, nil, err
	}
	serverEph, err := ServerEphemeralFromShare(sh)
	if err != nil {
		return nil, nil, err
	}
	ccs, err := readRecord(raw) // ChangeCipherSpec
	if err != nil {
		return nil, nil, err
	}
	if len(ccs) != recordHeaderLen+1 || ccs[0] != 0x14 || ccs[recordHeaderLen] != 0x01 {
		return nil, nil, errMalformed
	}

	shared, err := eph.ECDH(serverEph)
	if err != nil {
		return nil, nil, err
	}
	// Binds the opening to the keys. wire is what we sent and sh is what came
	// back, so a ServerHello altered in flight yields different keys here than
	// the server derived, and the first encrypted record fails to decrypt.
	sess, err := DeriveSession(cfg.Credential.PSK[:], shared, cfg.Cover.CipherSuite,
		Transcript(wire, sh, ccs))
	if err != nil {
		return nil, nil, err
	}
	conn, err := NewConn(raw, sess, true, cfg.Shaper)
	if err != nil {
		return nil, nil, err
	}
	conn.fullHandshake = full

	// Server EncryptedExtensions+Finished stand-in. One read per record the
	// cover sends, because the count varies by identity: microsoft splits the
	// remainder 32/74 where cloudflare and google coalesce it into one 64.
	// Reading a fixed one record left microsoft's second record in the stream
	// and every later read misaligned.
	for range remainder {
		if _, _, err := conn.consumeRecord(); err != nil {
			return nil, nil, err
		}
	}
	if _, err := raw.Write(ChangeCipherSpec()); err != nil {
		return nil, nil, err
	}
	if err := conn.writeSized(contentHandshake, nil, cfg.Cover.ClientEncryptedWire()); err != nil {
		return nil, nil, err
	}

	// NewSessionTicket arrives after both Finisheds, matching real TLS 1.3
	// timing. Rotating inside the opening burst was how the credential padded
	// that burst to the wrong size. With start shaping, shaped records carry it
	// instead.
	var next *Credential
	switch {
	case cfg.StartShaping != nil && cfg.StartMode == StartSizes:
		conn.sizes = newStartSizes(cfg.StartShaping, sess.StartSeed, true)
		if next, err = readCredentialStream(conn, startSizesTag(sess.StartSeed)); err != nil {
			return nil, nil, err
		}
	case cfg.StartShaping != nil:
		plan, err := StartPlan(cfg.StartShaping, sess.StartSeed)
		if err != nil {
			return nil, nil, err
		}
		conn.startSchedule(plan, true, nil)
		if next, err = conn.start.credential(); err != nil {
			// The schedule failed, and has closed raw: its goroutine was
			// still using it.
			return nil, nil, err
		}
		// The schedule cleared the caller's deadline for the opening when
		// the credential arrived, and goes on under startTimeout.
		conn.start.handedOut.Store(true)
	default:
		if next, err = readTickets(conn); err != nil {
			return nil, nil, err
		}
	}
	// Recorded only now, with the opening complete. A full handshake that
	// failed established no relationship for a later resumption to continue, so
	// recording it would be the one direction that hurts.
	if full && cfg.Contacts != nil {
		cfg.Contacts.record(raw.LocalAddr(), raw.RemoteAddr(), time.Now(), contactGen)
	}
	return conn, next, nil
}

// Server accepts a twiddle connection, or returns ErrNotOurs.
//
// It reads the ClientHello first, however many TLS records it spans, and
// sets no deadline of its own: a caller bounds the opening by setting one on
// raw, as a TLS server bounds its handshake, or a peer that sends part of a
// hello and stalls holds the connection. A deadline that expires mid-hello
// is ErrNotOurs, so the caller hands what was read to the cover site, having
// first cleared or replaced the expired deadline, or the relay's first read
// from raw times out too.
func Server(raw net.Conn, cfg ServerConfig) (*Conn, error) {
	if err := cfg.Cover.Valid(); err != nil {
		return nil, err
	}
	if cfg.TicketKey == nil {
		return nil, errors.New("twiddle: ticket key is required")
	}
	if cfg.Replay == nil {
		return nil, errors.New("twiddle: shared replay cache is required")
	}
	if err := cfg.StartMode.check(); err != nil {
		return nil, err
	}
	maxAge := cfg.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultTicketMaxAge
	}
	// The replay gate forgets a client once its newest ticket ages past the
	// horizon, and that is only sound if MaxAge refuses such a ticket first.
	// Checked rather than documented, and checked here rather than after the
	// first read: a horizon shorter than MaxAge silently reopens the window the
	// gate exists to close, so it should not take a peer connecting to surface.
	if hz := cfg.Replay.Horizon(); hz < maxAge {
		return nil, fmt.Errorf("twiddle: replay horizon %v is shorter than ticket MaxAge %v", hz, maxAge)
	}
	rec, err := readClientHello(raw)
	if err != nil {
		return nil, ErrNotOurs
	}
	h, err := ParseClientHello(rec)
	if err != nil {
		return nil, ErrNotOurs
	}
	ticket, err := cfg.Cover.validateClientHello(h)
	if err != nil {
		return nil, ErrNotOurs
	}
	// The same signal that selected the validator selects the authenticator,
	// and the two must not disagree: a hello with pre_shared_key is a
	// resumption and its ticket came out of that extension, a hello without one
	// is a full handshake and its ticket came out of the ECH payload.
	full := h.Find(ExtPreSharedKey) == nil
	var res *AuthResult
	if full {
		res, err = VerifyECHTicketAuth(h, cfg.TicketKey, maxAge)
	} else {
		res, err = VerifyTicketAuth(h, cfg.TicketKey, maxAge)
	}
	if err != nil {
		return nil, ErrNotOurs
	}
	// Checked only for a client that has authenticated, so probes do not pay
	// for it, and before its ticket is spent.
	if err := checkStartModel(cfg.StartShaping, cfg.StartMode); err != nil {
		return nil, err
	}
	if !cfg.Replay.Consume(res.ClientID, res.Issued, ticket) {
		return nil, ErrNotOurs
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sh, err := SynthesizeServerHello(ServerHelloParams{
		SessionIDEcho:   h.SessionID,
		CipherSuite:     cfg.Cover.CipherSuite,
		ServerEphemeral: priv.PublicKey(),
		PSKFirst:        cfg.Cover.PSKFirst,
		FullHandshake:   full,
	})
	if err != nil {
		return nil, err
	}
	if _, err := raw.Write(sh); err != nil {
		return nil, err
	}
	if _, err := raw.Write(ChangeCipherSpec()); err != nil {
		return nil, err
	}

	shared, err := priv.ECDH(res.ClientEphemeral)
	if err != nil {
		return nil, err
	}
	sess, err := DeriveSession(res.PSK[:], shared, cfg.Cover.CipherSuite,
		Transcript(rec, sh, ChangeCipherSpec()))
	if err != nil {
		return nil, err
	}
	conn, err := NewConn(raw, sess, false, cfg.Shaper)
	if err != nil {
		return nil, err
	}
	conn.fullHandshake = full

	// One write per record the cover actually sends: microsoft splits the
	// resumed remainder 32/74 where cloudflare and google coalesce it into one
	// 64. The full remainder is the certificate flight -- one to two orders of
	// magnitude larger -- and is drawn fresh each connection, because a
	// certificate flight that is byte-identical every time is a distinguisher
	// no real server produces.
	remainder := cfg.Cover.ResumedRemainder
	if full {
		if remainder, err = cfg.Cover.DrawFullRemainder(); err != nil {
			return nil, err
		}
	}
	for _, n := range remainder {
		if err := conn.writeSized(contentHandshake, nil, n); err != nil {
			return nil, err
		}
	}
	if _, err := conn.readPlainRecord(); err != nil { // client ChangeCipherSpec
		return nil, err
	}
	if _, _, err := conn.consumeRecord(); err != nil { // client Finished stand-in
		return nil, err
	}

	next, err := cfg.TicketKey.Issue(res.ClientID, cfg.Cover.TicketLen)
	if err != nil {
		return nil, err
	}
	switch {
	case cfg.StartShaping != nil && cfg.StartMode == StartSizes:
		conn.sizes = newStartSizes(cfg.StartShaping, sess.StartSeed, false)
		cs := append(startSizesTag(sess.StartSeed), credentialStream(next)...)
		if err := conn.flushAs(contentHandshake, &gather{cur: cs, n: len(cs)}); err != nil {
			return nil, err
		}
		return conn, nil
	case cfg.StartShaping != nil:
		plan, err := StartPlan(cfg.StartShaping, sess.StartSeed)
		if err != nil {
			return nil, err
		}
		conn.startSchedule(plan, false, credentialStream(next))
		return conn, nil
	}
	if err := writeTickets(conn, next); err != nil {
		return nil, err
	}
	return conn, nil
}

// sessionTicketWire is a plausible NewSessionTicket record. It is sent after
// both Finisheds, so it is outside the Wb=3 opening window the size bug was
// about. Real later bursts also carry application data; matching that volume
// is a later shaping concern.
//
// The size is a KNOWN-WRONG constant for all three covers -- microsoft was
// measured issuing 303-byte tickets and cloudflare and google issue none
// unprompted at all. Tracked in docs/full-handshake-carrier.md; not made worse
// here.
const sessionTicketWire = 370

// Rotation is TWO records, one per ticket, rather than one carrying both.
//
// Not a stylistic choice: a single record would have to hold both tickets and
// the psk, which for a microsoft cover is 2+256+2+144+32 = 436 bytes against
// the 349 that fit inside sessionTicketWire, and writeSized would refuse it.
// Two records is also the more faithful shape -- microsoft was measured
// sending two unprompted NewSessionTickets after a full handshake -- and it
// leaves the first record's layout byte-for-byte what it was.
func writeTickets(c *Conn, next *Credential) error {
	body := make([]byte, 0, 2+len(next.Ticket)+32)
	body = appendU16(body, uint16(len(next.Ticket)))
	body = append(body, next.Ticket...)
	body = append(body, next.PSK[:]...)
	if err := c.writeSized(contentHandshake, body, sessionTicketWire); err != nil {
		return err
	}
	full := make([]byte, 0, 2+len(next.FullTicket))
	full = appendU16(full, uint16(len(next.FullTicket)))
	full = append(full, next.FullTicket...)
	return c.writeSized(contentHandshake, full, sessionTicketWire)
}

func readTickets(c *Conn) (*Credential, error) {
	typ, body, err := c.consumeRecord()
	if err != nil {
		return nil, err
	}
	// Both checks below are assertions about OUR OWN endpoints, not defences
	// against an adversary. The inner content type lives inside the AEAD
	// plaintext (see writeRecord), so forging a contentHandshake record needs
	// the session keys, and anyone holding those owns the connection already.
	//
	// What they defend against is self-inflicted confusion. Ordering is
	// structurally guaranteed today -- writeTickets completes before Server
	// hands the conn to its caller, so no application can write ahead of it --
	// and these checks are the tripwire if that ever stops being true.
	//
	// Asked and declined during review: should a non-handshake second record be
	// treated as "no companion ticket" so a one-record server still works, for
	// a rolling upgrade? No. This transport supports NO mixed-version
	// deployment, deliberately. Both ends must already agree exactly on
	// TicketLen, BinderLen, CipherSuite, PSKFirst and the ResumedRemainder
	// SEQUENCE -- the client reads one record per entry, so a mismatch there
	// misaligns every later read -- and all of it arrives together in one
	// provisioned CoverProfile. A compatibility path here would cover one field
	// of many and imply a guarantee the rest of the protocol does not offer.
	//
	// If mixed-version deployment is ever needed, the answer is an explicit
	// version in the provisioned config, which already reaches both ends,
	// deciding the record count up front. Not a record-type inference at
	// runtime, which would re-open exactly what the type check above closes.
	//
	// The length check is EXACT because a loose one turned out to carry no
	// weight. writeTickets emits precisely u16 ‖ ticket ‖ psk, and the padding
	// writeSized adds is stripped back off by decryptRecord, so a legitimate
	// body is exactly 2+tl+32 bytes. Against `2+tl+32 > len(body)`, measured
	// over 200k samples: an HTTP/2-frame-shaped body -- which is what a tunnel
	// actually carries -- was accepted 100% of the time, because a frame's
	// first two bytes are the top 16 bits of a 24-bit length and are therefore
	// tiny. Uniform random bodies were accepted 3% of the time. Exact equality
	// takes both to ~0, so a stray app-data record fails here rather than
	// yielding a credential with a psk read out of someone's payload.
	if typ != contentHandshake {
		return nil, errMalformed
	}
	if len(body) < 2 {
		return nil, errMalformed
	}
	tl := int(binary.BigEndian.Uint16(body[0:2]))
	if len(body) != 2+tl+32 {
		return nil, errMalformed
	}
	cred := &Credential{Ticket: append([]byte(nil), body[2:2+tl]...)}
	copy(cred.PSK[:], body[2+tl:2+tl+32])

	typ, body, err = c.consumeRecord()
	if err != nil {
		return nil, err
	}
	if typ != contentHandshake {
		return nil, errMalformed
	}
	if len(body) < 2 {
		return nil, errMalformed
	}
	fl := int(binary.BigEndian.Uint16(body[0:2]))
	if fl != FullTicketLen || len(body) != 2+fl {
		return nil, errMalformed
	}
	cred.FullTicket = append([]byte(nil), body[2:2+fl]...)
	return cred, nil
}

// maxClientHelloBody bounds the body of the ClientHello a server reassembles.
// It matches BoringSSL's 16 KiB, which many CDN cover sites run: such a server
// rejects a larger hello at its header, and so does this one, rather than
// reading on. Other stacks allow more (OpenSSL about 128 KiB, Go 64 KiB), so
// no cap matches every cover. A harvested Chrome hello is a few KiB.
const maxClientHelloBody = 16 << 10

// maxClientHelloRecords bounds the records a ClientHello may span, so a peer
// can't make the server read the hello a byte a record.
const maxClientHelloRecords = 64

// readClientHello reads the ClientHello from the handshake records at the
// start of a connection. A client may split the message across records, as
// TLS allows and every TLS server accepts, and a stream wrapper beneath the
// client, such as glamour's, may do it for it, so this reads records until
// the message is whole. It returns the message as one record, in the first
// record's version, which is what ParseClientHello and Transcript take; a
// client hashes its own hello as the one record it wrote, so the transcript
// matches whatever records carried it. It stops at once, as a TLS server
// would, on a record that isn't a 3.x handshake record, and on a hello whose
// header declares more than maxClientHelloBody.
func readClientHello(r io.Reader) ([]byte, error) {
	var vers [2]byte
	var msg []byte
	for records := 0; ; records++ {
		if records == maxClientHelloRecords {
			return nil, fmt.Errorf("twiddle: ClientHello spans more than %d records", maxClientHelloRecords)
		}
		var hdr [recordHeaderLen]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		if hdr[0] != contentHandshake || hdr[1] != 3 {
			return nil, fmt.Errorf("twiddle: record type %d, version %#04x, mid-ClientHello", hdr[0], int(hdr[1])<<8|int(hdr[2]))
		}
		if records == 0 {
			vers = [2]byte{hdr[1], hdr[2]}
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		if n == 0 || n > maxPlaintext {
			return nil, fmt.Errorf("twiddle: handshake record length %d out of range", n)
		}
		// Read the payload, but check the handshake header as soon as it is
		// all in, as a TLS server does, without reading on.
		for left := n; left > 0; {
			want := left
			if len(msg) < 4 {
				want = min(left, 4-len(msg))
			}
			start := len(msg)
			msg = append(msg, make([]byte, want)...)
			if _, err := io.ReadFull(r, msg[start:]); err != nil {
				return nil, err
			}
			left -= want
			if len(msg) < 4 {
				continue
			}
			if msg[0] != 0x01 {
				return nil, errors.New("twiddle: not a ClientHello")
			}
			if body := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3]); body > maxClientHelloBody {
				return nil, fmt.Errorf("twiddle: ClientHello body %d over %d", body, maxClientHelloBody)
			}
		}
		if len(msg) < 4 {
			continue
		}
		total := 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3]))
		if len(msg) < total {
			continue
		}
		if len(msg) > total {
			return nil, errors.New("twiddle: more than a ClientHello in its records")
		}
		rec := make([]byte, 0, recordHeaderLen+len(msg))
		rec = append(rec, contentHandshake, vers[0], vers[1], byte(len(msg)>>8), byte(len(msg)))
		return append(rec, msg...), nil
	}
}

// readRecord reads one complete TLS record, header included.
func readRecord(r io.Reader) ([]byte, error) {
	var hdr [recordHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n > maxCiphertext {
		return nil, fmt.Errorf("twiddle: record length %d out of range", n)
	}
	out := make([]byte, recordHeaderLen+n)
	copy(out, hdr[:])
	if _, err := io.ReadFull(r, out[recordHeaderLen:]); err != nil {
		return nil, err
	}
	return out, nil
}

func bigLen(n int) *big.Int { return big.NewInt(int64(n)) }

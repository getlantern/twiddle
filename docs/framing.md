# Framing

What goes inside the `0x17` records, and why the constructions already in the Lantern tree are the wrong
shape for this transport.

## The observation that decides it

There are two layers, and **only one of them is observable**:

| Layer | What it does | Visible to a censor |
|---|---|---|
| **Record protection** | AEAD over each record's payload | only through *length* |
| **Shaping** | chooses record boundaries, padding, timing | **everything** |

A censor sees a sequence of `(length, direction, timestamp)` triples and nothing else. The AEAD is
invisible; the shaping policy *is* the fingerprint. So the crypto should be the most boring, best-analysed
thing available, and the design effort belongs in the layer above it.

## Why not the constructions we already have

Both in-tree candidates were designed for protocols that carry their length **on the wire in the clear**,
and both spend real bytes hiding it:

| Construction | Length handling | Cost here |
|---|---|---|
| BIP324 | encrypts the 3-byte length with a separate ChaCha20 key | redundant — the TLS record header carries the length anyway |
| Shadowsocks AEAD-2022 | `[enc len][tag][enc payload][tag]` — two AEAD invocations per chunk | **+16 bytes and an extra tag per record**, buying nothing |

Under TLS mimicry the record length **must** be cleartext in the 5-byte header. It is not ours to hide. So
every byte those constructions spend encrypting a length is pure overhead, and — worse — it perturbs our
record-length arithmetic away from TLS's.

This is a case where reuse is the wrong instinct: they solve a problem we are forbidden from having.

## Recommendation: mirror TLS 1.3's own record protection

```
record  = 0x17 0x03 0x03 ‖ len:u16 ‖ AEAD(key, nonce, aad, inner)
nonce   = static_iv XOR seq64          -- never on the wire
aad     = the 5-byte record header      -- binds the length
inner   = payload ‖ content_type:1 ‖ zeros(padding)
```

Six reasons, in rough order of weight:

1. **Overhead is exactly TLS's overhead** — 1 content-type byte plus a 16-byte tag, nothing else. Our record
   lengths are natively TLS-shaped rather than TLS-shaped-plus-a-constant. Any inner header we invented
   would offset every record by a fixed amount, which is a free structural signature.
2. **No nonce on the wire.** Sequence-derived, like TLS 1.3 — saves 12 bytes per record and matches
   structurally.
3. **Padding is native, not bolted on.** The `content_type`-at-the-end-then-zeros trick is what makes
   arbitrary padding free, and padding is the shaping layer's main instrument.
4. **The AAD binds the length**, so a censor cannot splice or truncate records undetected.
5. **`KeyUpdate` comes for free** if long-lived connections need rekeying — same mechanism, same records.
6. It is the most heavily analysed record layer that exists, and we have already committed to looking
   exactly like it.

Reuse TLS's own `content_type` values for the inner byte (`0x17` data, `0x16` control, `0x15` close). If the
construction is ever compromised and decrypted, what is inside still looks like TLS.

**Cipher choice is unconstrained by fidelity.** All three TLS 1.3 suites — `AES_128_GCM_SHA256`,
`AES_256_GCM_SHA384`, `CHACHA20_POLY1305_SHA256` — use a **16-byte tag**, so the suite has no effect on
record length. Pick on performance (ChaCha20 where AES is unaccelerated), and make the synthesised
ServerHello *claim* the suite we actually use, since the suite's hash does set the PSK binder length
(32 vs 48 bytes).

**Multiplexing is required.** An earlier version of this document said the opposite — that a single proxied
byte stream needed no inner framing. That is wrong: Xue et al. 2024 show that any proxy wrapping TLS-bearing
traffic leaks its inner handshakes, and that mux is the countermeasure protocol designers "should treat as a
required component, not an optional optimization." Multiplexing means the inner framing **does** need stream
IDs and per-stream lengths. See [traffic-analysis.md](traffic-analysis.md).

## The part that actually needs design: shaping

This is where a naive implementation leaks. Writing one record per `Write()` call republishes the proxied
protocol's own framing directly into the record-length sequence — the tunnel would be transparent to
traffic analysis despite perfect crypto.

The shaping layer must at minimum:

- **coalesce** small writes rather than emitting a record each
- **split** large writes at plausible boundaries (TLS max plaintext is 2^14 = 16384, but real servers
  frequently use less)
- **pad** toward a target size distribution — but note that **padding alone provably does not defeat
  TLS-in-TLS detection**; it cannot shrink burst sizes or round-trip counts
- **avoid** a fixed inter-record timing signature — and, more importantly, avoid *regularising* the
  human-driven timing already present in the stream, which is a stronger defence than any jitter we could
  synthesise (see [traffic-analysis.md](traffic-analysis.md))

### Measured

26,802 `application_data` records across 1,077 real browsing flows
(`harvest/cmd/records`, `harvest/testdata/record-profile.log`):

| | median | ≤100 B | at max | dominant mode |
|---|---|---|---|---|
| client → server | 87 B | **59%** | 0.1% | 87, 26, 53, 34 |
| server → client | 1387 B | 23% | **14.3%** | **1395 B** (5,347 of 20,222) |

Two things shape the Padder. **Server traffic is strongly bimodal** — an MTU-sized mode at 1395 bytes and a
max-record mode at 16401 — while **client traffic is almost all small h2 control frames**. And the ratio is
**3:1 server to client**, which is what browsing looks like.

Timing is bursty in both directions: 72% of server records arrive in the same millisecond as the previous
one, median inter-record gap 0 µs.

`BrowsingPadder` rounds up to the nearest measured mode per direction, and a test asserts that every padded
record lands on a length that actually occurs in real traffic. Note the arithmetic: the wire length a censor
reads is `inner + 16`, and TLSInnerPlaintext carries the content-type byte, so the max-size mode of 16401 is
16384 content + 1 type + 16 tag. Getting that off by one puts every large record one byte outside the real
distribution.

### Padding alone is not enough — segment

A pad-only shaper is not merely incomplete, it is actively harmful. A proxied connection carries *inner* TLS
records, so an MTU-sized one arrives as ~1400 bytes. Padding that up to the next mode meant jumping from
1379 to 16385 inner: **11.9x bandwidth amplification on the single most common payload size.**

Real servers do not pad a 4 KB response up to 16 KB; they emit a run of 1395-byte records and a remainder.
So `Shaper` decides *both* how much payload to take and what to pad it to. A 4000-byte write now costs
**1.06x** instead of 11.9x, and every record still lands on a measured length.

Bucket *spacing* turns out to matter as much as bucket choice. An initial eight-bucket list drawn from the
top modes alone left a gap between 174 and 1386, so a 500-byte payload cost 2.8x. The shipped buckets pin
the six most frequent sizes — including the 1395 server mode that is 26% of records — then fill gaps so no
payload rounds up more than ~1.6x. Weighted by real frequency, expected overhead is **1.086x client and
1.057x server**, with 49% and 66% of real records already landing exactly on a bucket.

### The record after a max run

A write larger than one max-size record ends in a remainder, and its length is visible as part of the burst.
This is common: lantern-box's mux sends each data frame as one write, a 12-byte header and a 32 KiB body,
which shapes as two max-size records and a 12-byte remainder.

Real servers end their max runs in short records too. In the capture, 488 of the 654 records that follow a
server's max-size record in the same burst are 100 bytes or less, and 453 of those are **26** (315, the empty
END_STREAM DATA frame) or **53** (138). A video CDN streams `M4 53 M4 53 M4 53 …`: four 16 KiB DATA frames
carry 36 bytes of h2 frame headers past the max records, a 53-byte tail on every run. So a short tail after a
run is what bulk traffic looks like, and removing it would invent a segmentation no server uses.

What it must not be is a length no server uses there. Padded like any other short record, a 12-byte remainder
lands on 34, which never follows a max-size record in the capture. The server shaper is therefore a
`TailShaper`: `flush` asks it to shape the record after a max-size one with `NextAfterMax`, which pads a
remainder that fits to 26 or 53 (`serverTailModes`) and shapes anything larger as usual. The Conn remembers
whether its last record was max-size, so this also covers a short write that follows a bulk one: a server
copying in 32 KiB chunks, or yamux's window update after a data frame.

That memory has no timer, deliberately. In the capture, all 488 short records that follow a max-size one do so
within 828 µs, and the 47 records that follow one more than 1 ms later are all over 100 bytes: a short record
arriving late after a max run is off-profile *whatever its length*, and twiddle cannot change when its
peer's application writes. What it can choose is the length, and a tail length keeps the sequence of lengths
on-profile. The same holds when the peer has sent records in between: the record after the max run is still the next one
in the server's direction, and still off-profile if it is short. A time window would also be measured in the wrong place: twiddle sees when its socket write
returns, not when the bytes leave, so behind a full send buffer a write "after the window" still goes out
directly behind the max-size record. Only remainders that would
have padded to 34 move, to 53, so the cost is at most 19 bytes per write that ends this way, about 0.06% of a
32 KiB frame.

Real clients sent 7 max-size records in the whole capture and none was followed by a short one, so there is
no client tail distribution to fit, and the client shaper shapes tails like any other record.

### Coalescing adds no delay, deliberately

Writes queue and drain through the shaper; a caller whose bytes arrive while another goroutine is mid-flush
appends and returns, and the in-flight flush carries them. **Merging therefore happens under real write
pressure rather than on a clock.**

That is the whole design constraint. A fixed flush interval would be exactly the "synchronized batching"
flow-physics classifiers key on, and the human timing already present in the stream is a better defence than
any we could synthesise. The cost is buffered-writer semantics: an error caused by bytes merged into another
caller's flush surfaces on a later `Write`.

### One flush, one socket write

A flush seals every record it produces into one buffer and hands that buffer to the socket in a single
write, up to 64 KB at a time. The [traffic-analysis](traffic-analysis.md) rule asks whether batching like
this regularises timing that was human-driven. It does not, because nothing waits:

- **What is batched is only what was already back to back.** A flush's records come from bytes already
  queued when it started. They used to go out as consecutive writes microseconds apart, inside one call;
  now they go out as one write. No record is held for a later one, there is no timer, and a record never
  leaves later than it would have.
- **Human timing lives between flushes, and that is untouched.** The gaps a classifier can learn from are
  between bursts: when the user clicks, when a response arrives. Each burst still starts when its bytes
  do. Real servers send records within a burst back to back anyway: 72% of measured server records arrive
  in the same millisecond as the previous one, with a median gap of 0 µs.
- **Record lengths are unchanged.** The shaper still decides every record's size, and the test
  `TestOneWriteSealsItsRecordsIntoOneSocketWrite` checks that the batch holds exactly the shaped records.

What does change is TCP segmentation inside a burst. With `TCP_NODELAY`, which Go sets by default, a write
per record could end each record with a short segment. One write lets the kernel fill segments to the MSS
and leaves one short segment per burst. That is closer to a server that buffers its response, but **it has
not been measured against the covers' data-phase segmentation.** The live cover-replay job covers the
opening, not this.

## Open

- Measure steady-state record-size and timing distributions from real browsing.
- Decide whether the fake certificate flight and the data stream share one key or use two (two mirrors real
  TLS; one is simpler and equally opaque).

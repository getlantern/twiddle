# Start shaping

The first records after the opening are the cheapest place to watch a tunnel.
They come at a fixed point in every connection, before any user behaviour has
had a chance to vary them, and before them nothing is encrypted with keys the
observer cannot predict the size of. `StartShaping` replaces them with packets
drawn from a model of real TLS, the way samizdat does.

## The measurement

CenKL (Ortwein et al., IEEE S&P 2027) scores a transport by the KL divergence of
its per-position packet sizes and directions, after the TLS handshake, from a
model of real TLS built from ISP traffic. Lower is closer to real TLS. We ran
its published pipeline (Zeek script, `obfs`, `model_assumptions.json`,
pseudocount 1) on 600 Tranco domains loaded in headless Chrome through each
transport, with netem adding the paper's delay distribution, and scored five
random subsamples of 300 flows each (±0.5 nats):

| Transport | @10 | @25 | @all (43) |
|---|---|---|---|
| Floor: 300 flows drawn from the model itself | 30.1 | 71.5 | 111.9 |
| twiddle | 37.0 | 95.6 | 162.3 |
| Trojan, unshaped TLS | 36.5 | 91.4 | 164.5 |

twiddle scored the same as a proxy that makes no attempt to look like
anything. The reason was plain in the flows: among 300 connections, the model
drew 300 distinct ten-packet openings, Trojan showed 288 and twiddle 65. Half of
twiddle's connections opened with exactly

    S370 S370 C35 C35 C35 C35 C35 C35 C58 C58

The two 370-byte records are the credential rotation (`writeTickets`), and the
small client records are the mux opening streams, each frame its own record,
because twiddle only coalesces writes under contention. Neither is something
the browsing shaper sees: rotation bypasses it, and a 35-byte write gets a
35-byte record.

Removing the ticket records alone scored 37.0 / 95.5 / 154.6: they are one
cause, not the cause.

## The design

Both ends draw a schedule of `startPackets` (10) signed packet sizes from the
model, seeded with `Session.StartSeed`, a secret derived alongside the traffic
keys. The draws never cross the wire, and every connection's differ.

- **Packets become records.** A full-size packet (1,448 bytes, the IPv4 MSS
  with TCP timestamps) and the next packet from the same side are one record,
  which TCP cuts back into those packets, as when a real server writes a
  record larger than a packet. Every other packet is a record of its own.
- **A side sends on its turn.** One record of exactly the scheduled size,
  carrying what Writes have queued, padded to size with TLS 1.3's own inner
  padding. With nothing queued it waits `startGrace` (5 ms) for a Write, so
  the first request rides the schedule, then sends padding alone.
- **A side reads on the peer's turn.** One record, whose wire size must match
  the schedule. Two ends that drew different schedules -- different models,
  or one end not shaping -- fail at the first record rather than drifting.
- **The credential rides the schedule.** The server's first payload is the
  next credential (`credentialStream`: the same fields `writeTickets` sends, as
  one stream), carried in handshake-type records. Rotation leaves no records
  of its own, and the client parses the credential across as many records as
  it spans. What does not fit follows the schedule, ahead of any application
  data. For the cloudflare cover the credential is 356 bytes, and over 20,000
  draws from samizdat's model it fit in the server's first scheduled packet
  58% of the time and within the schedule 88% of the time.
- **After the schedule,** queued data goes out through the `Shaper`, and
  reads and writes pass straight through. The schedule runs on its own
  goroutine, bounded by `startTimeout` (30 s), and is gone after the first few
  round trips.

The model is supplied by the caller as a `StartModel`, so twiddle itself stays
free of dependencies. lantern-box passes samizdat's, which is CenKL's pruned
order-1 Markov model: the binary carries one copy for both transports.

## Compatibility

Start shaping changes the wire, and both ends must agree, through their
provisioned config, as they already must on the cover profile. lantern-box
exposes it as a separate protocol type, `twiddle2`, so the bandit can compare it
with `twiddle` as two arms. The model's draws are part of the protocol: a model
that draws differently needs a new type.

## Costs

- One HKDF expansion per connection for the seed.
- One goroutine per connection for the schedule's few round trips.
- The schedule's bytes, once per connection: 4.8 KB on average over 20,000
  draws from samizdat's model, 1.9 KB from the client and 2.8 KB from the
  server. That is the padding when nothing is queued; data riding the
  schedule replaces padding byte for byte.
- Up to `startGrace` of delay per scheduled record that finds nothing queued.
- `Client` returns once the credential has arrived, as before, so the
  connection it returns always has its successor in hand: an outbound holding
  a single ticket can never be left with none. The credential now rides the
  server's scheduled records, though, and when those are small it needs more
  than one server turn, each a round trip. Over 20,000 draws from samizdat's
  model, 80.5% of connections returned with no extra round trip, 12.6% with
  one, 4.3% with two and 2.6% with three or four: 0.27 on average. Before
  `Client` returns, the client's turns send padding at once rather than
  waiting `startGrace`, since nothing can have been written yet.
- `Close` during the schedule waits, at most `startCloseWait` (5 s), for it
  to deliver what Writes queued, so a write followed by a close is not lost.
  With nothing queued it does not wait, and if the peer has not taken the
  data by then it closes the socket without close_notify, so a peer cannot
  hold `Close`.
- Deadlines set during the schedule are held. The read deadline reaches the
  socket when the schedule stops reading. The write deadline reaches it once
  the data the schedule left queued is written, since that data's Writes
  have already returned success. That write has its own bound of
  `startTimeout` from when it starts.

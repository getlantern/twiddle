# Start shaping

The first records after the opening are the cheapest place to watch a tunnel.
They come at a fixed point in every connection, before any user behaviour has
had a chance to vary them, and before them nothing is encrypted with keys the
observer cannot predict the size of. `StartShaping` shapes them on a model of
real TLS, in one of two modes (`StartMode`): `StartSchedule`, the closer match,
or `StartSizes`, the cheaper one.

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

## The results

Scores depend on how many packets each flow has: a position fewer flows reach
is estimated from fewer samples, and scores higher. Every capture ends some
flows early (only half of twiddle2's reached 43 packets), while the model's
own samples always have 43. So each transport is compared with the model
sampled at its own flow lengths: 300 model flows, each cut to the length of a
captured flow.

| Transport | @10 | @25 | @all (43) | Model at its lengths | Gap |
|---|---|---|---|---|---|
| `StartSchedule` | 32.5 | 79.3 | 130.6 | 131.4 | 0 |
| `StartSizes` | 34.2 | 87.8 | 150.0 | 128.7 | 21.3 |
| twiddle | 37.0 | 95.6 | 162.3 | 137.2 | 25.1 |
| Trojan | 36.5 | 91.4 | 164.5 | 151.2 | 13.3 |

`StartSchedule` cannot be told from the model. `StartSizes` closes a sixth of
twiddle's gap: most of the gap is directions, not sizes. Real TLS sends 35%
of these packets from the client; through twiddle 65% come from the client,
mostly the browser's own ClientHellos going up the tunnel, and `StartSizes`,
which splits them into the model's sizes, 73%.

## The model

`shapingmodel` is CenKL's pruned order-1 Markov model of real TLS: for each of
the first 43 packets after the handshake, the distribution of its size and
direction given the packet before it. It keeps 95% of each position's
probability mass, which scored better than 99% at half the size (118.6 against
121.6 over all 43 positions, sampled at 300 flows). It is built in two
steps: `go run ./shapingmodel/cmd/shapingmodel -hist hist.bin -model
model_assumptions.json -out shapingmodel/tls.bin.gz` turns CenKL's published
files into `tls.bin.gz`, and `go generate ./shapingmodel` packs that into
`tls.bin`. Packing is reproducible byte for byte; the gzip of the first step
is too with the same Go release, and its contents with any. To update the
model, rerun the first step: the second only repacks what is checked in. The model is passed in as
a `StartModel`, so binaries that never shape do not link it.

## StartSchedule

Both ends draw a schedule of `startPackets` (43) signed packet sizes from the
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
  draws it fit in the server's first scheduled packet 59.8% of the time and
  within the schedule 98.6% of the time.
- **After the schedule,** queued data goes out through the `Shaper`, and
  reads and writes pass straight through. The schedule runs on its own
  goroutine, bounded by `startTimeout` (30 s).
- **Timing across the schedule.** A Write during the schedule returns at
  once, but its data waits for the schedule's turns, so the time from a Write
  to its reply includes them: about four extra round trips on a new
  connection. `Conn.WaitStart` waits for the schedule to end, however it
  ended, so a caller measuring latency, such as a probe, calls it before its
  first Write and times the connection rather than its opening. It does not
  wait for what is written after the schedule: what earlier Writes queued,
  and on the server any of the credential the schedule had no room for. A
  schedule that failed shows on the next Write, and on Reads once what
  arrived before the failure has been read.

## StartSizes

Each end follows the packets it sees, sent and received, through the model's
43 positions. When it sends, it draws the packet's size from the model given
the direction it is actually going and the packet before it, and pads or
splits what is being sent to that size. A drawn full-size packet runs on into
the next draw, as one record, while there is more to send. Where real TLS
rarely sends in that direction at that point, the model has nothing to draw,
and the record goes out unpadded.

Nothing waits: every write goes out at once, in its own direction. The ends
need no shared schedule, since the receiver only strips padding, so they cannot
fall out of step. The credential goes out first, as handshake-type records
sized like any other. Directions are left to the traffic itself, which is what
this mode gives up, and they turn out to be most of the difference: see the
results above.

## Compatibility

Start shaping changes the wire, and both ends must agree on the mode, through
their provisioned config, as they already must on the cover profile. In
schedule mode they must also agree on the plan, and so on the model. lantern-box exposes it as a separate protocol type, `twiddle2`, with
the mode as an option, so the bandit can compare twiddle and each mode as
separate tracks. In schedule mode the plan is part of the protocol, so a
change to the model, the sampler or the planner that plans differently needs
a new type. `StartPlan` exposes the plan for a model and seed, and
`TestStartPlanIsPinned` pins it over the shipped model for 1,024 seeds, so
such a change fails here unless it is confined to plans none of those seeds
reach. A user that ships the model, such as lantern-box, should pin
`StartPlan` too, so a dependency bump that changes it fails there.
`TestStartPlanFallbackIsPinned` pins the fallback for a schedule that never
fits, which no seed reaches with the shipped model. The two ends may be built
with different Go releases, so the plan depends on nothing Go is free to
change: the ChaCha8 stream is fixed by its specification (C2SP
chacha8rand), and the model reduces it to a range with its own copy of
Lemire's method rather than `rand.Rand.Uint64N`. Sizes mode shares no plan:
each end's draws are its own.

## Costs

Both modes:

- One HKDF expansion per connection for the seed.
- Padding, once per connection. Data that is queued replaces padding byte for
  byte.

`StartSizes` costs nothing else: no waiting, no goroutine, no change to when
anything is sent.

Measured on the same testbed, each sample a fresh tunnel and one 1 MB fetch
from a local server, 30 samples per transport interleaved in rounds:

| Transport | First byte, median / p90 | 1 MB, median / p90 |
|---|---|---|
| twiddle | 0.49 / 0.71 s | 3.17 / 3.70 s |
| `StartSizes` | 0.66 / 0.78 s | 3.21 / 3.77 s |
| `StartSchedule` | 0.88 / 1.31 s | 3.43 / 4.05 s |

`StartSchedule` adds about 0.4 s to a fresh tunnel's first byte and 0.26 s
(8%) to a 1 MB fetch. It is paid once per tunnel, not per request.

`StartSchedule` also costs:

- One goroutine per connection while the schedule runs.
- The schedule's bytes: 40 KB on average over 20,000 draws, 12.1 KB from the
  client and 28.0 KB from the server.
- Throughput while it runs. The schedule averages 9.6 turns, and until it ends
  a side sends only what its scheduled packets carry, so a large transfer
  opening a connection moves about 28 KB downstream in those round trips,
  where TCP alone would be well into slow start.
- Up to `startGrace` of delay per scheduled record that finds nothing queued.
- `Client` returns once the credential has arrived, as before, so a
  connection it returns always has its successor in hand. A failed opening
  can still leave an outbound without a usable ticket, also as before: the
  server spends the presented ticket before it sends the successor. The credential now rides the
  server's scheduled records, though, and when those are small it needs more
  than one server turn, each a round trip. Over 20,000 draws, 78.6% of
  connections returned with no extra round trip, 12.1% with one, 3.1% with
  two, 4.5% with three to five and 1.8% with six or more: 0.47 on average.
  Before `Client` returns, the client's turns send padding at once rather
  than waiting `startGrace`, since nothing can have been written yet.
- Writes during the schedule queue at most `startMaxQueued` (256 KiB); a
  larger Write waits for room under its write deadline. Concurrent Writes
  take turns, each whole, so one waiting for room cannot be split by
  another, including across the end of the schedule.
- `Close` during the schedule waits for it to write what Writes queued,
  including a record it is writing, so a write followed by a close is not
  lost. It waits at most `startCloseWait` (5 s) for the schedule itself to
  end. Once it has, it waits for the flush of what is left, as closing a TLS
  connection delivers what Write handed the kernel: the flush fails by
  itself if the peer stops taking it, or at its ceiling (below), and
  `Close` waits at most `flushEndGrace` (1 s) past that for it to end. Its
  close_notify is bounded too, by `closeNotifyWait` (5 s). A server's credential counts as queued
  until its schedule has sent it, so a server that closes at once does not
  cut off the client's rotation. With nothing queued it does not wait. Later
  Writes fail and waiting Reads return. If the peer has not taken the data
  by then, or the schedule is still running, `Close` skips close_notify,
  which would wait behind the schedule's own writes, and closes the socket:
  a peer cannot hold `Close`.
- The schedule clears any deadline left on the socket from the opening, and
  startTimeout bounds it instead.
- Deadlines set during the schedule are held. The read deadline reaches the
  socket when the schedule stops reading. The write deadline reaches it once
  the data the schedule left queued is written, since that data's Writes
  have already returned success. Its deadline is `startTimeout`, renewed
  before each write and whenever a write timed out having made progress, so
  a slow peer that is still taking the data is not cut off before the
  flush's ceiling, below. A socket does not say when a write last made
  progress, so a peer that takes nothing is cut off after about one to two
  `startTimeout`, or at the ceiling if that comes first. On a socket that refuses
  deadlines a watchdog closes it instead, renewed between writes only, so
  there each write, of up to 64 KiB, must finish within `startTimeout`. So
  that a peer taking a byte now and then cannot hold it for ever, the flush
  has a ceiling of `startTimeout` plus a second per `startMinFlushRate`
  (1 KiB) of what it has to deliver: with `startMaxQueued` queued, about
  four and three-quarter minutes. A transfer slower than 1 KiB/s on average
  still finishes if it fits that. A Write behind it waits under its own write
  deadline.

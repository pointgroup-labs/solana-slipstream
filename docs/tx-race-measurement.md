# Reading `TX_RACE` and `RACE`

Three race lines can appear on each metrics tick (none when metrics are off):

- `RACE` — the packet-level race between shred sources. Printed only with
  `SLIPSTREAM_RACE_SOURCES=1` and two or more `[[shred_sources]]`.
- `TX_RACE` — the transaction-level race between the aggregate shred pipeline
  (`src0`, `slipstream`) and every enabled `[[tx_ready_sources]]` entry
  (`src1..`). Printed only when at least one tx-ready source is enabled.
- `TX_RACE_LEAD` — one line per `TX_RACE` source: lead-time percentiles for the
  contests it won and lost during the last interval.

The column names are announced once at startup:

```
RACE_SOURCE | src0 name=jito bind=0.0.0.0:20000
TX_RACE_SOURCE | src0 name=slipstream kind=shred-pipeline
TX_RACE_SOURCE | src1 name=shreder    kind=tx-ready
```

## Read these first

```
TX_RACE | tracked=… highest=… malformed_sigs=0 rejected_slots=0 cross_slot_repeats=0 capacity_evictions=0 | src0(slipstream) …
```

`malformed_sigs` and `rejected_slots` are non-zero **only when a peer is feeding
garbage**:

- `malformed_sigs` — signatures that are not exactly 64 bytes. The copy is
  dropped, never delivered.
- `rejected_slots` (summed over sources) — slots more than 1000 above the highest
  seen, or above 10^10. The slot is replaced by the highest seen so it cannot
  freeze eviction; the transaction still races on its signature.

`capacity_evictions` counts race shards that hit their entry cap (~1 M tracked
signatures in total) and were cleared. Non-zero means dedup was off for a window.

If any of the three is non-zero, stop. Nothing after the `|` is worth reading
until you know which source is lying and why. A source misreporting slots is
also distorting the eviction window that every other number depends on.

## Per-source columns

| Column | What it counts |
|---|---|
| `first` | Copies this source presented that no other source had presented yet. **Includes walkovers.** |
| `uncontested` | Of those, the ones no other source ever presented a copy for. |
| `dup` | Copies that arrived after another source had already presented the signature. |
| `dup_mean` / `dup_max` | How far behind the winner this source's losing copies were stamped, in µs. |
| `earlier_lost` | Losses where **this source's own stamp was earlier than the winner's**. |
| `earlier_lost_mean` | Mean size of that inversion, in µs. |

The arithmetic, exactly:

- `uncontested = first − contested_wins`, where a win becomes contested the first
  time any other source presents the same key.
- **`first − uncontested` is the head-to-head number.** On `src0` this matters a
  lot: `uncontested` there is dominated by transactions the tx-ready sources were
  never offered at all, because they fall outside their `account_include`. A
  `first` of 400 000 against a `first` of 900 on `src1` says almost nothing until
  you subtract the walkovers.
- `dup_mean` is the mean over `dup − earlier_lost`: inversions are **excluded**,
  not clamped to zero.
- `dup_max` has no cross-slot guard, so one cross-slot repeat (below) can push it
  to seconds.

## `first` means "delivered first", not "arrived first"

The winner is the source whose call reached the race's shard mutex first. It
cannot be otherwise: a delivery already made cannot be recalled, so the race must
decide the instant it is asked, before it can know whether another source's copy
was stamped earlier on the wire.

`earlier_lost` is the honest correction. Every one of those is a race the wall
clock says the losing source should have won:

- **`earlier_lost` on `src0` is large** → the shred path is being beaten to the
  *gate* while winning on the *wire*. The shreder's copy reaches the delivery seam
  sooner because slipstream still has decode work to do after the kernel stamp.
  Any latency win measured while this is happening is partly an artifact of
  where the two arms are stamped, not of who received the bytes first.
- **`earlier_lost` on `src1` is large** → the same in reverse.
- **`earlier_lost` near zero on both** → the ordering the race awarded matches
  the ordering the clock recorded, and `first` can be read at face value.

`earlier_lost` measures the *stamp gap*, not causation. A large value on `src0`
could equally mean the decode path is slow after the kernel stamp rather than
that the shreder is fast. To check the decode side, read the shred path's
per-stage split (`SLIPSTREAM_PROFILE_SPLIT=1`, see
[benchmarking-and-testing.md](benchmarking-and-testing.md)).

## `TX_RACE_LEAD`

```
TX_RACE_LEAD | src1(shreder) window=10.0s | won n=… lead_p50=…us p90=…us p99=… | lost n=… lead_p50=…us p90=…us p99=…
```

The same contests as the counters, as a distribution — a mean cannot show whether
a 500 µs lead is a steady edge or two outliers over a coin flip.

- **Windowed.** Percentiles cover the last metrics interval (`window`); every
  `TX_RACE` counter is cumulative since start.
- **Sign.** `lead` > 0 means this source's copy carried the earlier stamp. On `won`
  that is the expected sign; a negative `won` percentile means the source won the
  gate while losing on the wire. On `lost` the expected sign is negative.
- **Sampling.** A win is sampled once, against its first challenger. Copies of the
  signature from another slot are not sampled.
- `p99=n/a` below 100 samples, where nearest-rank p99 would just be the maximum.
  `dropped=N` means the sample ring wrapped: the percentiles describe the tail of
  the window, not all of it.
- **Bias.** The shred arm stamps at the kernel (`SO_TIMESTAMPNS`, before FEC decode
  and parse); a tx-ready source stamps in userspace just before the gate. That is
  a constant offset in the shred arm's favour. Compare a source against itself
  over time; reading the cross-arm sign as a verdict needs that offset measured
  first.

## `cross_slot_repeats`

The same signature presented from two **different** slots.

Every one is a transaction the shred path would have delivered twice with no
tx-ready source configured, and delivers once with one configured — a client
retry landing in a new block after the first inclusion was forked out, for
example. The decoder's own dedup is `(slot, signature)`-scoped and per-worker;
the tx race keys on the signature alone.

That matters for measurement, not just for correctness: **enabling a tx-ready
source changes the shred path's own output**, so the control and treatment arms
of an A/B are not the same pipeline.

- **Stays 0 over a long run** → the signature-only key costs nothing and should
  stay.
- **Non-zero** → the key must become `(slot, signature)` — but only after
  confirming that every source reports the same slot for the same transaction. A
  slot disagreement under that key breaks dedup completely and delivers every
  raced transaction twice, which is strictly worse than what it fixes.

Do not change the key on the strength of this counter alone.

## The `RACE` line

```
RACE | tracked=… highest=… cross_slot_repeats=… | src0(jito) first=… uncontested=… dup=… mismatch=… mm_head=… mm_tail=… mm_len=… dup_mean=…us dup_max=…us earlier_lost=… earlier_lost_mean=…us rejected_slots=…
```

The `TX_RACE` per-source columns, plus `rejected_slots` per source and the
mismatch bisection, which is specific to shreds:

| Column | What it counts |
|---|---|
| `mismatch` | Duplicates whose bytes differed from the winning copy. |
| `mm_head` / `mm_tail` / `mm_len` | Which region differed: first 96 bytes, last 96 bytes, or the length. Sums may exceed `mismatch` — one packet can differ in more than one region. With `SLIPSTREAM_RACE_FULL_FINGERPRINT=1`, or for packets of 192 bytes or less, the whole packet is hashed and a difference counts as `mm_head`. |

A shred is immutable, so two honest copies of the same `(slot, kind, index,
position)` cannot differ at all. A non-zero `mismatch` means one feed is not
carrying what the other is. `mm_head` points at the shred header, `mm_tail` at
the payload, `mm_len` at framing — rule that out with `tcpdump` by checking that
both feeds carry the same payload lengths (1203/1228 bytes on mainnet).

## What none of this proves

- **That the consumer got faster.** These counters describe the race, not
  end-to-end latency. Read `latency_p50`/`p99` on the `METRICS` line for that,
  and only from an interleaved A/B (`scripts/ab-txrace.sh`) — a sequential
  A-then-B has produced false 30 % "wins" that were pure load drift.
- **That a source is healthy.** A source whose stream died silently reports
  `first=0 dup=0` and contributes nothing, while `src0` reads as a 100 % winner.
  Check `first + dup > 0` per source before concluding anything about the ratio.
- **That both arms saw the same transactions.** They see the same set only if the
  configured `account_include` resolved identically for both, which
  `Config::resolve_account_include` enforces at startup.

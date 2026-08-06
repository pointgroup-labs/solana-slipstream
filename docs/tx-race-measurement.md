# Reading `TX_RACE` and `RACE`

Two race lines are printed on every metrics tick. `RACE` is the packet-level race
between shred sources (UDP feeds, AF_XDP ports). `TX_RACE` is the
transaction-level race between the aggregate shred pipeline (`src0`,
`slipstream`) and every configured `[[tx_ready_sources]]` entry (`src1..`).

The column names are announced once at startup:

```
TX_RACE_SOURCE | src0 name=slipstream kind=shred-pipeline
TX_RACE_SOURCE | src1 name=shreder    kind=tx-ready
```

## Read these two first

```
TX_RACE | tracked=… highest=… malformed_sigs=0 rejected_slots=0 cross_slot_repeats=0 | src0(…) …
```

`malformed_sigs` and `rejected_slots` are non-zero **only when a peer is feeding
garbage**. A signature that is not exactly 64 bytes, or a slot more than 1000
above the highest seen (or above 10^10), is rejected and counted here.

If either is non-zero, stop. Nothing after the `|` is worth reading until you
know which source is lying and why. A source misreporting slots is also
distorting the eviction window that every other number depends on.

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
- `dup_mean` is the mean over `dup − earlier_lost` — inversions are **excluded**,
  not clamped to zero. The old code clamped them, which is why it printed
  `dup_mean=0us` regardless of reality. This is the first version of the number
  that is comparable across sources.

## `first` means "delivered first", not "arrived first"

The winner is the source whose call reached the race's shard mutex first. It
cannot be otherwise: a delivery already made cannot be recalled, so the race must
decide the instant it is asked, before it can know whether a competitor's copy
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
that the shreder is fast. Separating those needs a per-stage instrument, which
does not exist yet.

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

Same columns, plus the mismatch bisection, which is specific to shreds:

| Column | What it counts |
|---|---|
| `mismatch` | Duplicates whose bytes differed from the winning copy. |
| `mm_head` / `mm_tail` / `mm_len` | Which region differed: first 96 bytes, last 96 bytes, or the length. Sums may exceed `mismatch` — one packet can differ in more than one region. |

A shred is immutable, so two honest copies of the same `(slot, kind, index,
position)` cannot differ at all. A non-zero `mismatch` means one feed is not
carrying what the other is. `mm_head` points at the shred header, `mm_tail` at
the payload; `mm_len` at framing, which `tcpdump` has already ruled out on this
deployment (both feeds carry the same 1203/1228 payload lengths).

## What none of this proves

- **That the consumer got faster.** These counters describe the race, not
  end-to-end latency. Read `latency_p50`/`latency_p99` on the `METRICS` line for
  that, and only from an interleaved A/B (`scripts/ab-txrace.sh`) — a sequential
  A-then-B on this feed has produced false 30 % "wins" that were pure load drift.
- **That a source is healthy.** A source whose stream died silently reports
  `first=0 dup=0` and contributes nothing, while `src0` reads as a 100 % winner.
  Check `first + dup > 0` per source before concluding anything about the ratio.
- **That both arms saw the same transactions.** They see the same set only if the
  configured `account_include` resolved identically for both, which
  `Config::resolve_account_include` now enforces at startup.

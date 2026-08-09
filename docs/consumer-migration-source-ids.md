# Consumer migration: typed source ids and the symmetric delivery seam

**Baseline:** `ea11ef8` — *refactor(delivery): extract TxSink so an embedder drives the tx race*
**Target:** `6c2b0a2` — *fix(afxdp): pair race ids with the tracker and gate the feature build*

`ea11ef8` is exactly what `atomic-arbitrage` pins today
(`Cargo.toml:67-69`, all three crates at `ea11ef87dde060e07cd415cd3935cca5fa6c617a`),
so this document is the complete delta for that consumer — nothing else has
landed in between.

Written against `atomic-arbitrage` at `4af63b35`. Every consumer path below was
read, not inferred.

## Why anything changed

`ea11ef8` made the *tx-ready* arm generic over a `TxSink` so an embedder could
drive it. The shred arm was left concrete, and race source ids stayed bare
`usize`. Both are now fixed, which moves two runtime hazards into the type
system:

- A source id that did not match the race's width used to be **clamped to the
  last slot**. Two competitors then shared one stats bucket and the metrics
  stayed plausible. `atomic-arbitrage` knew this and defended against it in
  prose twice — `tx_ready/mod.rs:205-208` and `embedded_shredstream/mod.rs:186-195`
  ("*undersizing it does not lose a packet, it quietly files every AF_XDP arrival
  under the last listener and makes the race report lie about which feed is
  winning*"). After this migration that comment describes an impossible state:
  `SourceId` has no `From<usize>` and the only constructor is fallible.
- Race width, factory ids and metrics column names were four independent
  derivations. They are now one `SourceRoster`.

## Breaking API delta

| Item | `ea11ef8` | `6c2b0a2` |
|---|---|---|
| `TxRaceTracker::new` | `(num_sources: usize, retention)` | `(roster: SourceRoster, retention)` |
| `TxRaceTracker::gate` | `(source_id: usize, …)` | `(source_id: SourceId, …)` |
| `ShredRaceTracker::new` | `(num_sources: usize, retention)` | `(roster: SourceRoster, retention)` |
| `ShredRaceTracker::should_forward` | `(source_id: usize, …)` | `(source_id: SourceId, …)` |
| `tx_source::SRC_SLIPSTREAM` | `const usize = 0` | **removed** → `tx_race_roster().shred` |
| `tx_source::race_source_names` | `(&[Box<dyn TxReadySource>])` | **removed** → names ride on the snapshot |
| `build_tx_ready_sources` | `(enabled, accounts, ctx)` | `(enabled, accounts, ctx, ids: &[SourceId])` |
| `TxSink::publish` | `src_id: usize` | `src_id: SourceId` |
| `TxDelivery::deliver`, `TxSourceCtx::forward` | `src_id: usize` | `src_id: SourceId` |
| `ListenerConfig.source_id` | `usize` | **removed** |
| `ListenerConfig.race` | `Option<Arc<ShredRaceTracker>>` | `Option<(Arc<ShredRaceTracker>, SourceId)>` |
| `AfXdpConfig.source_id_base` | `usize` | **removed** |
| `AfXdpConfig.race` | `Option<Arc<ShredRaceTracker>>` | `Option<(Arc<ShredRaceTracker>, Vec<SourceId>)>` — one id per `divert_ports` entry, same order |
| `TxRaceSnapshot.tracked_txs` | field | `.tracked` (via `Deref` to `RaceStatsSnapshot`) |
| `RaceSnapshot.tracked_shreds` | field | `.tracked` |
| `*SourceSnapshot.source_id` | `usize` | `SourceId` (`.index()` for a number) |
| `*SourceSnapshot.name` | — | **new** `String` |
| `GrpcEmitter` | concrete `DeliveryCtx` | `GrpcEmitter<S: TxSink>`, `new` now `pub` |

New exports from `solana-slipstream-ingest`: `SourceId`, `SourceRoster`,
`RaceStatsSnapshot`, `SourceStatsSnapshot`.

**Not breaking, but new behaviour:** the shred snapshot now also carries
`capacity_evictions` and `rejected_slots`. The core collected both before and the
shred arm dropped them on the floor.

## Migration — `atomic-arbitrage`

Five files. Do them in one commit: the crate does not compile between steps.

### 1. `crates/inbound-adapters/src/embedded_shredstream/tx_ready/mod.rs`

Imports (`:39-43`):

```rust
-use solana_slipstream::tx_source::{
-    build_tx_ready_sources, enabled_tx_ready_from, race_source_names, TxSourceCtx,
-};
-use solana_slipstream_ingest::{TxRaceTracker, TxRaceVerdict};
+use solana_slipstream::tx_source::{
+    build_tx_ready_sources, enabled_tx_ready_from, tx_race_roster, TxSourceCtx,
+};
+use solana_slipstream_ingest::{SourceId, TxRaceTracker, TxRaceVerdict};
```

`SRC_SHRED_PIPELINE` (`:57-60`) cannot stay a `const` — the id is minted per
race. Carry it on `TxRace` instead:

```rust
-pub const SRC_SHRED_PIPELINE: usize = solana_slipstream::tx_source::SRC_SLIPSTREAM;
+// (deleted — see `TxRace::shred_source`)

 pub struct TxRace {
     tracker: Arc<TxRaceTracker>,
+    /// The shred pipeline's slot in *this* race, minted with the tracker.
+    shred: SourceId,
     names: Vec<Arc<str>>,
 }
+
+impl TxRace {
+    /// The id `decode.rs` gates the shred arm under.
+    #[inline]
+    pub fn shred_source(&self) -> SourceId {
+        self.shred
+    }
+}
```

Signatures (`:97`, `:156`):

```rust
-        _src_id: usize,                                     // TxSink::publish
+        _src_id: SourceId,
-    pub fn admit(&self, source_id: usize, signature: &[u8], slot: u64, arrival_ns: u64) -> bool {
+    pub fn admit(&self, source_id: SourceId, signature: &[u8], slot: u64, arrival_ns: u64) -> bool {
```

Construction (`:223-252`). One roster now fixes width, both arms' ids and the
column names, so the hand-comment about a single traversal can go:

```rust
+    // Width, every id and every column name come out of this one call.
+    let ids = tx_race_roster(&enabled);
     let tracker = Arc::new(TxRaceTracker::new(
-        enabled.len() + 1,
+        ids.roster.clone(),
         config.slot_retention.max(1),
     ));
     …
-    let sources = build_tx_ready_sources(&enabled, &accounts, &ctx)?;
-    let names: Vec<Arc<str>> = race_source_names(&sources)
-        .into_iter()
-        .map(Arc::from)
-        .collect();
+    let sources = build_tx_ready_sources(&enabled, &accounts, &ctx, &ids.tx_ready)?;
+    let names: Vec<Arc<str>> = ids
+        .roster
+        .ids()
+        .map(|id| Arc::from(ids.roster.name(id)))
+        .collect();
     let race = Arc::new(TxRace {
         tracker,
+        shred: ids.shred,
         names: names.clone(),
     });
```

Order is fixed by the dependency chain and is the same as before:
roster → tracker → `ctx` → sources.

Test (`:279`): `TxRaceTracker::new(n, 64)` → `TxRaceTracker::new(SourceRoster::numbered(n), 64)`.
Test admits (`:295-316`) take `race.tracker.source(i).expect("slot")` instead of an integer.

### 2. `crates/inbound-adapters/src/lib.rs:26`

Drop the `SRC_SHRED_PIPELINE` re-export. Nothing outside `inbound-adapters`
should name a race slot.

### 3. `crates/inbound-adapters/src/embedded_shredstream/decode.rs:239-244`

```rust
-        if !race.admit(
-            super::tx_ready::SRC_SHRED_PIPELINE,
+        if !race.admit(
+            race.shred_source(),
             swap.signature.as_ref(),
```

### 4. `crates/inbound-adapters/src/embedded_shredstream/mod.rs`

`source_names` (`:154-185`) already *is* the roster — listeners first, then one
entry per diverted port. Build it as one:

```rust
     let race = (config.race_sources && source_names.len() > 1)
-        .then(|| Arc::new(ShredRaceTracker::new(source_names.len(), config.race_slot_retention)));
+        .then(|| {
+            let mut roster = SourceRoster::new();
+            for name in &source_names {
+                roster.add(name.as_str());
+            }
+            Arc::new(ShredRaceTracker::new(roster, config.race_slot_retention))
+        });
```

Listener (`:267-280`) — the id now travels with the tracker:

```rust
-            source_id,
-            race: race.clone(),
+            race: race.as_ref().map(|r| {
+                let id = r
+                    .source(source_id)
+                    .expect("roster is built from this same source list");
+                (r.clone(), id)
+            }),
```

AF_XDP (`:429-436`) — `source_id_base` is gone; resolve one id per diverted
port, in `cfg.ports` order. This is the invariant the comment at `:181-184`
already asserted ("*Order is load-bearing*"), now carried by the value:

```rust
+        // Listeners hold 0..sources.len(); diverted ports follow, in this order.
+        let afxdp_race = race.as_ref().map(|r| {
+            let ids = (0..cfg.ports.len())
+                .map(|i| {
+                    r.source(first_source_id + i)
+                        .expect("roster reserves one slot per diverted port")
+                })
+                .collect::<Vec<_>>();
+            (r.clone(), ids)
+        });
         let afxdp_config = AfXdpConfig {
             …
-            source_id_base: first_source_id,
-            race: race.clone(),
+            race: afxdp_race.clone(),
```

`afxdp_race` is cloned because `AfXdpConfig` is built once per interface.

### 5. Metrics — `tx_ready/metrics.rs` and `embedded_shredstream/metrics.rs`

```rust
-    gauge!(names::TRACKED_TXS).set(snap.tracked_txs as f64);
+    gauge!(names::TRACKED_TXS).set(snap.tracked as f64);
```

`source.source_id` is a `SourceId`. The consumer DTOs (`TxRaceStats.source_id:
usize` at `tx_ready/metrics.rs:103`, `ShredRaceStats.source_id` at
`embedded_shredstream/metrics.rs:43`) are the right boundary to convert at —
keep them `usize` and call `.index()`:

```rust
-        source_id: source.source_id,
+        source_id: source.source_id.index(),
```

That keeps `crates/bot/src/app/inbound_spawn.rs` and `crates/arb-metrics/` on
plain integers; **no change is needed in either crate.**

## Simplifications this unlocks — do these in a *second* commit

None of these are required to compile. Keep them separate so the migration
commit is mechanical and reviewable.

1. **Delete `label()` and the names vector.** `tx_ready/metrics.rs:117-121`
   resolves `source_id` → name through an index lookup with a
   `format!("source-{source_id}")` fallback. Every source row now carries its own
   `name`, so `let name = label(names, source.source_id);` becomes
   `let name = source.name.clone();` and the fallback — which only ever fired when
   the names vector had drifted from the race — becomes dead.
   `TxRace::names` and its plumbing (`tx_ready/mod.rs:248-252`, `metrics.rs:212`,
   `:227-254`, `:260-268`) can go with it.
2. **Export the shred race's new counters.** `RaceSnapshot` now carries
   `capacity_evictions` and `rejected_slots`. A non-zero `capacity_evictions`
   means dedup was dropped for a window, which invalidates every `first`/`duplicate`
   beside it — worth a counter next to the ones already published at
   `embedded_shredstream/metrics.rs:411-449`.
3. **Reconsider `TxRaceStats.source_id` entirely.** With `name` on the row, the
   integer is only useful for ordering.

## Unchanged — no action needed

- **The whole decoder surface.** `DecodeResult` (including `reference_tick` and
  `first_seen_ns`), `Emitter`, `CallbackEmitter`, `ParallelDecoder`,
  `DecodedTransaction`, `WorkerRequest`. `decode.rs` needs only the one-line
  change in §3.
- `TxRaceVerdict`, `release_claim`, `drain_lead_samples`, `SourceLeadSamples`,
  `decode_lead` — all identical.
- `ShredListener::new`, `AfXdpReceiver::new`, `JitoConfig`/`JitoHeartbeat`,
  `ResolvedAccounts`, `TxReadySourceConfig`, `enabled_tx_ready_from`.
- The gRPC wire format (`proto/protos/slipstream.proto`) is frozen and untouched.
- Race semantics: first-come-first-served, claim-on-win, release-on-failed-send,
  one clock in Unix-epoch ns. No behavioural change to who wins.

## Order of operations

1. **Push the branch to the server mirror first.** `av-fra` has no GitHub
   credentials; cargo resolves slipstream through
   `url.file:///root/solana-slipstream.git.insteadOf`, and a missing rev fails as
   `not our ref`, which reads like a github.com network error.
   `git push ssh://root@64.130.40.54/root/solana-slipstream.git tx-level-race`
2. Bump all three `rev =` pins in `atomic-arbitrage/Cargo.toml:67-69` together.
   They must stay identical or two copies of the crate resolve.
3. Apply §1-§5 as one commit.
4. `cargo build --release --workspace`, then the repo's normal gate.
5. If the `afxdp` feature is enabled in the deployed build, build it explicitly —
   `afxdp` is `default = []` upstream, so a plain workspace build does not compile
   `ingest/src/afxdp.rs` at all.

## Verify after cutover

- `TX_RACE` and `RACE` columns still name every source. A label reading
  `source-N` or `unknown` now means a genuine roster gap, not a drifted vector.
- `dup_sigs=0` over a `--profile-decoder` run. Delivery semantics did not change,
  so any duplicate is a migration error, not a design one.
- `capacity_evictions` on both lines. Non-zero invalidates the dedup counters
  beside it.
- Per-source `first`/`duplicate` split across the *expected* number of columns.
  A collapsed column was the old clamp's signature; it should now be impossible.

## Known gap, unrelated to this migration

`cargo check -p solana-slipstream --features afxdp` does not build, and has not
since before this branch: `server/src/main.rs:543` calls `AfXdpReceiver::new`
with six positional arguments against a signature taking an `AfXdpConfig`. It is
identical on `origin/main`. It does not affect `atomic-arbitrage`, which enables
`afxdp` through `solana-slipstream-ingest`, not through the server crate.

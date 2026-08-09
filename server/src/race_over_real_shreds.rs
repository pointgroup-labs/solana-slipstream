//! The tx race over **real** transactions, both arms, one delivery seam.
//!
//! Every other race test in this repo feeds a synthetic `[7u8; 64]` straight
//! into the gate. That pins the arithmetic and nothing else: the two arms never
//! contest the same transaction, and the parsers never see a mainnet body. This
//! module closes that gap using the shred fixtures already committed under
//! `bench/fixtures/` — the same ones `decoder/tests/plan_018_real_data_invariant.rs`
//! guards the decoder with.
//!
//! # Why this can be done offline at all
//!
//! A `DecodedTransaction`'s `data` is one complete bincode-serialized
//! `VersionedTransaction` — byte-for-byte what a tx-ready provider streams as
//! `binary_transaction`. [`both_arms_agree_on_every_real_transaction`] asserts
//! exactly that over the whole corpus, and it is what lets the tx-ready arm
//! below be synthesised from the shred arm's own output rather than mocked.
//!
//! So the two arms here are not approximations:
//! - **src0** is what `GrpcEmitter::emit` does — `DecodedKeys` over the decoded
//!   transaction, `tx.data` as the payload.
//! - **src1** is what `ShrederSource::handle_response` does — `parse_body` over
//!   those same bytes, then `SpanKeys` over the key span it returns.
//!
//! What this still does NOT cover: the gRPC transport itself. TLS, keepalive,
//! reconnect, backoff and cancellation live in `ShrederSource::stream_once` and
//! have no automated coverage — they need a mock server.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::broadcast;

use solana_slipstream_decoder::{DecodedTransaction, ShredDecoder};
use solana_slipstream_ingest::{SourceId, SourceRoster, TxRaceTracker};

use crate::filter_registry::{FilterRegistry, RegistrationGuard};
use crate::proto::Transaction;
use crate::server_metrics::ServerMetrics;
use crate::tx_delivery::{AccountKeys, DecodedKeys, DeliveryCtx, ServerSink};
use crate::tx_source::shreder::parse_body;

/// Positional slots in the test roster; resolved to a `SourceId` via
/// `race.source(..)` at each use.
const SRC_SLIPSTREAM: usize = 0;
const SRC_TX_READY: usize = 1;

/// A real transaction, with two slots.
struct RealTx {
    /// The slot the race is driven with: a monotonic sequence, one per
    /// transaction.
    ///
    /// **Not the capture slot, deliberately.** The three fixtures are unrelated
    /// captures 26 M and 75 M slots apart (323 084 750 / 349 167 225 /
    /// 424 148 572). `FirstArrivalRace::sanitize_slot` correctly treats a jump
    /// that large as garbage, so a corpus stitched from all three arrives with
    /// 262 rejected slots — an artifact of how the fixtures were collected,
    /// nothing to do with the race. The race keys on the *signature*; the slot
    /// only drives eviction and the sanity bound, so a plausible sequence keeps
    /// those tests measuring what they claim to.
    ///
    /// The rejected-slot behaviour is not swept under the rug — see
    /// [`a_corpus_with_implausible_slot_jumps_still_dedups`].
    slot: u64,
    /// The slot this transaction actually decoded from.
    capture_slot: u64,
    tx: DecodedTransaction,
}

/// The fixtures are length-prefixed shred packets, same format the decoder's own
/// real-data tests read.
fn load_len_prefixed(path: &PathBuf) -> Vec<Bytes> {
    let bytes = std::fs::read(path)
        .unwrap_or_else(|e| panic!("committed fixture missing: {} ({e})", path.display()));
    let mut out = Vec::new();
    let mut pos = 0usize;
    let count = u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("count")) as usize;
    pos += 4;
    for _ in 0..count {
        let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("len")) as usize;
        pos += 4;
        out.push(Bytes::copy_from_slice(&bytes[pos..pos + len]));
        pos += len;
    }
    out
}

/// Decode the committed fixtures into distinct real transactions.
///
/// Deduplicated by signature: the fixtures overlap, and a signature appearing
/// twice would be a genuine cross-slot repeat rather than a race — a different
/// property, already covered in `ingest::tx_race`.
fn real_transactions() -> Vec<RealTx> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf();

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for fixture in [
        "shreds_100.bin",
        "shreds_data_complete_100.bin",
        "shreds_fec_complete.bin",
    ] {
        let shreds = load_len_prefixed(&root.join("bench/fixtures").join(fixture));
        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);
        for result in decoder.process_packets(&shreds) {
            for tx in result.transactions {
                if seen.insert(tx.signature.clone()) {
                    out.push(RealTx {
                        // Filled in below, once the corpus order is final.
                        slot: 0,
                        capture_slot: result.slot,
                        tx,
                    });
                }
            }
        }
    }
    // A plausible, monotonic sequence — one slot per transaction. See the field
    // docs on `RealTx::slot` for why the capture slots are not used here.
    for (i, r) in out.iter_mut().enumerate() {
        r.slot = 300_000_000 + i as u64;
    }
    assert!(
        out.len() >= 30,
        "fixtures yielded only {} transactions — the corpus is too small to race",
        out.len()
    );
    out
}

/// A seam wired the way `main` wires it: one `All` subscriber, a race scope
/// covering every account the corpus touches, and a race of width 2.
fn harness(
    corpus: &[RealTx],
) -> (
    DeliveryCtx,
    Arc<TxRaceTracker>,
    broadcast::Receiver<Arc<Transaction>>,
    RegistrationGuard,
) {
    let (tx_sender, rx) = broadcast::channel(4096);
    let registry = FilterRegistry::new();
    // Scope the race to every account in the corpus, so nothing bypasses the
    // gate for being out of scope — that path has its own test.
    let scope: HashSet<[u8; 32]> = corpus
        .iter()
        .flat_map(|r| r.tx.account_keys())
        .filter_map(|k| <[u8; 32]>::try_from(k).ok())
        .collect();
    assert!(!scope.is_empty(), "corpus carries no account keys");
    registry.set_race_scope(scope);
    let guard = registry.register(None);

    let race = Arc::new(TxRaceTracker::new(SourceRoster::numbered(2), 64));
    (
        DeliveryCtx {
            sink: Arc::new(ServerSink {
                filter_registry: registry,
                tx_sender,
                server_metrics: Arc::new(ServerMetrics::new()),
            }),
            tx_race: Some(Arc::clone(&race)),
        },
        race,
        rx,
        guard,
    )
}

/// The race's id for a positional slot. Ids are minted by the roster, so a test
/// resolves its constants through the race rather than casting an integer.
fn src(ctx: &DeliveryCtx, slot: usize) -> SourceId {
    ctx.tx_race
        .as_ref()
        .expect("these fixtures always build a race")
        .source(slot)
        .expect("roster has this slot")
}

/// Present one transaction the way the shred pipeline does.
fn deliver_as_shred(ctx: &DeliveryCtx, r: &RealTx, at_ns: u64) -> bool {
    ctx.deliver(
        src(ctx, SRC_SLIPSTREAM),
        &r.tx.signature,
        r.slot,
        at_ns,
        DecodedKeys(&r.tx),
        r.tx.data.clone(),
    )
}

/// Present the same transaction the way a tx-ready source does: everything is
/// recovered from the body, exactly as `handle_response` does it.
fn deliver_as_tx_ready(ctx: &DeliveryCtx, r: &RealTx, at_ns: u64) -> bool {
    let (signature, keys) = parse_body(&r.tx.data).expect("real body must parse");
    ctx.deliver(
        src(ctx, SRC_TX_READY),
        &signature,
        r.slot,
        at_ns,
        keys,
        r.tx.data.clone(),
    )
}

/// The load-bearing claim: what the shreder path recovers from a body is what
/// the shred path already emitted. If this fails, the two arms are racing
/// different transactions and every number on the TX_RACE line is meaningless.
///
/// This also pins the security fix: the published signature comes from the
/// body, so a peer's separately-supplied `signatures` field cannot make
/// `signature` and `data` disagree.
#[test]
fn both_arms_agree_on_every_real_transaction() {
    let corpus = real_transactions();
    for r in &corpus {
        let (signature, keys) = parse_body(&r.tx.data)
            .unwrap_or_else(|| panic!("real body failed to parse at slot {}", r.slot));
        assert_eq!(
            signature, r.tx.signature,
            "body-derived signature differs from the decoder's at slot {}",
            r.slot
        );
        let from_body: Vec<&[u8]> = keys.borrowed().collect();
        let from_shreds: Vec<&[u8]> = r.tx.account_keys().collect();
        assert_eq!(
            from_body, from_shreds,
            "body-derived account keys differ from the decoder's at slot {}",
            r.slot
        );
    }
}

/// The proto both producers publish must be identical field for field, on real
/// bytes rather than the hand-built fixture the unit test uses.
#[test]
fn both_arms_publish_an_identical_proto_for_real_transactions() {
    let corpus = real_transactions();
    for r in &corpus {
        // Independent seams so each arm wins its own race.
        let (a, _ra, mut rx_a, _ga) = harness(&corpus);
        let (b, _rb, mut rx_b, _gb) = harness(&corpus);

        assert!(deliver_as_shred(&a, r, 1_000));
        assert!(deliver_as_tx_ready(&b, r, 1_000));

        let from_shred = rx_a.try_recv().expect("shred arm must deliver");
        let from_tx_ready = rx_b.try_recv().expect("tx-ready arm must deliver");

        assert_eq!(from_shred.signature, from_tx_ready.signature);
        assert_eq!(from_shred.data, from_tx_ready.data);
        assert_eq!(from_shred.slot, from_tx_ready.slot);
        assert_eq!(from_shred.received_at_ns, from_tx_ready.received_at_ns);
        assert_eq!(from_shred.account_keys, from_tx_ready.account_keys);
        assert_eq!(from_shred.unverified_match, from_tx_ready.unverified_match);
    }
}

/// The repo's hard correctness gate, on real signatures: over an interleaving of
/// both arms presenting the same corpus, each transaction reaches the consumer
/// exactly once.
#[test]
fn every_real_signature_is_delivered_exactly_once() {
    let corpus = real_transactions();
    let (ctx, _race, mut rx, _g) = harness(&corpus);

    // Alternate which arm gets there first, so neither ordering is privileged.
    for (i, r) in corpus.iter().enumerate() {
        if i % 2 == 0 {
            deliver_as_shred(&ctx, r, 1_000 + i as u64);
            deliver_as_tx_ready(&ctx, r, 2_000 + i as u64);
        } else {
            deliver_as_tx_ready(&ctx, r, 1_000 + i as u64);
            deliver_as_shred(&ctx, r, 2_000 + i as u64);
        }
    }

    let mut seen: HashMap<Bytes, u32> = HashMap::new();
    while let Ok(tx) = rx.try_recv() {
        *seen.entry(tx.signature.clone()).or_default() += 1;
    }
    let doubled: Vec<_> = seen.iter().filter(|(_, n)| **n > 1).collect();
    assert!(doubled.is_empty(), "delivered twice: {doubled:?}");
    assert_eq!(
        seen.len(),
        corpus.len(),
        "every real transaction must be delivered exactly once"
    );
}

/// The shred arm presents first and with the earlier stamp. It must win every
/// contest, and no inversion may be recorded — the ordering the race awarded
/// matches the ordering the clock recorded.
#[test]
fn the_shred_arm_sweeps_when_it_is_genuinely_earlier() {
    let corpus = real_transactions();
    let (ctx, race, _rx, _g) = harness(&corpus);

    for (i, r) in corpus.iter().enumerate() {
        let base = 1_000_000 + i as u64 * 10_000;
        deliver_as_shred(&ctx, r, base);
        // 5 ms later on the wire, and later to the gate.
        deliver_as_tx_ready(&ctx, r, base + 5_000_000);
    }

    let snap = race.snapshot();
    assert_eq!(snap.sources[SRC_SLIPSTREAM].first, corpus.len() as u64);
    assert_eq!(snap.sources[SRC_TX_READY].duplicate, corpus.len() as u64);
    assert_eq!(snap.sources[SRC_TX_READY].earlier_but_lost, 0);
    assert_eq!(snap.sources[SRC_TX_READY].duplicate_delta_mean_us, 5_000);
    assert_eq!(
        snap.sources[SRC_SLIPSTREAM].uncontested, 0,
        "every win here was contested by the other arm"
    );
    assert_eq!(snap.malformed_signatures, 0);
    assert_eq!(snap.cross_slot_repeats, 0);
}

/// The mirror image: the tx-ready arm leads. The race must actually flip —
/// nothing in the seam may privilege the shred path.
#[test]
fn the_tx_ready_arm_sweeps_when_it_is_genuinely_earlier() {
    let corpus = real_transactions();
    let (ctx, race, _rx, _g) = harness(&corpus);

    for (i, r) in corpus.iter().enumerate() {
        let base = 1_000_000 + i as u64 * 10_000;
        deliver_as_tx_ready(&ctx, r, base);
        deliver_as_shred(&ctx, r, base + 5_000_000);
    }

    let snap = race.snapshot();
    assert_eq!(snap.sources[SRC_TX_READY].first, corpus.len() as u64);
    assert_eq!(snap.sources[SRC_SLIPSTREAM].duplicate, corpus.len() as u64);
    assert_eq!(snap.sources[SRC_SLIPSTREAM].earlier_but_lost, 0);
}

/// An inversion on real data: the tx-ready arm reaches the gate first but was
/// stamped 3 ms LATER on the wire. Delivery still goes to whoever arrived — a
/// send cannot be recalled — but every one of those must show up in
/// `earlier_lost` instead of being hidden inside `dup_mean`.
#[test]
fn an_inversion_over_real_transactions_is_counted_not_hidden() {
    let corpus = real_transactions();
    let (ctx, race, _rx, _g) = harness(&corpus);

    for (i, r) in corpus.iter().enumerate() {
        let base = 10_000_000 + i as u64 * 100_000;
        // Reaches the gate first, stamped later.
        deliver_as_tx_ready(&ctx, r, base + 3_000_000);
        deliver_as_shred(&ctx, r, base);
    }

    let snap = race.snapshot();
    let shred = &snap.sources[SRC_SLIPSTREAM];
    assert_eq!(snap.sources[SRC_TX_READY].first, corpus.len() as u64);
    assert_eq!(
        shred.earlier_but_lost,
        corpus.len() as u64,
        "every shred copy was earlier on the wire and still lost"
    );
    assert_eq!(shred.earlier_but_lost_mean_us, 3_000);
    assert_eq!(
        shred.duplicate_delta_mean_us, 0,
        "inversions must be excluded from dup_mean, not clamped into it"
    );
}

/// Which of the four contest shapes a transaction is put through.
///
/// The two sweep tests above are all-or-nothing by construction: one arm is
/// called first for every transaction, so "145/145" says nothing except that
/// the ordering was honoured. This partition makes both arms win *and* lose
/// inside a single run, with and without an inversion, so the counters have to
/// decompose correctly rather than merely add up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Contest {
    /// Shred reaches the gate first and was stamped earlier — an honest win.
    ShredWins,
    /// Tx-ready reaches the gate first and was stamped earlier — an honest win.
    TxReadyWins,
    /// Tx-ready reaches the gate first, but shred was stamped earlier on the
    /// wire. Tx-ready is delivered anyway; the shred copy is an inversion.
    TxReadyWinsByInversion,
    /// Shred reaches the gate first, but tx-ready was stamped earlier on the
    /// wire. Shred is delivered anyway; the tx-ready copy is an inversion.
    ShredWinsByInversion,
}

impl Contest {
    fn of(index: usize) -> Self {
        match index % 4 {
            0 => Contest::ShredWins,
            1 => Contest::TxReadyWins,
            2 => Contest::TxReadyWinsByInversion,
            _ => Contest::ShredWinsByInversion,
        }
    }
}

/// The gap between the two arms' stamps in every contest, in nanoseconds.
const GAP_NS: u64 = 4_000_000;
const GAP_US: u64 = GAP_NS / 1_000;

/// Both sources win some contests and lose others, in one run.
///
/// Every counter on the TX_RACE line is then checked against a ground truth the
/// test constructed, not against itself:
/// - who won each contest, and that the *winner's* stamp is what reached the
///   consumer;
/// - that the losses split into ordinary duplicates and inversions in exactly
///   the proportions built in;
/// - that `dup_mean` is computed over the ordinary duplicates only, so the
///   inversions cannot quietly drag it toward zero.
#[test]
fn both_sources_win_some_contests_and_lose_others() {
    let corpus = real_transactions();
    let (ctx, race, mut rx, _g) = harness(&corpus);

    // Ground truth, accumulated as the contests are staged.
    let mut expect_shred_wins = 0u64;
    let mut expect_tx_ready_wins = 0u64;
    let mut expect_shred_inversions = 0u64;
    let mut expect_tx_ready_inversions = 0u64;
    // signature -> the stamp of the copy that should reach the consumer.
    let mut expect_delivered_ns: HashMap<Bytes, u64> = HashMap::new();

    for (i, r) in corpus.iter().enumerate() {
        let t = 10_000_000 + i as u64 * 1_000_000;
        let winner_ns = match Contest::of(i) {
            Contest::ShredWins => {
                deliver_as_shred(&ctx, r, t);
                deliver_as_tx_ready(&ctx, r, t + GAP_NS);
                expect_shred_wins += 1;
                t
            }
            Contest::TxReadyWins => {
                deliver_as_tx_ready(&ctx, r, t);
                deliver_as_shred(&ctx, r, t + GAP_NS);
                expect_tx_ready_wins += 1;
                t
            }
            Contest::TxReadyWinsByInversion => {
                // Delivered copy is the LATER one. This is the inversion the
                // race cannot prevent — a send cannot be recalled — and must
                // therefore report.
                deliver_as_tx_ready(&ctx, r, t + GAP_NS);
                deliver_as_shred(&ctx, r, t);
                expect_tx_ready_wins += 1;
                expect_shred_inversions += 1;
                t + GAP_NS
            }
            Contest::ShredWinsByInversion => {
                deliver_as_shred(&ctx, r, t + GAP_NS);
                deliver_as_tx_ready(&ctx, r, t);
                expect_shred_wins += 1;
                expect_tx_ready_inversions += 1;
                t + GAP_NS
            }
        };
        expect_delivered_ns.insert(r.tx.signature.clone(), winner_ns);
    }

    let n = corpus.len() as u64;
    // Guard against the partition degenerating into a sweep: if either side is
    // tiny, the test is not exercising what its name claims.
    assert!(
        expect_shred_wins >= n / 4 && expect_tx_ready_wins >= n / 4,
        "the contest split degenerated: shred={expect_shred_wins} tx_ready={expect_tx_ready_wins} of {n}"
    );

    // --- what the consumer actually received ---
    let mut delivered: HashMap<Bytes, Arc<Transaction>> = HashMap::new();
    while let Ok(tx) = rx.try_recv() {
        assert!(
            delivered
                .insert(tx.signature.clone(), Arc::clone(&tx))
                .is_none(),
            "signature delivered twice"
        );
    }
    assert_eq!(
        delivered.len() as u64,
        n,
        "every transaction must reach the consumer exactly once"
    );
    for (sig, want_ns) in &expect_delivered_ns {
        let got = delivered.get(sig).expect("signature must be delivered");
        assert_eq!(
            got.received_at_ns, *want_ns,
            "the copy that reached the consumer is not the one that won the gate"
        );
    }

    // --- what the race reported ---
    let snap = race.snapshot();
    let shred = &snap.sources[SRC_SLIPSTREAM];
    let tx_ready = &snap.sources[SRC_TX_READY];

    assert_eq!(shred.first, expect_shred_wins, "shred wins");
    assert_eq!(tx_ready.first, expect_tx_ready_wins, "tx-ready wins");
    assert_eq!(
        shred.first + tx_ready.first,
        n,
        "every contest has one winner"
    );
    assert_eq!(
        shred.duplicate + tx_ready.duplicate,
        n,
        "every contest has one loser"
    );
    // The loser of a contest is the other arm's winner count.
    assert_eq!(shred.duplicate, expect_tx_ready_wins);
    assert_eq!(tx_ready.duplicate, expect_shred_wins);

    assert_eq!(
        shred.earlier_but_lost, expect_shred_inversions,
        "shred inversions"
    );
    assert_eq!(
        tx_ready.earlier_but_lost, expect_tx_ready_inversions,
        "tx-ready inversions"
    );
    assert_eq!(shred.earlier_but_lost_mean_us, GAP_US);
    assert_eq!(tx_ready.earlier_but_lost_mean_us, GAP_US);

    // Every loss carries the same gap, so both means must be that gap — the
    // point being that the inversions are EXCLUDED from this average rather
    // than folded in as zeroes, which would drag it below GAP_US.
    assert_eq!(
        shred.duplicate_delta_mean_us, GAP_US,
        "dup_mean must average the ordinary duplicates only"
    );
    assert_eq!(tx_ready.duplicate_delta_mean_us, GAP_US);
    assert_eq!(shred.duplicate_delta_max_us, GAP_US);
    assert_eq!(tx_ready.duplicate_delta_max_us, GAP_US);

    // Both arms presented every transaction, so no win was a walkover.
    assert_eq!(shred.uncontested, 0);
    assert_eq!(tx_ready.uncontested, 0);
    assert_eq!(snap.malformed_signatures, 0);
    assert_eq!(snap.cross_slot_repeats, 0);
    assert_eq!(shred.rejected_slots + tx_ready.rejected_slots, 0);
}

/// A slot the sanity bound rejects must NOT make the caller bypass the race.
///
/// Driven with the fixtures' real capture slots, which jump by 26 M and 75 M
/// between the three unrelated captures — far past `MAX_SLOT_JUMP`. Every
/// presentation after the first capture is therefore pinned to the current
/// highest and counted as a rejected slot.
///
/// That is the stress case `sanitize_slot`'s comment promises to survive: the
/// race key is the signature, which a wrong slot does not touch, so dedup must
/// still be exact. Bypassing the race on a bad slot instead would let both arms
/// deliver the same transaction — the one thing the type exists to prevent.
#[test]
fn a_corpus_with_implausible_slot_jumps_still_dedups() {
    let corpus: Vec<RealTx> = real_transactions()
        .into_iter()
        .map(|r| RealTx {
            slot: r.capture_slot,
            ..r
        })
        .collect();
    let n = corpus.len() as u64;
    let (ctx, race, mut rx, _g) = harness(&corpus);

    for (i, r) in corpus.iter().enumerate() {
        let t = 10_000_000 + i as u64 * 1_000_000;
        deliver_as_shred(&ctx, r, t);
        deliver_as_tx_ready(&ctx, r, t + GAP_NS);
    }

    let snap = race.snapshot();
    let rejected =
        snap.sources[SRC_SLIPSTREAM].rejected_slots + snap.sources[SRC_TX_READY].rejected_slots;
    assert!(
        rejected > 0,
        "the fixtures no longer jump past MAX_SLOT_JUMP — this test has stopped \
         exercising the sanity bound and should be rebuilt on a corpus that does"
    );

    // The counter fired, and dedup was unaffected by it.
    assert_eq!(
        snap.sources[SRC_SLIPSTREAM].first, n,
        "shred still won each"
    );
    assert_eq!(
        snap.sources[SRC_TX_READY].duplicate, n,
        "tx-ready still lost each"
    );

    let mut seen: HashSet<Bytes> = HashSet::new();
    while let Ok(tx) = rx.try_recv() {
        assert!(
            seen.insert(tx.signature.clone()),
            "a rejected slot must not cause a double delivery"
        );
    }
    assert_eq!(seen.len() as u64, n, "no transaction may be lost either");
}

/// A win that reached nobody must not burn the signature: with zero receivers
/// the shred arm's send fails, and the tx-ready arm must still be able to
/// deliver the transaction rather than both arms losing it.
#[test]
fn a_win_with_no_receiver_does_not_lose_the_transaction() {
    let corpus = real_transactions();
    let (ctx, _race, rx, _g) = harness(&corpus);
    drop(rx); // zero receivers from here on

    let r = &corpus[0];
    assert!(
        !deliver_as_shred(&ctx, r, 1_000),
        "no receiver ⇒ the send fails, so nothing was published"
    );

    // Re-attach a subscriber and let the other arm try.
    let mut rx2 = ctx.sink.tx_sender.subscribe();
    assert!(
        deliver_as_tx_ready(&ctx, r, 2_000),
        "the signature was never delivered, so the tx-ready copy may claim it"
    );
    assert_eq!(
        rx2.try_recv().expect("must reach the consumer").signature,
        r.tx.signature
    );
}

#!/usr/bin/env bash
#
# ab-speculative.sh — interleaved live A/B of the speculative-emit path on a real
# shred feed, measuring recv→emit latency (SO_TIMESTAMPNS kernel-stamped).
#
# Answers: does speculation — now gate-free (ebf11db) and zero-copy (dbc5c58) —
# actually deliver transactions *earlier* than the completion path, on YOUR feed.
#
#   A = speculative ON  (gate-free default)
#   B = speculative OFF (SLIPSTREAM_NO_SPECULATIVE=1)
#
# Runs A/B/A/B... INTERLEAVED, not A-then-B: this feed's latency drifts with slot
# load and time-of-day, so only matched interleaved windows are trustworthy. A
# single A-then-B on this box has produced false 30% "wins" that were pure load
# drift — do not trust one pair.
#
# PRECONDITIONS on the box:
#   1. Build the current binary:  cargo build --release --locked
#   2. Shreds must be flowing to $ADDR for the whole run. If a bot/relay owns that
#      port (SO_REUSEPORT + shared Jito keypair conflict), free it via STOP_BOT
#      below — the bench binds a plain UDP socket and does NOT run Jito auth, so a
#      Jito-only subscription that depends on the bot's heartbeat won't deliver
#      here; a passive BDN / validator / DoubleZero feed to $ADDR will.
#   3. The co-located agave-validator is never touched by this script.
#
set -euo pipefail

# ---- config (override via env, e.g. `DUR=120 ROUNDS=5 ./scripts/ab-speculative.sh`) ----
BIN="${BIN:-./target/release/solana_slipstream}"
ADDR="${ADDR:-0.0.0.0:20000}"   # shred source port your feed delivers to
DUR="${DUR:-90}"                # seconds per window (>=60 for stable percentiles)
ROUNDS="${ROUNDS:-4}"           # A/B pairs → 2*ROUNDS windows total
THREADS="${THREADS:-4}"         # decoder workers

# Commands to free / restore the shred port. Fill in for your box, or leave empty
# if you stopped the bot yourself. Always restored on exit via the trap below.
STOP_BOT="${STOP_BOT:-}"        # e.g. "systemctl stop atomic-arb"
START_BOT="${START_BOT:-}"      # e.g. "systemctl start atomic-arb"
# ---------------------------------------------------------------------------------------

# One bench window. Extra args are env assignments prepended to the run.
# Prints "p50 p99" to stdout; human log to stderr.
run_window() {
  local label="$1"; shift
  local line
  line=$(timeout $((DUR + 30)) env "$@" "$BIN" bench \
            --bind "$ADDR" --duration "$DUR" --threads "$THREADS" 2>&1 \
         | grep -m1 '\[live\] recv') || { echo "  $label: FAILED (no latency line — feed flowing to $ADDR?)" >&2; echo ""; return; }
  local p50 p99 n
  p50=$(sed -n 's/.*p50=\([0-9]*\).*/\1/p' <<<"$line")
  p99=$(sed -n 's/.*p99=\([0-9]*\).*/\1/p' <<<"$line")
  n=$(sed -n 's/.*(n=\([0-9]*\)).*/\1/p' <<<"$line")
  if [[ -z "${n:-}" || "$n" == "0" ]]; then
    echo "  $label: 0 samples (no txs decoded — feed not reaching $ADDR?)" >&2; echo ""; return
  fi
  echo "  $label  p50=${p50}us  p99=${p99}us  n=${n}" >&2
  echo "$p50 $p99"
}

median() {
  [[ $# -eq 0 ]] && { echo "NA"; return; }
  printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END{ if(NR%2){print a[(NR+1)/2]} else {print int((a[NR/2]+a[NR/2+1])/2)} }'
}

cleanup() { [[ -n "$START_BOT" ]] && { echo "restoring bot..." >&2; eval "$START_BOT" || true; }; }
trap cleanup EXIT INT TERM

[[ -x "$BIN" ]] || { echo "binary not found/executable: $BIN (run: cargo build --release --locked)" >&2; exit 1; }
[[ -n "$STOP_BOT" ]] && { echo "stopping bot to free $ADDR..." >&2; eval "$STOP_BOT"; sleep 2; }

echo "Interleaved A/B on $ADDR: A=spec ON (gate-free), B=spec OFF; ${DUR}s x ${ROUNDS} pairs" >&2
A50=(); A99=(); B50=(); B99=()
for r in $(seq 1 "$ROUNDS"); do
  echo "--- round $r/$ROUNDS ---" >&2
  read -r a50 a99 < <(run_window "A(spec-on)  r$r")                        # unset = speculation on
  [[ -n "${a50:-}" ]] && { A50+=("$a50"); A99+=("$a99"); }
  read -r b50 b99 < <(run_window "B(spec-off) r$r" SLIPSTREAM_NO_SPECULATIVE=1)
  [[ -n "${b50:-}" ]] && { B50+=("$b50"); B99+=("$b99"); }
done

echo ""
echo "==== RESULT — median of per-window percentiles across $ROUNDS rounds ===="
printf "A  spec ON  : p50=%s us  p99=%s us   (%d valid windows)\n" "$(median "${A50[@]}")" "$(median "${A99[@]}")" "${#A50[@]}"
printf "B  spec OFF : p50=%s us  p99=%s us   (%d valid windows)\n" "$(median "${B50[@]}")" "$(median "${B99[@]}")" "${#B50[@]}"
echo ""
echo "Read: A's p50 below B's by MORE than run-to-run noise (~+/-20us on this feed)"
echo "  => the gate-free speculative path delivers txs earlier. If they overlap,"
echo "  speculation isn't beating completion at the median here — the ~40us wire"
echo "  byte-arrival wait dominates; the lever is faster sources, not the decoder."
echo ""
echo "Per-window p50s (eyeball for drift/outliers):"
echo "  A: ${A50[*]:-none}"
echo "  B: ${B50[*]:-none}"

# ---------------------------------------------------------------------------------------
# GATE-ISOLATION VARIANT (optional): the A/B above measures the whole speculative
# path (gate removal + zero-copy together). To isolate ONLY commit ebf11db (the
# gate removal), build two binaries and swap the two run_window lines:
#
#   git worktree add /tmp/gate    2e824ce   # gate PRESENT (ebf11db^)
#   git worktree add /tmp/nogate  ebf11db   # gate REMOVED
#   ( cd /tmp/gate   && cargo build --release --locked )
#   ( cd /tmp/nogate && cargo build --release --locked )
# then replace the two run_window calls with (speculation ON for both):
#   read -r a50 a99 < <(BIN=/tmp/nogate/target/release/solana_slipstream run_window "A(no-gate) r$r")
#   read -r b50 b99 < <(BIN=/tmp/gate/target/release/solana_slipstream   run_window "B(gate)    r$r")
# (those mid-stack binaries lack 011/010/015/018 — fine for isolating the gate,
# not for a production number.)
# ---------------------------------------------------------------------------------------

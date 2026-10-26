#!/usr/bin/env bash
#
# ab-txrace.sh — interleaved live A/B of the transaction-level race on a real
# feed. Answers two questions that are NOT the same question:
#
#   1. Did the consumer get faster?   → METRICS latency_p50 / latency_p99
#   2. Who actually won, and did the race award it correctly?
#                                     → TX_RACE first / uncontested / earlier_lost
#
#   A = the shreder tx-ready source ENABLED
#   B = the identical config with `enabled = false`
#
# Runs A/B/A/B... INTERLEAVED, not A-then-B. Feed latency drifts with slot load
# and time of day, so only matched interleaved windows are trustworthy: a single
# A-then-B run has produced false 30% "wins" that were pure load drift. Do not
# trust one pair. Same discipline as ab-speculative.sh.
#
# TWO DELIBERATE DIFFERENCES FROM ab-speculative.sh:
#
#   1. This drives the SERVER with a config file, not `bench --bind`.
#      BENCHMARKS.md ("Production hardware") notes that `bench --bind` hardcodes
#      batch_size: 32 and reports ~100us of pure pooling artifact. The
#      production latency table was taken with the server, and the tx race only
#      exists on the server path anyway — `bench` has no gRPC and no tx-ready
#      sources. Set `batch_size = 1` in your config.
#   2. The verdict is read from TWO lines, because the feature has two
#      questions (above). A p50 delta with no corresponding change in TX_RACE is
#      not evidence about the race.
#
# Preconditions:
#   1. Build the binary:  cargo build --release --locked
#      (a binary from `make remote-fetch-bin` is at BIN=./target/remote/solana_slipstream).
#   2. Shreds must be flowing to the configured bind address for the whole run.
#      If another process owns that port, free it with STOP_CMD.
#   3. Both configs must be IDENTICAL except for the one `enabled` line — same
#      binary, same account_include, same bind address, same duration. Use
#      CONFIG_A/CONFIG_B, or let the script derive B from A (default).
set -euo pipefail

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
  cat <<'EOF'

Usage: ./scripts/ab-txrace.sh [--help]

Environment:
  BIN=./target/release/solana_slipstream   binary under test
  CONFIG_A=./config.toml                   arm A: shreder enabled
  CONFIG_B=<derived from A>                arm B: same file, enabled = false
  DUR=90                                   seconds per window (>=60)
  ROUNDS=4                                 A/B pairs -> 2*ROUNDS windows
  STOP_CMD= / START_CMD=                   commands to free/restore the port,
                                           e.g. "systemctl stop my-consumer"
EOF
  exit 0
}
[[ "${1:-}" == "--help" || "${1:-}" == "-h" ]] && usage

# Override via env.
BIN="${BIN:-./target/release/solana_slipstream}"
CONFIG_A="${CONFIG_A:-./config.toml}"
CONFIG_B="${CONFIG_B:-}"
DUR="${DUR:-90}"                # seconds per window (>=60 for stable percentiles)
ROUNDS="${ROUNDS:-4}"           # A/B pairs -> 2*ROUNDS windows total
STOP_CMD="${STOP_CMD:-}"
START_CMD="${START_CMD:-}"

WORKDIR=$(mktemp -d)
cleanup() {
  [[ -n "$START_CMD" ]] && { echo "running START_CMD..." >&2; eval "$START_CMD" || true; }
  rm -rf "$WORKDIR"
}
trap cleanup EXIT INT TERM

[[ -x "$BIN" ]] || { echo "binary not found/executable: $BIN" >&2; exit 1; }
[[ -f "$CONFIG_A" ]] || { echo "config not found: $CONFIG_A" >&2; exit 1; }

# Derive arm B by flipping the single `enabled` key inside [[tx_ready_sources]].
# Everything else is byte-identical, which is the whole point: two configs
# edited by hand drift, and a drifted config is an uncontrolled variable.
if [[ -z "$CONFIG_B" ]]; then
  CONFIG_B="$WORKDIR/arm-b.toml"
  awk '
    /^\[\[tx_ready_sources\]\]/ { in_block = 1 }
    /^\[[^[]/                   { in_block = 0 }
    in_block && /^[[:space:]]*enabled[[:space:]]*=/ { print "enabled = false"; next }
    { print }
  ' "$CONFIG_A" > "$CONFIG_B"
  if ! grep -qE '^enabled = false' "$CONFIG_B"; then
    echo "REFUSING: no 'enabled' key found inside [[tx_ready_sources]] in $CONFIG_A." >&2
    echo "  Add an explicit 'enabled = true' line, or pass CONFIG_B= yourself." >&2
    exit 1
  fi
fi

# One window. Prints "p50 p99 n" on stdout; the raw log path on fd 3.
run_window() {
  local label="$1" config="$2" log="$WORKDIR/${label// /_}.log"

  timeout $((DUR + 30)) "$BIN" --config "$config" > "$log" 2>&1 &
  local pid=$!
  sleep "$DUR"
  kill -INT "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true

  # The server prints one METRICS line per metrics_interval, each covering only
  # that interval. `tail -1` would therefore score the sliver between the last
  # tick and SIGINT as if it were the whole window — so take the median of the
  # per-interval percentiles instead, which is also what the outer loop does
  # across windows.
  #
  # Intervals with samples=0 are dropped rather than scored: they print
  # latency_p50=0 and would pull the median toward whichever arm briefly lost
  # its feed.
  local metrics pairs p50s p99s p50 p99 txs
  metrics=$(grep 'METRICS |' "$log" || true)
  if [[ -z "$metrics" ]]; then
    echo "  $label: FAILED (no METRICS line — is the feed reaching the bind addr?)" >&2
    echo ""
    return
  fi

  mapfile -t pairs < <(printf '%s\n' "$metrics" | awk '
    {
      p50 = ""; p99 = ""; ns = 0
      if (match($0, /latency_p50=[0-9]+/)) p50 = substr($0, RSTART + 12, RLENGTH - 12)
      if (match($0, / p99=[0-9]+/))        p99 = substr($0, RSTART + 5,  RLENGTH - 5)
      if (match($0, /samples=[0-9]+/))     ns  = substr($0, RSTART + 8,  RLENGTH - 8) + 0
      if (ns > 0 && p50 != "") print p50, p99
    }')

  if [[ ${#pairs[@]} -eq 0 ]]; then
    echo "  $label: 0 latency samples across the whole window — discarded" >&2
    echo ""
    return
  fi

  p50s=(); p99s=()
  for pair in "${pairs[@]}"; do
    p50s+=("${pair% *}")
    p99s+=("${pair#* }")
  done
  p50=$(median "${p50s[@]}")
  p99=$(median "${p99s[@]}")
  txs=$(printf '%s\n' "$metrics" | tail -1 | grep -o 'txs_sent=[0-9]*' | cut -d= -f2)

  echo "  $label  p50=${p50}us  p99=${p99}us  txs=${txs:-?}  intervals=${#pairs[@]}" >&2
  grep 'TX_RACE |' "$log" | tail -1 | sed 's/^/      /' >&2 || true
  echo "$p50 $p99"
}

median() {
  [[ $# -eq 0 ]] && { echo "NA"; return; }
  printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END{ if(NR%2){print a[(NR+1)/2]} else {print int((a[NR/2]+a[NR/2+1])/2)} }'
}

[[ -n "$STOP_CMD" ]] && { echo "running STOP_CMD to free the port..." >&2; eval "$STOP_CMD"; sleep 2; }

echo "Interleaved A/B: A=shreder ON, B=shreder OFF; ${DUR}s x ${ROUNDS} pairs" >&2
echo "  A: $CONFIG_A" >&2
echo "  B: $CONFIG_B" >&2
A50=(); A99=(); B50=(); B99=()
for r in $(seq 1 "$ROUNDS"); do
  echo "--- round $r/$ROUNDS ---" >&2
  read -r a50 a99 < <(run_window "A(shreder-on)  r$r" "$CONFIG_A")
  [[ -n "${a50:-}" ]] && { A50+=("$a50"); A99+=("$a99"); }
  read -r b50 b99 < <(run_window "B(shreder-off) r$r" "$CONFIG_B")
  [[ -n "${b50:-}" ]] && { B50+=("$b50"); B99+=("$b99"); }
done

echo ""
echo "==== RESULT — median of per-window percentiles across $ROUNDS rounds ===="
printf "A  shreder ON  : p50=%s us  p99=%s us   (%d valid windows)\n" "$(median "${A50[@]}")" "$(median "${A99[@]}")" "${#A50[@]}"
printf "B  shreder OFF : p50=%s us  p99=%s us   (%d valid windows)\n" "$(median "${B50[@]}")" "$(median "${B99[@]}")" "${#B50[@]}"
echo ""
cat <<'EOF'
Pre-registered decision rule:

A's p50 below B's by MORE than run-to-run noise (measure yours; it was
~+/-20us on one live feed) => the shreder is winning real races. If they overlap, it is not beating the shred
path at the median here, whatever `first` says.

Cross-check REQUIRED before believing either arm:
  - TX_RACE malformed_sigs, rejected_slots and capacity_evictions must all be 0.
  - src1 earlier_lost near zero, or the race is awarding delivery to the
    source that was later on the wire and the p50 delta is an artifact.
  - src1 first - uncontested > 0, or the shreder never actually competed.
  - cross_slot_repeats should be 0. Non-zero means arm A and arm B are not the
    same pipeline (the race suppresses re-inclusions arm B delivers twice), so
    the comparison has an uncontrolled variable in it.

See docs/tx-race-measurement.md for what each counter does and does not prove.
EOF
echo ""
echo "Per-window p50s (eyeball for drift/outliers):"
echo "  A: ${A50[*]:-none}"
echo "  B: ${B50[*]:-none}"
echo ""
echo "Full logs (deleted on exit — copy now if you need them): $WORKDIR"

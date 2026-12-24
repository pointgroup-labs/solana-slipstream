#!/usr/bin/env bash
# Slipstream against public shred decoders, raw shreds -> transactions. See README.md.
#   ROUNDS=5 PASSES=3 PIN="taskset -c 3" ./run.sh
set -euo pipefail
cd "$(dirname "$0")"

ROUNDS=${ROUNDS:-5}
PASSES=${PASSES:-3}
PIN=${PIN:-}
RELEASE=https://github.com/pointgroup-labs/solana-slipstream/releases/download/bench-data-1
WORK=$PWD/.work
DATA=$WORK/data
RESULTS=$WORK/results
mkdir -p "$DATA" "$WORK/rivals"

# By commit, not branch: Jito's fork no longer has the branch its proxy names.
rival() {
    local dir=$WORK/rivals/$1
    if [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" != "$3" ] || [ ! -d "$dir/.git" ]; then
        rm -rf "$dir"
        git init -q "$dir"
        git -C "$dir" fetch -q --depth 1 "https://github.com/$2.git" "$3"
        git -C "$dir" checkout -q FETCH_HEAD
    fi
}
rival shredstream-proxy    jito-labs/shredstream-proxy         b96e369f3165600c02182e3d8e1d01b6aada9fdb
rival jito-solana          jito-foundation/jito-solana         cafa3ba4d4c6c3702d13545d9b434861ebc06036
rival shredstream-sdk-rust shredstream/shredstream-sdk-rust    b0209f35d125e00b882c324b5481a0515e82121c
rival sol-shred-sdk        0xfnzero/sol-shred-sdk              60a1f7aa1ebb7a27e015086c3d2f79a125286fcd

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
while read -r _ file; do
    [ -f "$DATA/$file" ] || curl -fsSL --retry 3 -o "$DATA/$file" "$RELEASE/$file"
done < data.sha256
(cd "$DATA" && sha256 -c ../../data.sha256)

export CARGO_TARGET_DIR=$WORK/target
# RocksDB does not build for x86-64-v3 without the first; the release Jito's fork pins does not
# build with GCC 13+ without the second.
export CXXFLAGS="${CXXFLAGS:-} -DNO_PCLMUL -include cstdint"
for crate in slipstream jito shredstream-sdk sol-shred-sdk; do
    # Not named Cargo.lock in git: scanners would report the rivals' old dependencies as ours.
    cp "locks/$crate.lock" "$crate/Cargo.lock"
    (cd "$crate" && cargo build --release --locked)
done

rm -rf "$RESULTS"
mkdir -p "$RESULTS"
bench() { # scenario label binary dataset batch [flags]
    local out=$RESULTS/$1.$2
    # shellcheck disable=SC2086 # PIN is a command prefix
    $PIN "$CARGO_TARGET_DIR/release/compare-$3" "$DATA/$4.shreds" "$5" "$PASSES" \
        "$out.emitted" "${@:6}" 2>/dev/null >> "$out.jsonl"
}
# Decoders alternate inside a round, so drift in the machine's load reaches all of them.
for round in $(seq "$ROUNDS"); do
    echo "round $round/$ROUNDS" >&2
    # shellcheck disable=SC2086 # flags may be empty
    for spec in "turbine june" "complete june --complete-slots" "current october"; do
        read -r scenario dataset flags <<< "$spec"
        for decoder in slipstream jito shredstream-sdk sol-shred-sdk; do
            bench "$scenario" "$decoder" "$decoder" "$dataset" 1 $flags
        done
        for decoder in slipstream jito; do
            bench "$scenario" "$decoder-batch-64" "$decoder" "$dataset" 64 $flags
        done
        [ "$scenario" = complete ] || bench "$scenario" slipstream-merkle slipstream "$dataset" 1 --merkle
    done
done

python3 report.py "$RESULTS" "$DATA" | tee "$WORK/report.md"

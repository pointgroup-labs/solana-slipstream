# =============================================================================
# solana-slipstream — build infrastructure
#
# Everything that compiles runs ON THE BUILD SERVER. The local machine is a
# source editor and an rsync client, nothing more.
#
#   make remote-bootstrap                   # one-off: install the build deps
#   make remote-check                       # the full CI gate: fmt, clippy, test
#   make remote-build                       # release binary
#   make remote-fetch-bin                   # pull that binary back to ./target/remote/
#
#   make <target> SERVER=root@host          # override the build host
#   make <target> DRY=1                     # simulate: probe for real, change nothing
#
# WHY REMOTE AT ALL. The workspace needs three system libraries that this
# laptop does not have and that the deploy box does: libpcap (the `pcap` crate,
# a server dependency and a decoder dev-dependency), libclang (bindgen ←
# librocksdb-sys ← solana-ledger ← slipstream-bench) and OpenSSL headers. A
# local `cargo clippy --workspace --all-targets` fails in openssl-sys's build
# script before it reaches a single line of this repo's code. It also replaces
# the `cross build` + `scp` dance in local.md: same box, same glibc, no Docker.
#
# WHAT IS DELIBERATELY *NOT* COPIED FROM atomic-arbitrage'S Makefile.
# That repo's deploy exports `RUSTFLAGS='-C target-cpu=native'`. Doing the same
# here would be a silent regression: `.cargo/config.toml` in this repo pins
# `-C target-cpu=x86-64-v3` and documents why — bit-identical artifacts across
# build hosts and no SIGILL on an older deploy target. `RUSTFLAGS` in the
# environment REPLACES the `.cargo/config.toml` rustflags rather than adding to
# them, so setting it would drop that pin without a word. No target here sets
# `RUSTFLAGS`; the tuning travels with the synced tree.
# =============================================================================

SHELL := /bin/bash

# Build host. `SERVER=` is the ergonomic override, mirroring atomic-arbitrage.
SLIP_SERVER ?= $(if $(SERVER),$(SERVER),root@64.130.40.54)

# Source tree ON THE SERVER. MUST be non-empty and MUST NOT be a system path:
# `remote-sync` rsyncs to it with `--delete`.
#
# Deliberately NOT `/root/slip-src` — that directory already exists on the box,
# holds a half-copied Jul-28 tree complete with macOS `._Cargo.toml` resource
# forks, and is not ours to delete.
SLIP_SRC_DIR ?= /root/slipstream-src

# LOCAL source root the sync reads FROM. Default `./` — the working tree.
#
# The working tree is not the commit you think you are building. This rsync
# carries uncommitted files. To build exactly HEAD:
#
#   rm -rf /tmp/slip-head && mkdir -p /tmp/slip-head
#   git archive HEAD | tar -x -C /tmp/slip-head
#   make remote-build SLIP_LOCAL_SRC=/tmp/slip-head/
#
# `git archive` rather than a clean checkout because it cannot touch the
# working tree.
SLIP_LOCAL_SRC ?= ./

BIN_NAME := solana_slipstream

# Workspace members, from Cargo.toml's `members`. Used by the post-sync touch
# (see `remote-sync`) — if a member is added there and not here, that crate
# silently keeps its stale mtime and cargo may skip rebuilding it.
WORKSPACE_DIRS := proto decoder ingest reed-solomon server bench

# `DRY=1` — simulate. The rsync runs as `--dry-run`; every ssh that would
# change something is printed instead of executed. Read-only probes still run
# for real, so the output reflects the actual server.
DRY_RSYNC := $(if $(filter 1,$(DRY)),--dry-run,)
DRY_RUN   := $(if $(filter 1,$(DRY)),echo "  [DRY] would run:",)

# Extra C++ flags for the remote build. `-mpclmul` is REQUIRED, not tuning.
#
# `librocksdb-sys 0.17.3+10.4.2` (rocksdb 0.24 ← solana-ledger 4.0 ←
# slipstream-bench's dev-dependencies) compiles `rocksdb/util/crc32c.cc` with
# `-msse4.2 -mavx2 -mbmi -mlzcnt` but NOT `-mpclmul`, while that file calls
# `_mm_clmulepi64_si128` in `crc32c_3way`. GCC 13 — the default on Ubuntu 24.04,
# on this build box and on the local machine alike — rejects the intrinsic:
#
#   wmmintrin.h:118: error: '__builtin_ia32_pclmulqdq128' needs isa option
#                           -mpclmul -msse2
#
# So `cargo clippy/test --workspace --all-targets` cannot finish without it.
# Reproduced on BOTH machines, so this is the dependency's defect and not a
# local environment problem. cc-rs APPENDS `CXXFLAGS` to its own flag list,
# which is exactly the missing-flag repair needed. PCLMUL is part of the
# x86-64-v2 baseline and `.cargo/config.toml` already targets v3, so nothing is
# widened by enabling it.
#
# **Deliberately here and not in `.cargo/config.toml`.** Cargo's `[env]` table
# is not target-scoped, and that file's own comment keeps macOS aarch64 dev
# builds untouched — where `-mpclmul` is not a valid clang flag at all and
# would turn one broken target into two. Every target in this Makefile runs on
# x86_64 Linux, so scoping the repair to them is exact.
REMOTE_CXXFLAGS ?= -mpclmul

# Every remote cargo call shares this prelude. `. /root/.cargo/env` because a
# non-interactive ssh does not read .bashrc, so `cargo` is not on PATH without
# it. `set -euo pipefail` so a failing step fails the make target rather than
# being swallowed by the `&&` chain's last command.
define remote_cargo
	$(DRY_RUN) ssh $(SLIP_SERVER) "set -euo pipefail; \
	  . /root/.cargo/env 2>/dev/null || true; \
	  export CXXFLAGS=$(REMOTE_CXXFLAGS); \
	  cd $(SLIP_SRC_DIR) && $(1)"
endef

.DEFAULT_GOAL := help

.PHONY: help fmt remote-bootstrap remote-sync remote-check remote-clippy \
        remote-test remote-build remote-audit remote-bench remote-fetch-bin \
        remote-shell remote-clean remote-info

## Show this help.
##
## Only the FIRST line of each `##` block is listed — the rest is the rationale
## and belongs in the file, not in a terminal summary.
help:
	@echo "solana-slipstream — builds run on $(SLIP_SERVER)"
	@echo
	@awk '\
	  /^## / { if (doc == "") doc = substr($$0, 4); next } \
	  /^##$$/ { next } \
	  /^[a-zA-Z][a-zA-Z0-9_-]*:/ { \
	    if (doc != "") { split($$0, p, ":"); printf "  %-18s %s\n", p[1], doc; doc = "" } \
	    next } \
	  { doc = "" }' $(MAKEFILE_LIST)
	@echo
	@echo "  Vars: SERVER=user@host  SLIP_SRC_DIR=$(SLIP_SRC_DIR)  DRY=1"

# -----------------------------------------------------------------------------
# Local
# -----------------------------------------------------------------------------

## Format the workspace locally (rustfmt needs no system libraries).
fmt:
	cargo fmt --all

# -----------------------------------------------------------------------------
# Remote
# -----------------------------------------------------------------------------

## One-off: install the system build dependencies on the server.
##
## Idempotent — apt is a no-op when the packages are already present, and
## cargo-audit is only installed when missing. Safe to re-run.
##
## The rust toolchain itself is NOT installed here: the box already carries
## 1.97.1, exactly what rust-toolchain.toml pins, and silently rustup-ing a
## shared build box out from under other projects is not this target's call.
## It checks the version and says so instead.
remote-bootstrap:
	@echo ">>> Installing build dependencies on $(SLIP_SERVER)..."
	@# libpcap-dev  → the `pcap` crate (server dependency, decoder dev-dependency)
	@# libclang-dev → bindgen ← librocksdb-sys ← solana-ledger ← slipstream-bench
	@# The other four are already present on this box; listed so a fresh host
	@# needs no second command. Mirrors .github/workflows/ci.yml's apt line.
	$(DRY_RUN) ssh $(SLIP_SERVER) "set -euo pipefail; \
	  export DEBIAN_FRONTEND=noninteractive; \
	  apt-get update -qq && \
	  apt-get install -y -qq libpcap-dev libclang-dev protobuf-compiler \
	                         pkg-config build-essential cmake"
	@echo ">>> Toolchain check (rust-toolchain.toml pins $$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)):"
	@ssh $(SLIP_SERVER) '. /root/.cargo/env 2>/dev/null || true; rustc --version; cargo --version' || true
	@echo ">>> cargo-audit:"
	$(DRY_RUN) ssh $(SLIP_SERVER) "set -euo pipefail; \
	  . /root/.cargo/env 2>/dev/null || true; \
	  command -v cargo-audit >/dev/null && cargo audit --version \
	    || cargo install cargo-audit --locked"
	@echo ">>> Bootstrap done."

## Sync the working tree to the server (rsync --delete) and fix cargo freshness.
remote-sync:
	@# `rsync --delete` to an empty or system path would wipe the server. Fail
	@# closed rather than trust the variable.
	@case "$(SLIP_SRC_DIR)" in \
	  ""|"/"|"/root"|"/etc"|"/usr"|"/var"|"/home"|"/boot") \
	    echo "REFUSING: SLIP_SRC_DIR='$(SLIP_SRC_DIR)' is unsafe for rsync --delete"; exit 1;; \
	esac
	@# The source side needs its own guard, and a different one. An empty
	@# SLIP_LOCAL_SRC makes rsync read the current directory anyway, so an
	@# override would silently fall back to the tree it exists to avoid. A
	@# missing trailing slash is the other trap: `rsync src dst/` copies the
	@# DIRECTORY into dst instead of its contents, landing the tree one level
	@# too deep while `--delete` removes everything already there.
	@case "$(SLIP_LOCAL_SRC)" in \
	  "") echo "REFUSING: SLIP_LOCAL_SRC is empty"; exit 1;; \
	  */) ;; \
	  *) echo "REFUSING: SLIP_LOCAL_SRC='$(SLIP_LOCAL_SRC)' must end in '/'"; exit 1;; \
	esac
	@test -f "$(SLIP_LOCAL_SRC)Cargo.toml" || { \
	  echo "REFUSING: no Cargo.toml under SLIP_LOCAL_SRC='$(SLIP_LOCAL_SRC)'"; exit 1; }
	@echo ">>> Syncing $(SLIP_LOCAL_SRC) -> $(SLIP_SERVER):$(SLIP_SRC_DIR)..."
	@# `--exclude target` keeps the server's build cache: --delete does not
	@# touch excluded paths, so a rebuild reuses ~1.3 GB of compiled deps.
	@#
	@# The three operator configs are excluded because building never reads
	@# them and two of them carry live auth tokens (`x_token`). They are also
	@# in .gitignore; this is the second lock on the same door. To place one on
	@# the server deliberately, scp it by name.
	rsync -az --delete $(DRY_RSYNC) \
	      --exclude target --exclude .git --exclude .claude \
	      --exclude '/tx-race.toml' --exclude '/jito-standalone.toml' \
	      --exclude '/Cross.toml' --exclude '/.env' \
	      $(SLIP_LOCAL_SRC) $(SLIP_SERVER):$(SLIP_SRC_DIR)/
	@# `rsync -a` preserves source mtimes and cargo decides freshness by mtime.
	@# A file edited BEFORE the server's last build therefore arrives OLDER
	@# than the artifact built from the previous version, and cargo skips
	@# recompiling that crate — while crates whose sources happen to be newer
	@# do rebuild, against stale metadata. A failed build is the lucky outcome;
	@# the same trap silently ships a binary missing the change.
	@#
	@# Touching the workspace sources makes freshness depend on what was
	@# synced, not on clock skew. Only workspace crates are touched; the
	@# cached third-party dependencies are left alone.
	$(DRY_RUN) ssh $(SLIP_SERVER) "find $(addprefix $(SLIP_SRC_DIR)/,$(WORKSPACE_DIRS)) \
	  $(SLIP_SRC_DIR)/Cargo.toml $(SLIP_SRC_DIR)/Cargo.lock -type f -exec touch {} +"

## The full CI gate on the server: fmt --check, clippy -D warnings, test.
##
## Same four commands as .github/workflows/ci.yml, minus audit (own target,
## it is slow and network-bound), PLUS an `afxdp` pass over `ingest`.
##
## `afxdp` is `default = []`, so a plain `--workspace` build never compiles
## `ingest/src/afxdp.rs` at all — a change to a shared signature can land green
## and still break every consumer that turns the feature on. That is not
## hypothetical: it happened once, silently.
##
## Scoped to `-p solana-slipstream-ingest` on purpose. `-p solana-slipstream
## --features afxdp` does NOT build, and has not since before this branch:
## `main.rs` calls `AfXdpReceiver::new` with six positional arguments against a
## signature that takes an `AfXdpConfig`. Pre-existing and out of scope here —
## widen this line to the workspace once that is fixed.
## Run this before every commit.
remote-check: remote-sync
	@echo ">>> cargo fmt --all --check"
	$(call remote_cargo,cargo fmt --all --check)
	@echo ">>> cargo clippy --workspace --all-targets --locked -- -D warnings"
	$(call remote_cargo,cargo clippy --workspace --all-targets --locked -- -D warnings)
	@echo ">>> cargo test --workspace --locked"
	$(call remote_cargo,cargo test --workspace --locked)
	@echo ">>> cargo clippy -p solana-slipstream-ingest --features afxdp"
	$(call remote_cargo,cargo clippy -p solana-slipstream-ingest --features afxdp --all-targets --locked -- -D warnings)
	@echo ">>> Gate green on $(SLIP_SERVER)."

## Clippy only (fastest signal while iterating).
remote-clippy: remote-sync
	$(call remote_cargo,cargo clippy --workspace --all-targets --locked -- -D warnings)

## Tests only. `ARGS=` is appended, e.g. ARGS='-p solana-slipstream-ingest race_core'.
remote-test: remote-sync
	$(call remote_cargo,cargo test --workspace --locked $(ARGS))

## Release build of the server binary (fat LTO, x86-64-v3 from .cargo/config.toml).
remote-build: remote-sync
	@echo ">>> Building release on $(SLIP_SERVER)..."
	$(call remote_cargo,cargo build --release --locked --bin $(BIN_NAME))
	@ssh $(SLIP_SERVER) "ls -la $(SLIP_SRC_DIR)/target/release/$(BIN_NAME)" || true

## `cargo audit` on the server.
remote-audit: remote-sync
	$(call remote_cargo,cargo audit)

## Criterion benchmarks. `ARGS=` is appended, e.g. ARGS='--bench race -- --quick'.
##
## Numbers from this box are NOT comparable to BENCHMARKS.md's table unless the
## environment block there names this host — record the hardware with any
## result you keep.
remote-bench: remote-sync
	$(call remote_cargo,cargo bench -p slipstream-bench $(ARGS))

## Copy the release binary back to ./target/remote/.
remote-fetch-bin:
	@mkdir -p target/remote
	scp -O $(SLIP_SERVER):$(SLIP_SRC_DIR)/target/release/$(BIN_NAME) target/remote/$(BIN_NAME)
	@ls -la target/remote/$(BIN_NAME)

## What the server currently holds: toolchain, deps, last build.
remote-info:
	@ssh $(SLIP_SERVER) 'set -e; \
	  . /root/.cargo/env 2>/dev/null || true; \
	  echo "host:    $$(hostname) $$(. /etc/os-release && echo $$PRETTY_NAME)"; \
	  echo "cpus:    $$(nproc)"; \
	  echo "rustc:   $$(rustc --version 2>/dev/null || echo MISSING)"; \
	  echo "src:     $(SLIP_SRC_DIR)"; \
	  echo "cache:   $$(du -sh $(SLIP_SRC_DIR)/target 2>/dev/null | cut -f1 || echo none)"; \
	  echo "binary:  $$(ls -la $(SLIP_SRC_DIR)/target/release/$(BIN_NAME) 2>/dev/null || echo none)"'

## Interactive shell in the remote source tree.
remote-shell:
	@ssh -t $(SLIP_SERVER) "cd $(SLIP_SRC_DIR) && exec bash -l"

## Drop the server's build cache. Costs a full cold rebuild — ask first.
remote-clean:
	@echo "This deletes $(SLIP_SRC_DIR)/target on $(SLIP_SERVER) (full rebuild next time)."
	@read -p "Type 'yes' to continue: " a && [ "$$a" = "yes" ] || { echo "aborted"; exit 1; }
	ssh $(SLIP_SERVER) "rm -rf $(SLIP_SRC_DIR)/target"

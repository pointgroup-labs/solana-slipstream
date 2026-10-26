# Developer targets. The local ones run exactly what .github/workflows/ci.yml runs.
#
#   make check                               # every CI gate: fmt, clippy, test, audit, deny
#   make build                               # release binary: target/release/solana_slipstream
#
# remote-* run the same commands on a Linux host over ssh + rsync, e.g. from macOS:
#
#   make remote-bootstrap SERVER=user@host   # one-off: system packages (Debian/Ubuntu, sudo)
#   make remote-check     SERVER=user@host
#   make remote-build     SERVER=user@host && make remote-fetch-bin SERVER=user@host
#   make remote-check     SERVER=user@host DRY=1   # simulate: probes run, nothing changes
#
# No target sets RUSTFLAGS: an env RUSTFLAGS replaces the rustflags in .cargo/config.toml
# instead of adding to them, which would silently drop the x86-64-v3 pin.

SHELL := /bin/bash

SERVER ?=

# Relative to the remote user's home. remote-sync rsyncs into it with --delete.
REMOTE_DIR ?= slipstream-src

# The working tree, uncommitted files included. To build exactly HEAD instead:
#
#   rm -rf /tmp/slip-head && mkdir -p /tmp/slip-head
#   git archive HEAD | tar -x -C /tmp/slip-head
#   make remote-build SERVER=user@host LOCAL_SRC=/tmp/slip-head/
#
# `git archive` rather than a clean checkout because it cannot touch the working tree.
LOCAL_SRC ?= ./

BIN_NAME := solana_slipstream
TOOLCHAIN := $(shell sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)

# Must match `members` in Cargo.toml: remote-sync touches these so cargo rebuilds what
# changed. A member missing here keeps its stale mtime and may not be rebuilt.
WORKSPACE_DIRS := proto decoder ingest reed-solomon server bench

# librocksdb-sys (bench dev-dependency via solana-ledger) uses PCLMUL without -mpclmul and
# fails on x86-64-v3; NO_PCLMUL is RocksDB's own opt-out, as in ci.yml. Harmless elsewhere.
NO_PCLMUL := CXXFLAGS=-DNO_PCLMUL

FMT_CHECK := cargo fmt --all --check
CLIPPY    := $(NO_PCLMUL) cargo clippy --workspace --all-targets --locked -- -D warnings
TEST      := cargo test --workspace --locked
AUDIT     := cargo audit
DENY      := cargo deny check licenses sources
BUILD     := cargo build --release --locked
BENCH     := $(NO_PCLMUL) cargo bench -p slipstream-bench

REMOTE_GOALS := $(filter remote-%,$(MAKECMDGOALS))
ifneq ($(REMOTE_GOALS),)
ifeq ($(strip $(SERVER)),)
$(error SERVER is not set. Usage: make $(firstword $(REMOTE_GOALS)) SERVER=user@host)
endif
ifneq ($(words $(REMOTE_DIR)),1)
$(error REMOTE_DIR must be one path without spaces, got '$(REMOTE_DIR)')
endif
UNSAFE_REMOTE_DIRS := . ./ ~ ~/ / /root /etc /usr /var /home /boot /opt /srv /tmp
ifneq ($(filter $(UNSAFE_REMOTE_DIRS),$(REMOTE_DIR))$(findstring ..,$(REMOTE_DIR)),)
$(error REMOTE_DIR='$(REMOTE_DIR)' is unsafe for rsync --delete and rm -rf)
endif
endif

DRY_RSYNC := $(if $(filter 1,$(DRY)),--dry-run,)
DRY_RUN   := $(if $(filter 1,$(DRY)),echo "  [DRY] would run:",)

# A non-interactive ssh does not read .bashrc, so cargo is not on PATH without
# ~/.cargo/env. `pipefail` so a failing step fails the target.
define remote_cargo
	$(DRY_RUN) ssh $(SERVER) "set -euo pipefail; \
	  . ~/.cargo/env 2>/dev/null || true; \
	  cd $(REMOTE_DIR) && $(1)"
endef

.DEFAULT_GOAL := help

.PHONY: help fmt check clippy test audit deny build bench \
        remote-bootstrap remote-sync remote-check remote-clippy remote-test \
        remote-audit remote-build remote-bench remote-fetch-bin remote-info \
        remote-shell remote-clean

## Show this help.
##
## Lists the first line of each `##` block; the rest stays in the file.
help:
	@echo "Targets:"
	@awk '\
	  /^## / { if (doc == "") doc = substr($$0, 4); next } \
	  /^##$$/ { next } \
	  /^[a-zA-Z][a-zA-Z0-9_-]*:/ { \
	    if (doc != "") { split($$0, p, ":"); printf "  %-18s %s\n", p[1], doc; doc = "" } \
	    next } \
	  { doc = "" }' $(MAKEFILE_LIST)
	@echo
	@echo "Vars: SERVER=user@host (required by remote-*)  REMOTE_DIR=$(REMOTE_DIR)"
	@echo "      LOCAL_SRC=$(LOCAL_SRC)  ARGS=<appended to test/bench>  DRY=1"

## Format the workspace in place.
fmt:
	cargo fmt --all

## Every CI gate, in CI's order: fmt --check, clippy, test, audit, deny.
check:
	$(FMT_CHECK)
	$(CLIPPY)
	$(TEST)
	$(AUDIT)
	$(DENY)

## Clippy with warnings denied, all targets.
clippy:
	$(CLIPPY)

## Tests. `ARGS=` is appended, e.g. ARGS=race_core.
test:
	$(TEST) $(ARGS)

## cargo audit (ignores in .cargo/audit.toml).
audit:
	$(AUDIT)

## cargo deny: licenses and sources (deny.toml).
deny:
	$(DENY)

## Release build (fat LTO; x86-64-v3 on x86_64 Linux via .cargo/config.toml).
build:
	$(BUILD)

## Criterion benchmarks. `ARGS=` is appended, e.g. ARGS='--bench race -- --quick'.
bench:
	$(BENCH) $(ARGS)

## One-off: install build dependencies on SERVER (Debian/Ubuntu, uses sudo).
##
## Needs rustup on SERVER already (https://rustup.rs). Adds the toolchain pinned in
## rust-toolchain.toml without changing the remote default, then cargo-audit and cargo-deny.
remote-bootstrap:
	@echo ">>> Installing build dependencies on $(SERVER)..."
	@# protobuf-compiler: proto/build.rs. libpcap-dev: the `pcap` crate.
	@# libclang-dev, libssl-dev, pkg-config: bench dev-dependencies (bindgen, openssl-sys).
	$(DRY_RUN) ssh -t $(SERVER) "set -euo pipefail; \
	  sudo apt-get update -qq && \
	  sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
	    protobuf-compiler libpcap-dev libclang-dev libssl-dev pkg-config build-essential rsync"
	@echo ">>> Rust $(TOOLCHAIN), cargo-audit, cargo-deny:"
	$(DRY_RUN) ssh $(SERVER) "set -euo pipefail; \
	  . ~/.cargo/env 2>/dev/null || true; \
	  rustup toolchain install $(TOOLCHAIN) --profile minimal --component rustfmt,clippy; \
	  command -v cargo-audit >/dev/null || cargo install cargo-audit --locked; \
	  command -v cargo-deny >/dev/null || cargo install cargo-deny --locked"
	@echo ">>> Bootstrap done."

## Sync LOCAL_SRC to SERVER:REMOTE_DIR (rsync --delete, honours .gitignore).
remote-sync:
	@# --delete into a directory that is not ours would wipe it. Fail closed.
	@ssh $(SERVER) 'test ! -e $(REMOTE_DIR) || test -f $(REMOTE_DIR)/Cargo.toml' || { \
	  echo "REFUSING: $(SERVER):$(REMOTE_DIR) exists and holds no Cargo.toml"; exit 1; }
	@# An empty LOCAL_SRC makes rsync read the current directory anyway. Without the
	@# trailing slash rsync copies the directory itself one level too deep, while
	@# --delete removes everything already there.
	@case "$(LOCAL_SRC)" in \
	  "") echo "REFUSING: LOCAL_SRC is empty"; exit 1;; \
	  */) ;; \
	  *) echo "REFUSING: LOCAL_SRC='$(LOCAL_SRC)' must end in '/'"; exit 1;; \
	esac
	@test -f "$(LOCAL_SRC)Cargo.toml" || { \
	  echo "REFUSING: no Cargo.toml under LOCAL_SRC='$(LOCAL_SRC)'"; exit 1; }
	@echo ">>> Syncing $(LOCAL_SRC) -> $(SERVER):$(REMOTE_DIR)..."
	@# Excluded paths survive --delete, so the remote target/ build cache is reused.
	@# The .gitignore filter keeps ignored files (operator configs, .env, captures) local.
	rsync -az --delete $(DRY_RSYNC) \
	      --exclude target --exclude .git --filter=':- .gitignore' \
	      $(LOCAL_SRC) $(SERVER):$(REMOTE_DIR)/
	@# `rsync -a` keeps source mtimes and cargo decides freshness by mtime, so a file
	@# edited before the remote's last build arrives older than its artifact and is
	@# skipped. Touching the workspace sources makes freshness follow the sync.
	$(DRY_RUN) ssh $(SERVER) "find $(addprefix $(REMOTE_DIR)/,$(WORKSPACE_DIRS)) \
	  $(REMOTE_DIR)/Cargo.toml $(REMOTE_DIR)/Cargo.lock -type f -exec touch {} +"

## `check` on SERVER.
remote-check: remote-sync
	$(call remote_cargo,$(FMT_CHECK))
	$(call remote_cargo,$(CLIPPY))
	$(call remote_cargo,$(TEST))
	$(call remote_cargo,$(AUDIT))
	$(call remote_cargo,$(DENY))

## `clippy` on SERVER.
remote-clippy: remote-sync
	$(call remote_cargo,$(CLIPPY))

## `test` on SERVER. `ARGS=` is appended.
remote-test: remote-sync
	$(call remote_cargo,$(TEST) $(ARGS))

## `audit` on SERVER.
remote-audit: remote-sync
	$(call remote_cargo,$(AUDIT))

## `build` on SERVER.
remote-build: remote-sync
	$(call remote_cargo,$(BUILD))
	@ssh $(SERVER) "ls -la $(REMOTE_DIR)/target/release/$(BIN_NAME)" || true

## `bench` on SERVER. `ARGS=` is appended.
##
## Record the hardware with any number you keep.
remote-bench: remote-sync
	$(call remote_cargo,$(BENCH) $(ARGS))

## Copy SERVER's release binary to ./target/remote/.
remote-fetch-bin:
	@mkdir -p target/remote
	scp -O $(SERVER):$(REMOTE_DIR)/target/release/$(BIN_NAME) target/remote/$(BIN_NAME)
	@ls -la target/remote/$(BIN_NAME)

## What SERVER holds: OS, cores, toolchain, build cache, last binary.
remote-info:
	@ssh $(SERVER) 'set -e; \
	  . ~/.cargo/env 2>/dev/null || true; \
	  echo "host:    $$(hostname) $$(. /etc/os-release && echo $$PRETTY_NAME)"; \
	  echo "cpus:    $$(nproc)"; \
	  echo "rustc:   $$(rustc --version 2>/dev/null || echo MISSING)"; \
	  echo "src:     $(REMOTE_DIR)"; \
	  echo "cache:   $$(du -sh $(REMOTE_DIR)/target 2>/dev/null | cut -f1 || echo none)"; \
	  echo "binary:  $$(ls -la $(REMOTE_DIR)/target/release/$(BIN_NAME) 2>/dev/null || echo none)"'

## Interactive shell in the remote source tree.
remote-shell:
	@ssh -t $(SERVER) "cd $(REMOTE_DIR) && exec bash -l"

## Delete SERVER's build cache (REMOTE_DIR/target). The next build is a cold one.
remote-clean:
	@echo "This deletes $(REMOTE_DIR)/target on $(SERVER) (full rebuild next time)."
	@read -p "Type 'yes' to continue: " a && [ "$$a" = "yes" ] || { echo "aborted"; exit 1; }
	ssh $(SERVER) "rm -rf $(REMOTE_DIR)/target"

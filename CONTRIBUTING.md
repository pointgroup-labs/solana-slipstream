# Contributing

Thanks for helping. Bug reports, measurements, and pull requests are all welcome.
Security issues go through [SECURITY.md](SECURITY.md), not public issues.

## Build environment

The toolchain is pinned in `rust-toolchain.toml`; `rustup` installs it on first use.

| Needed for | Ubuntu / Debian | macOS (Homebrew) |
|---|---|---|
| Building any crate | `protobuf-compiler libpcap-dev` | `protobuf` (libpcap ships with the SDK) |
| `--all-targets` (clippy, the bench crate) | `+ libclang-dev libssl-dev pkg-config` | `+ llvm openssl@3 pkg-config` |

```bash
sudo apt-get install -y protobuf-compiler libpcap-dev libclang-dev libssl-dev pkg-config
```

The extra `--all-targets` libraries come from `solana-ledger`, a dev-dependency of the
`slipstream-bench` crate used for the head-to-head benchmark. On x86_64 Linux, clippy over
all targets also needs `CXXFLAGS=-DNO_PCLMUL` (see `.github/workflows/ci.yml` for why).

Linux-only paths (`SO_BINDTODEVICE`, core pinning, `SCHED_FIFO`, AF_XDP) compile only on
Linux; CI runs on `ubuntu-latest`.

## Before you open a pull request

CI runs five gates; `make check` runs all of them in the same order:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo audit                            # policy in .cargo/audit.toml
cargo deny check licenses sources      # policy in deny.toml
```

- Changes to decode, FEC, or ingest hot paths need numbers: run the relevant
  `cargo bench -p slipstream-bench` before and after and put both in the PR. See
  [BENCHMARKS.md](BENCHMARKS.md) and [docs/benchmarking-and-testing.md](docs/benchmarking-and-testing.md).
- Decoder changes must keep the fixture tests in `decoder/tests/` green; they replay real
  mainnet shreds from `bench/fixtures/`.
- A new `cargo audit` ignore needs all three fields the policy file asks for: fixed
  version range, upstream blocker, residual-risk note.

## Commits and pull requests

- PR titles follow [Conventional Commits](https://www.conventionalcommits.org/):
  `type(scope): description`, types `feat fix chore build ci docs style refactor perf test revert`.
  A workflow enforces this. PRs are squash-merged, so the title becomes the commit.
- Keep commits single-line and under 72 characters.

## Code style

- Comments record what the code cannot: why an alternative was rejected, an invariant
  that spans files, a consequence of changing a line, a workaround for an upstream bug.
  Do not restate the code, and do not leave TODOs or plans in source — open an issue.
- Doc comments on public items stay terse; the signature does most of the work.
- Test names state the invariant; skip prose that repeats them.
- Type names use the bare noun (`Transaction`, not `TransactionDto`); a `Row` or
  `Record` suffix is fine where it describes the shape.

## License

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual
licensed under the MIT and Apache-2.0 licenses, without any additional terms or conditions.

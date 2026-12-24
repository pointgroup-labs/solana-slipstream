# Security Policy

## Reporting a vulnerability

Please do not open a public issue. Report privately through GitHub:
**[Report a vulnerability](https://github.com/pointgroup-labs/solana-slipstream/security/advisories/new)**.

Include the affected crate and commit, how to reproduce it, and the impact you expect.
We aim to acknowledge reports within a week and will keep you updated until a fix ships.

## Trust model

Slipstream trusts its shred sources. It does not verify leader signatures or Merkle
proofs on shreds, and it emits transactions without verifying their signatures, so
anyone who can send UDP to a listener port can inject transactions into the stream.
Restrict every listener port to your providers' source addresses (firewall or security
group), and treat the output as unconfirmed data, never as proof that a transaction exists.

## Scope

Authenticity aside, parsing must be robust: no input, however malformed, may crash or
exhaust the process. In scope:

- Panics, unbounded allocation, or hangs triggered by crafted shreds, FEC sets, or
  gateway batch frames (`solana-slipstream-decoder`, `solana-slipstream-ingest`).
- Bypassing the gRPC `authorization` check or the account filter in the server.
- Memory-safety bugs in `unsafe` code: socket FFI (`recvmmsg`/`sendmmsg`), AF_XDP rings,
  the eBPF program, and the SIMD Reed-Solomon kernels.

Advisories in dependencies are tracked by `cargo audit` in CI; known, assessed ones are
listed with their residual risk in `.cargo/audit.toml`.

## Supported versions

Fixes land on `main`. There are no maintained release branches yet.

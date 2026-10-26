# Configuration reference

`solana_slipstream` reads settings from three places: a TOML file passed with `-c`,
command-line flags (most with an environment-variable twin), and `SLIPSTREAM_*` environment
variables that tune threads and diagnostics and have no file or flag equivalent. Without `-c`
the flags describe a single passive UDP source. With `-c` the file is authoritative and only the
flags listed under [Precedence](#precedence) override it. A flag always beats its own
environment variable. [`config.example.toml`](../config.example.toml) is an annotated example;
`solana_slipstream --generate-config` prints the defaults plus three placeholder sources (its Jito
keypair path is a placeholder, so edit it before starting).

## Precedence

Run modes, first match wins: `--generate-config`, then `bench`, then `--replay`, then
`--profile-decoder`, then the server. Only the server reads `-c`. The other modes ignore the
config file and every server flag.

| Flag | Env | Without `-c` | With `-c` |
|---|---|---|---|
| `--listen-addr` | `LISTEN_ADDR` | sets `listener.bind_addr` | **ignored** |
| `--grpc-addr` | `GRPC_ADDR` | sets `server.bind_addr` | **ignored** |
| `--threads` | `NUM_THREADS` | sets `listener.num_threads` | **ignored** |
| `--decoder-threads` | `NUM_DECODER_THREADS` | sets `decoder.num_threads` | **ignored** |
| `--metrics-interval` | `METRICS_INTERVAL_SECS` | sets `metrics_interval_secs` | **ignored** |
| `--auth-token` | `TX_STREAMER_AUTH_TOKEN` | sets `server.auth_token` | overrides the file when set |
| `--decoder-slot-lookback` | `DECODER_SLOT_LOOKBACK` | overrides | overrides |
| `--decoder-cleanup-batch-interval` | `DECODER_CLEANUP_BATCH_INTERVAL` | overrides | overrides |
| `--raw-shreds-only` | `RAW_SHREDS_ONLY` | sets it | sets `listener.raw_shreds_only` and every source that leaves `raw_shreds_only` unset. A source with an explicit `raw_shreds_only = false` keeps `false`. |
| `--log-level` | `RUST_LOG` | see below | see below |

- **"Ignored" is silent.** Nothing warns. The value is still parsed, so a malformed `LISTEN_ADDR`
  fails startup even with `-c`.
- **Set-but-empty counts as set.** `TX_STREAMER_AUTH_TOKEN=` turns auth on with an empty token
  and replaces the file's token. `LISTEN_ADDR=` fails to parse.
- **The file is validated before the overrides are applied**, then again after. An
  out-of-range `slot_lookback` in the file fails startup even if `--decoder-slot-lookback`
  would replace it.
- **Logging.** `env_logger` reads `RUST_LOG` itself. `--log-level` is only the fallback when
  `RUST_LOG` is unset, so `RUST_LOG=warn solana_slipstream --log-level debug` logs at `warn`.
  Both take an env_logger filter, e.g. `info,solana_slipstream::server=debug`. The `[logging]`
  table is ignored.
- `SLIPSTREAM_DISABLE_METRICS=1` and `metrics_interval_secs = 0` are OR'd. Either one turns
  metrics off, with or without `-c`.
- Without `-c`, everything that has no flag keeps its default: one source named `default`, no
  `account_include` or `subscribe_all`, no tx-ready sources, no Jito, no multicast, no TLS.

## Config file

Unknown keys are ignored, not rejected: a misspelt key silently falls back to its default.
Top-level keys must come before the first `[table]` header. TOML otherwise reads them as keys of
that table, where they are ignored too.

### Top level

| Key | Type | Default | Validation | Meaning |
|---|---|---|---|---|
| `metrics_interval_secs` | integer | `10` | none | Seconds between the periodic log lines (`METRICS`, `DECODE_SOURCE`, `DELIVERED`, `FEC_RACE`, `SLOT_TXS`, `RACE`, `TX_RACE`, `TX_RACE_LEAD`). `0` turns them off, and decoder workers then never receive metrics requests. |
| `account_include` | array of base58 strings | `[]` | Each entry must decode to 32 bytes, or startup fails and names it. A non-empty list conflicts with `subscribe_all`. | The standing shred-path filter, and the default list for tx-ready sources. See [Filtering](#filtering). |
| `subscribe_all` | bool | `false` | `true` conflicts with a non-empty `account_include` and with an `account_include` key on any tx-ready entry (even `[]`, even on a disabled entry). | Firehose: both racing arms run unfiltered. |
| `shred_sources` | array of tables | `[]` | none | Empty means one source built from `[listener]`. |
| `tx_ready_sources` | array of tables | `[]` | none | Empty means there is no transaction race. |

### `[[shred_sources]]`

Each entry is an independent UDP listener with one `SO_REUSEPORT` socket per thread. All entries
feed the same decoder pool.

| Key | Type | Default | Validation | Meaning |
|---|---|---|---|---|
| `name` | string | unset | none | Label in logs and race columns. Unset shows as `source-<index>`. |
| `bind_addr` | `ip:port` | required | none | UDP bind address. For a Jito source, its port is also the one advertised to the Block Engine. |
| `num_threads` | integer | `listener.num_threads` | Not validated. `0` starts no receive thread and binds nothing. | Receive threads (one socket each). |
| `raw_shreds_only` | bool | `listener.raw_shreds_only` | none | Skips gateway batch-format detection. Use it only for feeds that never send transaction batches, because batch datagrams on such a source are not decoded. |
| `multicast_groups` | array of IPv4 | `[]` | Each entry must be a multicast address. A failed join fails startup. | Groups joined after bind, e.g. DoubleZero edge groups. |
| `multicast_iface` | IPv4 | unset (`0.0.0.0`: the kernel picks by route) | none | Local interface address used for the joins. |
| `bind_device` | string | unset | Linux needs `CAP_NET_RAW` or root, and a failure fails startup. Ignored on other OSes. | `SO_BINDTODEVICE`, e.g. `doublezero1`. |
| `jito` | table | absent | none | Its presence turns on Jito Block Engine auth and heartbeat for this source. |

### `[shred_sources.jito]`

| Key | Type | Default | Validation | Meaning |
|---|---|---|---|---|
| `block_engine_url` | string | required | none | Block Engine URL. |
| `auth_url` | string | `block_engine_url` | none | Auth service URL. |
| `auth_keypair` | path | required | An unreadable keypair fails startup. | Keypair allowlisted by Jito. |
| `regions` | array of strings | `[]` | none | Regions requested in every heartbeat. |
| `public_ip` | IP | auto-detected | A failed detection fails startup. | Address advertised to the Block Engine, together with `bind_addr`'s port. If any Jito source omits it, startup queries `https://ipv4.icanhazip.com` once (10 s timeout). Set it explicitly behind NAT. |

Startup waits up to 30 s per Jito source for the first heartbeat, then continues with a warning.

### `[listener]`

| Key | Default | Validation | Meaning |
|---|---|---|---|
| `bind_addr` | `0.0.0.0:20000` | none | Used only when there are no `[[shred_sources]]`. |
| `num_threads` | `4` | not validated | Default for sources that don't set `num_threads`. |
| `batch_size` | `1` | none | Packets accumulated before routing to the decoder workers. Checked after every receive call, which on Linux is a `recvmmsg` returning up to 16 datagrams and elsewhere one datagram. `1` routes every burst immediately. Applies to all sources. |
| `batch_timeout_ms` | `1` | none | Routes a non-empty batch once this long has passed since the last route. Applies to all sources. |
| `raw_shreds_only` | `false` | none | Default for sources that don't set `raw_shreds_only`. |
| `channel_size` | `10000` | none | Parsed but unused. Listeners route straight into the per-worker channels, which hold a fixed 512 batches each. A full channel drops the batch and counts it. |

### `[decoder]`

| Key | Default | Validation | Meaning |
|---|---|---|---|
| `num_threads` | `4` | `> 0` | Decode workers. Packets are partitioned by `slot % num_threads`. |
| `slot_lookback` | `50` | `1..=512` | Slots kept for late or out-of-order shreds. Shreds older than the highest seen slot minus this are dropped, and their state is evicted. The transaction race retains `max(slot_lookback, 64)` slots. |
| `cleanup_batch_interval` | `10` | `1..=10000` | Runs the eviction sweep every N decoder batches. Higher values keep state longer and cost memory. |

`--replay`, `--profile-decoder` and `bench` always use 50 and 10, ignoring both keys and their flags.

### `[server]`

| Key | Default | Validation | Meaning |
|---|---|---|---|
| `bind_addr` | `0.0.0.0:50051` | none | gRPC listen address. |
| `broadcast_buffer_size` | `10000` | Must be `> 0`. `0` panics at startup, and validation doesn't catch it. | Broadcast channel capacity, in transactions. A subscriber that falls this far behind skips the overflow (logged as `Client … lagged, skipped N txs`). |
| `auth_token` | unset (auth off) | none | Every request must carry `authorization: <token>`. The comparison is byte-for-byte and constant-time, with no `Bearer ` prefix. Without TLS the token crosses the wire in cleartext. |
| `tls_cert_path`, `tls_key_path` | unset | none | PEM certificate chain and private key. TLS turns on only when **both** are set. With just one, the server binds plaintext and doesn't warn. |

If the gRPC server cannot start (unreadable TLS file, port in use), it logs `gRPC server error: …`
and the process **keeps running without gRPC**. Check for that line after any `[server]` change.

### `[[tx_ready_sources]]`

Each entry is one provider stream of already-decoded transactions. Every enabled entry races the
shred pipeline on transaction signature. Only `type = "shreder"` exists. Every entry, disabled
ones included, must pass validation. [tx-race-measurement.md](tx-race-measurement.md) explains how
to read `TX_RACE`.

| Key | Type | Default | Validation | Meaning |
|---|---|---|---|---|
| `type` | string | required | `"shreder"` | Provider. |
| `name` | string | `shreder`, or `shreder-<n>` when several entries are unnamed | none | `TX_RACE` column label. |
| `enabled` | bool | `true` | none | `false` builds no client and takes no race slot. |
| `endpoint` | string | required | Must start with `http://` (h2c) or `https://` (TLS, system roots). | gRPC endpoint. |
| `x_token` | string | unset | A non-empty token over `http://` fails startup. | Sent as `x-token` metadata. An empty value sends nothing. |
| `account_include` | array of base58 | unset (inherits the top-level list) | 32-byte keys, checked on enabled entries. Forbidden under `subscribe_all`. An enabled entry that resolves to an empty list fails startup. | Server-side account filter for this stream. |
| `firehose_exclude_account` | base58 | built-in public sentinel | 32-byte key | Under `subscribe_all` the firehose is requested as "everything except this account". The default is public, so anyone can add it to their own transactions and vanish from this arm. Set it to your own unused address. |
| `reconnect_backoff_ms` | integer | `500` | `> 0` | First reconnect delay. It doubles after each session that delivered nothing and resets after one that delivered anything. |
| `max_backoff_ms` | integer | `10000` | `>= reconnect_backoff_ms` | Backoff ceiling. |
| `connect_timeout_ms` | integer | `5000` | `> 0` | Connect timeout. |

### `[logging]`

`level` is parsed and **ignored**. Use `RUST_LOG` or `--log-level` instead.

## Filtering

Two gates decide what a client receives.

1. **Server-wide pre-gate.** A transaction from either arm is built and broadcast only if at
   least one registration wants it. The config file contributes one standing registration:
   unfiltered under `subscribe_all`, the `account_include` keys when that list is set, and
   nothing otherwise. Each connected client adds one registration: unfiltered when its `accounts`
   list is empty, its own keys otherwise. A single unfiltered registration admits everything.
2. **Per-client filter.** A client gets a broadcast transaction only if the transaction touches
   one of the client's own `accounts`, or if that list is empty.

"Touches" means one of the message's static account keys equals the filter key. Addresses
loaded through lookup tables are never matched, and they are not in `account_keys` either.

| Client `accounts` | What the client receives, under any config |
|---|---|
| `[]` | Every transaction. |
| `[A, …]` | Transactions touching `A, …`, whether or not those keys appear in `account_include`. |
| Some entries invalid (not base58, not 32 bytes) | The invalid entries are dropped silently, with no error. The rest apply. |
| Non-empty, every entry invalid | Not an error. The client's filter ends up empty, so it receives whatever the other registrations admit: everything if any of them is unfiltered, their union otherwise, and nothing if it is the only one. |
| More than 10,000 entries | Rejected with `INVALID_ARGUMENT`. |

So `account_include` never narrows or widens what a client receives. It decides what flows when
no client is connected:

| Config | With no client connected |
|---|---|
| neither key | Nothing is built or raced. |
| `account_include = [X, …]` | Transactions touching `X, …` are built, run through the transaction race (if there is one), and broadcast to nobody. This keeps `TX_RACE` measurable with no subscriber attached. |
| `subscribe_all = true` | Every decoded transaction is built, raced, and broadcast to nobody. |

- One client with an empty `accounts` list switches the pre-gate off for everybody: the shred path
  then builds every decoded transaction.
- A tx-ready source's own `account_include` widens only that provider's stream and the race
  scope, not the pre-gate. Its extra accounts reach a client only if that client, or the
  top-level `account_include`, asks for them.
- Race scope: cross-arm dedup covers only transactions that touch the top-level
  `account_include` or any enabled source's own `account_include`, and covers everything under
  `subscribe_all`. Everything else has a single producer and is delivered unraced.
- [`server/examples/subscribe.rs`](../server/examples/subscribe.rs) is a minimal client. It reads
  `TX_STREAMER_AUTH_TOKEN` and sends it as `authorization`. The wire contract is
  [`proto/protos/slipstream.proto`](../proto/protos/slipstream.proto).

## CLI

### Server

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `-c`, `--config <path>` | none | none | TOML config file. |
| `--listen-addr <ip:port>` | `LISTEN_ADDR` | `0.0.0.0:20000` | UDP bind address (without `-c` only). |
| `--grpc-addr <ip:port>` | `GRPC_ADDR` | `0.0.0.0:50051` | gRPC address (without `-c` only). |
| `--threads <n>` | `NUM_THREADS` | `4` | UDP receive threads (without `-c` only). |
| `--decoder-threads <n>` | `NUM_DECODER_THREADS` | `4` | Decode workers (without `-c` only). |
| `--decoder-slot-lookback <n>` | `DECODER_SLOT_LOOKBACK` | file or `50` | `decoder.slot_lookback`, `1..=512`. |
| `--decoder-cleanup-batch-interval <n>` | `DECODER_CLEANUP_BATCH_INTERVAL` | file or `10` | `decoder.cleanup_batch_interval`, `1..=10000`. |
| `--raw-shreds-only` | `RAW_SHREDS_ONLY` (flag syntax, see below) | off | See [Precedence](#precedence). |
| `--auth-token <token>` | `TX_STREAMER_AUTH_TOKEN` | unset | Use the env var: an argument is visible in the process list. |
| `--metrics-interval <secs>` | `METRICS_INTERVAL_SECS` | `10` | `0` turns metrics off (without `-c` only). |
| `--log-level <filter>` | `RUST_LOG` | `info` | Used only when `RUST_LOG` is unset. |

### Other modes

| Flag | Default | Meaning |
|---|---|---|
| `--generate-config` | none | Prints an example TOML to stdout and exits. |
| `--replay <pcap>` | none | Decodes a capture on one thread and logs every transaction signature, then per-slot counts and an FEC-set census. Switches to the gateway batch decoder if any packet is a batch. |
| `--replay-delay-ms <ms>` | `0` | Sleeps after every packet. Shred replay then feeds one packet at a time instead of 64. |
| `--full-slot-only` | off | Shred replay only: disables the FEC-set fast path, so every transaction comes from the full-slot decoder. |
| `--profile-decoder <pcap>` | none | A tight single-threaded decode loop for profilers, using a fresh decoder per pass. Prints `profiled: … per_pass=… dup_sigs=…`. |
| `--profile-secs <secs>` | `5` | Duration of `--profile-decoder`. |

### `bench`

`solana_slipstream bench (--bind <ip:port> | --pcap <file>) [options]` measures recv→emit
latency with no gRPC and no config file, and prints percentiles. Passing neither `--bind` nor
`--pcap` is an error.

| Flag | Default | Meaning |
|---|---|---|
| `--bind <ip:port>` | none | Live mode: binds a real feed. The listener is fixed at 2 threads, `batch_size` 32, `batch_timeout` 1 ms and `raw_shreds_only` off, so compare runs rather than absolute numbers. |
| `--duration <secs>` | `60` | Length of a `--bind` run. |
| `--pcap <file>` | none | Replays a capture over loopback: synthetic load with no NIC ingress. Conflicts with `--bind`. |
| `--rate <pps>` | `50000` | `--pcap` send rate. |
| `--rtc` | off | `--pcap` only: one thread decodes inline on receive, with no worker channel. |
| `--threads <n>` | `4` | Decode workers (minimum 1). Ignored with `--rtc`. |

### Build features

| Feature | Default | Effect |
|---|---|---|
| `jemalloc` | on | jemalloc as the global allocator. `--no-default-features` uses the system allocator. |
| `afxdp` | off | Adds `--afxdp-iface` and `--afxdp-queues` on Linux, but the `solana-slipstream` binary **does not currently build with it**. The receiver is usable from the `solana-slipstream-ingest` crate (see [AF_XDP](#af_xdp-solana-slipstream-ingest-feature-afxdp-linux)). |

## Environment variables

Parsing rules used in the tables below:

- **flag**: true only for exactly `1`, `true`, `TRUE`, `yes`, `YES`, `on` or `ON`. Anything else
  is false, including `0`, `True` and the empty string.
- **presence**: on whenever the variable is set, to any value, including `0` and the empty
  string.
- **core list**: comma-separated CPU indices, with optional whitespace around each one. Entries
  that don't parse as integers are skipped silently, so ranges like `2-5` don't work. A list with
  no valid entry behaves as if unset. Indices must be below 1024: a larger one panics the thread
  being pinned, except in `SLIPSTREAM_RESYNC_CORES`, which drops them.

The CLI-backed variables (`LISTEN_ADDR` … `RUST_LOG`) are listed under [CLI](#cli) and parse
exactly like their flags.

### Listener (ingest)

| Variable | Parsing | Default | Effect |
|---|---|---|---|
| `SLIPSTREAM_LISTENER_CORES` | core list | unpinned | **Linux.** Pins each UDP listener thread to one core, dealing the list round-robin from a process-wide counter as threads start, across every source (sources start in config order). The assignment is not by per-source thread index. Applies to `bench` too. |
| `RAW_SHREDS_ONLY` | flag | off | Read by the server binary. Same as `--raw-shreds-only`. |

### Decoder

| Variable | Parsing | Default | Effect |
|---|---|---|---|
| `SLIPSTREAM_WORKER_CORES` | core list | worker `i` on core `i` | **Linux.** Worker `i` is pinned to `list[i % len]`. Workers are always pinned on Linux. If pinning fails, a warning is logged and the worker runs unpinned. |
| `SLIPSTREAM_RT_PRIORITY` | integer (whitespace trimmed) | normal scheduling | **Linux.** Puts every UDP listener thread and every decoder worker on `SCHED_FIFO` at this priority. Other threads keep normal scheduling: the gRPC, Jito and tx-ready runtimes, plus the AF_XDP, retransmit and resync threads. A non-integer logs a warning and is ignored. Needs `CAP_SYS_NICE` or an `RLIMIT_RTPRIO` allowance. When the call fails, including for a priority the kernel rejects (Linux accepts 1-99), it logs a warning and continues. |
| `SLIPSTREAM_NO_SPECULATIVE` | presence | speculative emit on | Turns off speculative emission (transactions emitted from contiguous data shreds before their FEC set completes) in every decoder in the process: server, replay, profile and bench. An A/B kill switch. Embedders can call `ShredDecoder::set_speculative` instead. |

### Shred-source race

| Variable | Parsing | Default | Effect |
|---|---|---|---|
| `SLIPSTREAM_RACE_SOURCES` | flag | off | Needs at least 2 shred sources and does nothing with one. Forwards only the first copy of each shred to the decoder, keyed by slot, data or coding, and index/position, and adds the `RACE` metrics line. Retention is fixed at 64 slots. Packets that don't parse as shreds always pass. |
| `SLIPSTREAM_RACE_FULL_FINGERPRINT` | flag | off | Works only while the race is on. The duplicate-mismatch check hashes the whole packet instead of the first and last 96 bytes plus the length; packets of 192 bytes or less are always hashed whole. This catches differences in the middle of a packet, but every mismatch then counts as `mm_head`. Costs more CPU per shred. |

The transaction race (shred arm against tx-ready sources) has no variable. It exists whenever an
enabled `[[tx_ready_sources]]` entry does.

### Metrics, latency and diagnostics

| Variable | Parsing | Default | Effect |
|---|---|---|---|
| `SLIPSTREAM_DISABLE_METRICS` | flag | off | Same as `metrics_interval_secs = 0`. Every periodic line goes away, `RACE` and `TX_RACE` included. |
| `SLIPSTREAM_LOG_ALL_SLOT_TXS` | flag | off | Logs `SLOT_TXS` for every slot. By default only diagnostic slots are logged: `decoded_txs=0`, or a non-zero `empty_results`, `fec_unparseable` or `fec_truncated`. Needs metrics on. |
| `SLIPSTREAM_PROFILE_SPLIT` | presence | off | Each worker logs a `SPLIT w<N>` line (p50/p99 of `recv_all`, `kernel`, `chan`, `decode`, `recv_emit`, `stale`, `emit`, `total`) every 20,000 batches. Only the decoder pool reports: the server, `bench --bind`, and `bench --pcap` without `--rtc`. |
| `SLIPSTREAM_LATENCY_RING` | positive integer (not trimmed) | `65536` | Samples per latency ring (one per worker emitter, 8 bytes each). An invalid value or `0` falls back to the default. A full ring keeps only the newest samples. |
| `RUST_LOG` | env_logger filter | none | Log filter. Wins over `--log-level`. |
| `RUST_LOG_STYLE` | `auto`, `always` or `never` | `auto` | env_logger colour output. |

### AF_XDP (`solana-slipstream-ingest`, feature `afxdp`, Linux)

These variables are for embedders of `AfXdpReceiver`; the server binary's AF_XDP flags don't build.

| Variable | Parsing | Default | Effect |
|---|---|---|---|
| `SLIPSTREAM_AFXDP_ALLOW_COPY` | presence | zero-copy required | Binds without `XDP_ZEROCOPY`, accepting the driver's copy mode, and logs a warning. Without it, a driver that can't do zero-copy fails setup instead of silently copying every frame. |
| `SLIPSTREAM_AFXDP_SPIN_US` | integer µs (not trimmed) | `50` | How long to spin on an empty RX ring before blocking in `poll()`. `0` blocks immediately. An invalid value falls back to `50`. |
| `HOLD` | presence | off | Read only by the `xdp_smoke` example, which then keeps the program attached for 6 s before exiting. |

The receive thread for queue N is always pinned to core N. `SLIPSTREAM_LISTENER_CORES` and
`SLIPSTREAM_RT_PRIORITY` don't apply to it.

### Retransmit (`solana-slipstream-ingest`)

`ShredRetransmitter` mirrors the deduplicated shred stream to validator TVU sockets. The server
binary doesn't wire it in.

| Variable | Parsing | Default | Effect |
|---|---|---|---|
| `SLIPSTREAM_RETRANSMIT_CORES` | core list | unpinned | **Linux.** The sender thread may run on any listed core: the list is an affinity set, not one core. Its priority is never raised. |

### Resync (`solana-slipstream-decoder`)

The shadow hole-resync is off by default and the server binary never turns it on.

| Variable | Parsing | Default | Effect |
|---|---|---|---|
| `SLIPSTREAM_RESYNC_CORES` | core list (indices of 1024 or more are dropped) | inherits the spawning thread's mask | **Linux.** Confines each resync thread to the listed set. |

`SLIPSTREAM_BENCH_PCAP` belongs to the criterion benches in `bench/`; see
[BENCHMARKS.md](../BENCHMARKS.md).

## Tuning guidance

[latency-tuning.md](latency-tuning.md) has the depth: core isolation, IRQ steering and how to
verify each step. [benchmarking-and-testing.md](benchmarking-and-testing.md) covers how to measure.

- **Batching.** The defaults `batch_size = 1` and `batch_timeout_ms = 1` route every receive
  burst at once. Raise `batch_size` only when syscall and channel overhead matter more than
  microsecond delivery.
- **Metrics.** For the lowest-latency production runs set `metrics_interval_secs = 0` (or
  `SLIPSTREAM_DISABLE_METRICS=1`), so workers never service metrics requests. You lose every
  periodic line, `RACE` and `TX_RACE` included.
- **Retention.** If replaying a capture extracts more transactions than the live run did, raise
  `slot_lookback`, then `cleanup_batch_interval`, before trying anything else.
- **Raw feeds.** Set `raw_shreds_only = true` on pure raw-shred feeds (Jito ShredStream, validator
  UDP, DoubleZero). Leave it off for any feed that may send gateway transaction batches.
- **Source racing.** Use `SLIPSTREAM_RACE_SOURCES=1` only with 2 or more feeds carrying the same
  shreds. It costs a header parse, a sharded-map lookup and a fingerprint per shred. Keep
  `SLIPSTREAM_RACE_FULL_FINGERPRINT` off unless you are chasing mismatches.
- **Socket buffers.** Each listener socket requests a 16 MiB `SO_RCVBUF`, which Linux silently
  caps at `net.core.rmem_max`. Raise that sysctl to at least `16777216`.
- **Reserve cores before pinning.** On cores that are merely idle but shared, pinning measured
  *worse* p99 than not pinning: a pinned thread cannot migrate away when a co-tenant lands on
  its core. A systemd `AllowedCPUs=` cpuset on the co-tenants reserves a range without a reboot.
  `isolcpus` and `nohz_full` go further.
- **Point the workers.** Workers are pinned by default to cores `0..n-1`, which are usually the
  housekeeping and IRQ cores. Set `SLIPSTREAM_WORKER_CORES` to the reserved range. Listener
  threads float until `SLIPSTREAM_LISTENER_CORES` is set. Give them cores distinct from the
  workers unless measurement says otherwise, and remember that the list is dealt round-robin
  across every source's threads.
- **Real-time priority.** `SLIPSTREAM_RT_PRIORITY=1` bounds the tail and does not improve the
  median. It is applied per thread on purpose: only listener and worker threads become
  `SCHED_FIFO`, while the async runtimes stay ordinary, whereas systemd's
  `CPUSchedulingPolicy=` or `chrt` would make every thread real-time. It is safe only because
  those threads block (`recvmmsg`, channel receive), so never pair it with a busy-polling
  receive path. At priority 1 they still yield to higher-priority real-time threads, such as a
  co-located validator's.
- **Speculative emit** is on by default. `SLIPSTREAM_NO_SPECULATIVE` (set to any value) is the
  kill switch for A/B runs.
- **Embedding.** For the shortest path into a bot, embed `solana-slipstream-ingest` and
  `solana-slipstream-decoder` and emit through `CallbackEmitter`; see
  [ingest/README.md](../ingest/README.md). That is also the only way to use AF_XDP today.

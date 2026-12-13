# KMQ — Pure-K Apache Iggy Equivalent

**KMQ** is a standalone, **100% Pure-K** persistent message streaming broker implementing the **Apache Iggy (`0.12.1-edge.5`)** protocol suite, storage layout, security model, and CLI — architected with strict **4-Layer KBoot DDD**, zero C shims, zero Rust, and zero OpenSSL.

## Features & Protocol Parity

| Surface | Default Port | Details |
| :--- | :---: | :--- |
| **HTTP REST API** | `:3000` | Full Apache Iggy REST routes (`Iggy-View`, `Iggy-Durability`, `pg1_` cursor pagination, JWT Bearer, PAT login, 21 Prometheus `/metrics` incl. Consumer Group Lag, `--rate-limit-rps` `429` backpressure, `--max-batch-bytes` quota, online SQLite snapshot). |
| **Pure-K TLS 1.3** | `:3000` (`--enable-tls`) | Native Pure-K ECDSA P-256 X.509v3 certificate generation + TLS 1.3 (`vendor/k-crypto-tls`) with **zero-downtime certificate hot-reload**. |
| **TCP 256B VSR Binary** | `:8090` | 256-byte VSR `RequestHeader`/`ReplyHeader`/`EvictionHeader`, Result-Framed replies, 61 active commands, retired command rejection, live `POLL_MESSAGES_DEFERRED` (`106`) & `CANCEL_DEFERRED_REQUEST` (`108`), 256-slot deferred registry. |
| **WebSocket 256B VSR** | `:8092` | RFC 6455 handshake (`SHA-1` Accept key), masked binary VSR framing, `PING`/`PONG` heartbeat. |
| **Storage Engine** | Disk + Hot Slab + SQLite WAL | Iggy segment `.log` + 24B sparse `.index` + **bounded streaming indexed cold reader** + `XxHash3_64` bitrot detection + 2×32 MiB double-buffered hot slab (O(1) hash + LRU across 256 hot partitions) + configurable `--fsync-mode` (`os` \| `interval` \| `always`) + log-first crash recovery + optional `KMQE1` Encrypt-then-MAC encryption-at-rest. |
| **Multi-Node VSR Cluster** | `--peers`, `--quorum`, `--auto-failover` | Physical TCP 256B VSR replication, follower write fencing (`503 not_leader`), **quorum-voted VSR View-Change (`vote_view` RPC + persistent `voted_view`/`voted_for`)**, minority-partition refusal, returning old-primary higher-view step-down + **uncommitted suffix truncation** + catch-up sync, quorum loss safety (`503 quorum_unavailable`). |
| **Streaming Semantics** | All Protocols | Balanced / PartitionId / MessagesKey (`xxhash32`) partitioning, 7 polling strategies, idempotent producer epoch fencing + dedup, cooperative consumer group rebalancing + generation fencing. |

## Head-to-Head Performance vs. Apache Iggy (`--release`)

Measured back-to-back on Apple Silicon macOS via `make bench` (`tests/bench_vs_iggy.sh`) against upstream Rust `iggy-server` (`v0.10.1-edge.4`, `--release`) and `iggy-bench`:

| Dimension / Workload | `iggy-server` (Rust `--release`) | **`kmq` (Pure-K `-O2`)** | KMQ Advantage |
| :--- | :---: | :---: | :---: |
| **Server Binary Size** | `40 MB` | **`1.0 MB`** | **40× smaller** |
| **Bench Binary Size** | `47 MB` (`iggy-bench`) | **`171 KB`** (`kmq-bench`) | **275× smaller** |
| **Clean Compile Time** | `6m 12s` | **`~6 s`** | **~60× faster** |
| **Cold Boot (`/ping`)** | `105.3 ms` | **`14.8 ms`** | **7.1× faster** |
| **Idle / Peak RSS** | `247.8 / 280.0 MB` | **`31.9 / 67.4–98.9 MB`** | **2.8×–7.8× less RAM** |
| **HTTP send `1×256B`** | `8,123 msg/s` (`p50 0.113ms`) | **`13,874 msg/s` (`p50 0.064ms`)** | **1.71× faster** |
| **HTTP send `100×1KB`** | `203,354 msg/s` (`p50 0.462ms`) | **`489,541 msg/s` (`p50 0.188ms`)** | **2.41× faster** |
| **HTTP poll `100×1KB`** | `367,281 msg/s` (`p50 0.262ms`) | **`1,030,431 msg/s` (`p50 0.092ms`)** | **2.81× faster (>1 GB/s)** |
| **TCP produce `100×1KB`** | `718,055 msg/s` (`p50 0.13ms`) | **`1,297,984 msg/s` (`p50 0.062ms`)** | **1.81× faster** |
| **TCP produce `1000×1KB`** | `1,521,912 msg/s` (`p50 0.50ms`) | **`2,337,996 msg/s` (`p50 0.406ms`)** | **1.54× faster (2.28 GB/s)** |
| **TCP poll `100×1KB`** | `472,627 msg/s` (`p50 0.19ms`) | **`2,273,502 msg/s` (`p50 0.041ms`)** | **4.81× faster (2.22 GB/s)** |

## Quickstart

```bash
# Run lockfile check, audit, 19 unit tests, zero-warning -O2 build, 100% full-platform E2E + 3-node cluster E2E, and 13-spec TLA+ verification
make all

# Individual targets
make test          # 19 unit tests across domain, infrastructure, application, interfaces
make build         # Compile ./build/kmq & ./build/kmq-bench (-O2, 0 warnings)
make bench         # Reproducible head-to-head benchmark vs upstream iggy-server & iggy-bench
make e2e           # Live multi-protocol E2E + 3-node cluster/quorum-failover E2E + 100% surface coverage audit (>=95% gate)
make e2e-cluster   # Live 3-node VSR replication, follower fencing, SIGKILL manual & quorum-voted auto-failover, returning-node catch-up, minority refusal, quorum loss
make e2e-coverage  # Full-platform surface coverage ledger (52/52 HTTP, 61/61 VSR, 21/21 CLI, 27/27 Engine/Enterprise/Chaos = 161/161 = 100.0%)
make verify        # 13 TLA+ specs / 50 invariants (Base + +1 + 50/50 mutants + 0 escape hatches)
```

### Running the Server & CLI

```bash
# Built-in self-diagnostics
./build/kmq doctor

# Start multi-protocol broker (first boot requires explicit root creds or --with-default-root-credentials)
./build/kmq server --data-dir ./local_data --with-default-root-credentials

# Native TCP VSR CLI commands
./build/kmq ping
./build/kmq stats
./build/kmq stream create --name orders
./build/kmq topic create --stream orders --name events --partitions 3
./build/kmq message send --stream orders --topic events --partition-id 0 --payload "hello kmq"
./build/kmq message poll --stream orders --topic events --partition-id 0
./build/kmq user list
./build/kmq cg create --stream orders --topic events --name billing
./build/kmq cluster members
./build/kmq cluster promote
```

## KMQ vs. `kboot_queue`

`kmq` and `kboot_queue` (`../kboot/packages/kboot-queue`) serve **distinct, complementary** roles:

- **`kboot_queue`**: An **in-process SQLite background Job Queue & Cron Scheduler** (Sidekiq/Celery/River model) for executing single-consumer point-to-point tasks inside a KBoot service (leases, retries/backoff, DLQ, job chains, `@Scheduled` cron).
- **`kmq`**: A **standalone multi-protocol persistent Event Streaming Broker** (Kafka/Redpanda/Iggy model) for decoupled pub/sub streaming, partitioned append-only segment logs, historical offset/timestamp replay, multiple independent Consumer Groups with cooperative rebalancing, deferred long-polling, idempotent producers, and multi-tenant RBAC/JWT/PAT isolation.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full 4-Layer DDD design and TLA+ formal verification matrix.

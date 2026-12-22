# KMQ — 100% Pure-K Enterprise Message Streaming Broker

English | [简体中文](README.zh-CN.md) · [Architecture](ARCHITECTURE.md) · [GitHub Actions](https://github.com/kense-labs/kmq/actions/workflows/release.yml) · [Releases](https://github.com/kense-labs/kmq/releases/latest)

KMQ is a standalone Pure K message broker built on KBoot. Its live suite covers a declared inventory of 161 HTTP, VSR, CLI, engine and transport cases plus three-node failover and encrypted crash recovery. The formal checks include 17 bounded TLA+ models and three source-derived Z3 proofs.

---

## Install Prebuilt Binary

Download the latest release archive (`linux-x64`, `linux-arm64`, or `macos-arm64`) from [GitHub Releases](https://github.com/kense-labs/kmq/releases/latest):

```bash
# Example: macOS ARM64 (replace platform with linux-x64 or linux-arm64)
TAG=v0.13.0
PLATFORM=macos-arm64
curl -fsSLO "https://github.com/kense-labs/kmq/releases/download/${TAG}/kmq-${TAG}-${PLATFORM}.tar.gz"
curl -fsSLO "https://github.com/kense-labs/kmq/releases/download/${TAG}/SHA256SUMS"
grep "kmq-${TAG}-${PLATFORM}.tar.gz" SHA256SUMS | shasum -a 256 -c -
tar xzf "kmq-${TAG}-${PLATFORM}.tar.gz"
./kmq-${TAG}-${PLATFORM}/kmq doctor
```

---

## Features & Enterprise GA Protocol Parity

| Surface | Default Port / Flags | Details |
| :--- | :---: | :--- |
| **HTTP REST API** | `:3000` | Full Apache Iggy REST surface (52/52 routes): `Iggy-View`, `Iggy-Durability`, `pg1_` cursor pagination, JWT Bearer + revocation, PAT login, **21 Prometheus `/metrics`** (including `kmq_consumer_group_lag_total/max`, hit/miss ratios, fsync & rate-limit counters), `--rate-limit-rps` (`429` + `Retry-After`), `--max-batch-bytes`, online SQLite `VACUUM INTO` snapshots. |
| **Pure-K TLS 1.3** | `:3443` (`--enable-tls`) | Native Pure-K ECDSA P-256 X.509v3 certificate generation + TLS 1.3 (`kense-labs/k-crypto-tls`) with **zero-downtime certificate hot-reload**. |
| **TCP 256B VSR Binary** | `:8090` | Canonical 256-byte VSR `RequestHeader`/`ReplyHeader`/`EvictionHeader`, Result-Framed replies, 61 active commands, 12 retired command guards, live `POLL_MESSAGES_DEFERRED` (`106`) & `CANCEL_DEFERRED_REQUEST` (`108`) across a 256-slot registry. |
| **WebSocket 256B VSR** | `:8092` | RFC 6455 handshake (`SHA-1` Accept key), masked binary VSR framing, `PING`/`PONG` keepalive. |
| **Storage Engine** | `--fsync-mode` + Hot Slab | Iggy segment `.log` + 24-byte sparse `.index` + **bounded 64 KiB streaming indexed cold reader** + `XxHash3_64` bitrot verification + 2×32 MiB double-buffered hot slab (O(1) hash + LRU across 256 hot partitions) + configurable `--fsync-mode` (`os` \| `interval` \| `always`) + log-first crash recovery + optional `KMQE1` Encrypt-then-MAC encryption-at-rest. |
| **Multi-Node VSR Cluster** | `--peers`, `--quorum`, `--auto-failover` | Physical TCP 256B VSR replication, follower write fencing (`503 not_leader`), **quorum-voted VSR View-Change (`vote_view` RPC + persistent `voted_view`/`voted_for`)**, minority-partition refusal, returning old-primary higher-view step-down + **uncommitted tail truncation** + automatic catch-up sync, quorum loss safety (`503 quorum_unavailable`). |
| **Streaming Semantics** | All Protocols | Balanced / PartitionId / MessagesKey (`xxhash32`) partitioning, 7 polling strategies, idempotent producer epoch fencing + sequence dedup, cooperative consumer group rebalancing + generation fencing. |

---

## Historical comparison with Apache Iggy (`--release`)

The figures below are historical Apple Silicon measurements for v0.13.0. Use `make bench-live` for current throughput and latency with a fresh local broker. It checks batch sizes and offsets, compares 11,000 stored messages against SQLite and the segment files, and verifies listener teardown. `make bench` also requires a release build of Apache Iggy at `../iggy` or `IGGY_DIR`.

| Dimension / Workload | `iggy-server` (Rust `--release`) | **`kmq` v0.13.0 (Pure-K `-O2`)** | KMQ Advantage |
| :--- | :---: | :---: | :---: |
| **Server Binary Size** | `40 MB` | **`1.0 MB`** | **40× smaller** |
| **Bench Binary Size** | `47 MB` (`iggy-bench`) | **`171 KB`** (`kmq-bench`) | **275× smaller** |
| **Clean Compile Time** | `6m 12s` | **`~6 s`** | **~60× faster** |
| **Cold Boot (`/ping`)** | `112–140 ms` | **`12.3–20.3 ms`** | **5.5×–11.4× faster** |
| **Idle / Peak RSS** | `247.4 / 278.3 MB` | **`33.5 / 68.9–100.4 MB`** | **2.8×–7.4× less RAM** |
| **HTTP send `1×256B`** | `6,002 msg/s` (`p50 0.158ms`) | **`11,870 msg/s` (`p50 0.074ms`)** | **1.98× faster** |
| **HTTP send `100×1KB`** | `171,263 msg/s` (`p50 0.559ms`) | **`389,154 msg/s` (`p50 0.242ms`)** | **2.27× faster** |
| **HTTP poll `100×1KB`** | `312,780 msg/s` (`p50 0.318ms`) | **`803,633 msg/s` (`p50 0.114ms`)** | **2.57× faster** |
| **TCP produce `100×1KB`** | `653,740 msg/s` (`p50 0.14ms`) | **`1,024,983 msg/s` (`p50 0.091ms`)** | **1.57× faster** |
| **TCP produce `1000×1KB`** | `1,536,792 msg/s` (`p50 0.51ms`) | **`2,039,775 msg/s` (`p50 0.464ms`)** | **1.33× faster (1.99 GB/s)** |
| **TCP poll `100×1KB`** | `373,217 msg/s` (`p50 0.24ms`) | **`2,173,913 msg/s` (`p50 0.042ms`)** | **5.82× faster (2.12 GB/s)** |

---

## Quickstart

```bash
# K 0.8.5 or newer, fetch the pinned dependencies once
k install --locked
# Run lockfile check, audit, unit tests, offline locked -O2 build,
# 161/161 (100%) full-platform E2E + 3-node VSR cluster E2E, and TLA+ / Z3 verification
make all

# Individual targets
make audit-architecture  # Audit the real tree using the pinned KBoot CLI
make test          # unit tests across domain, infrastructure, application, interfaces
make build         # Compile ./build/kmq & ./build/kmq-bench (-O2)
make bench-live    # Check real VSR throughput and SQLite totals
make bench         # Reproducible head-to-head benchmark vs upstream iggy-server & iggy-bench
make e2e           # Live multi-protocol E2E + 3-node quorum-VSR E2E + 100% surface coverage audit
make e2e-cluster   # Live 3-node VSR replication, follower fencing, quorum auto-failover, catch-up, minority refusal
make e2e-coverage  # Full-platform surface coverage ledger (52/52 HTTP, 61/61 VSR, 21/21 CLI, 27/27 Enterprise/Chaos = 161/161)
make verify-recovery  # Recovery, producer, cleanup and session models with three Z3 proofs
make verify-ci        # Portable TLC and Z3 suite from CI
make verify           # Includes local action coverage and escape-hatch checks
```

The E2E suite uses curl and an independent OpenSSL 3+ client for mutual TLS. Formal verification requires Java, Python 3, Z3 and `TLA2TOOLS_JAR` pointing to the TLC jar. The CI workflow pins its version and digest. The local `make verify` and `make all` targets also use the model-check-design scripts under `TLA_SKILL`.

### Server settings and recovery

- Use `IGGY_ROOT_USERNAME` and `IGGY_ROOT_PASSWORD` at first boot. The default root option below is for isolated local testing. CLI user creation requires `KMQ_NEW_PASSWORD` or `--new-password`. Set `KMQ_PASSWORD` for CLI login.
- Set `KMQ_JWT_SECRET` to a random 32–127 byte secret for sessions that must survive restarts. Otherwise the server generates an ephemeral key at each start. Use `KMQ_ENCRYPTION_KEY` for the optional 16–127 byte storage key. Keep the key with your protected backups.
- Live TCP and WebSocket sessions end with the connection. Startup drops interrupted sessions and increments the generation of groups that lost members. Stored consumer offsets survive.
- Encrypted quotas and segment rolls use the full stored frame size. File deletions are queued in SQLite and retried after a crash. If cleanup fails, preserve the database and log directory together and check storage permissions.
- Run one server per data directory. If recovery fails, preserve the original files and check the key, permissions, log and commit markers before retrying. Do not delete the lock or marker files. Automatic failover requires a majority and distinct peer IDs and addresses.

For mutual TLS, provision P-256 PEM files `tls/ca.crt`, `tls/server.crt`, and `tls/server.key` under the data directory. Use `--require-client-cert --https-port 3443 --http-port 0 --tcp-port 0 --ws-port 0`. Each client must present a certificate signed by that CA with clientAuth usage and a common name. The HTTP API still requires a JWT.

### Running the Server & CLI

```bash
# Built-in self-diagnostics
./build/kmq doctor

# Start multi-protocol broker (local test credentials, sync before acknowledgement, TLS 1.3)
./build/kmq server \
  --data-dir ./local_data \
  --with-default-root-credentials \
  --fsync-mode always \
  --rate-limit-rps 5000 \
  --max-batch-bytes 16777216 \
  --enable-tls --https-port 3443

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

---

## KMQ vs. `kboot_queue`

`kmq` and `kboot_queue` (`kense-labs/kboot-queue`) serve **distinct, complementary** roles:

- **`kboot_queue`**: An **in-process SQLite background Job Queue & Cron Scheduler** (Sidekiq/Celery/River model) for single-consumer point-to-point tasks inside a KBoot service (leases, retries/backoff, DLQ, job chains, `@Scheduled` cron).
- **`kmq`**: A **standalone multi-protocol persistent Event Streaming Broker** (Kafka/Redpanda/Iggy model) for decoupled pub/sub streaming, partitioned append-only segment logs, historical offset/timestamp replay, multiple independent Consumer Groups with cooperative rebalancing, deferred long-polling, idempotent producers, quorum-voted VSR clustering, and multi-tenant RBAC/JWT/PAT isolation.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full 4-Layer DDD design and the TLA+ and Z3 verification scope.

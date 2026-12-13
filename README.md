# KMQ — Pure-K Apache Iggy Equivalent

**KMQ** is a standalone, **100% Pure-K** persistent message streaming broker implementing the **Apache Iggy (`0.12.1-edge.5`)** protocol suite, storage layout, security model, and CLI — architected with strict **4-Layer KBoot DDD**, zero C shims, zero Rust, and zero OpenSSL.

## Features & Protocol Parity

| Surface | Default Port | Details |
| :--- | :---: | :--- |
| **HTTP REST API** | `:3000` | Full Apache Iggy REST routes (`Iggy-View`, `Iggy-Durability`, `pg1_` cursor pagination, JWT Bearer, PAT login, Prometheus `/metrics`, online SQLite snapshot). |
| **Pure-K TLS 1.3** | `:3000` (`--tls`) | Native Pure-K ECDSA P-256 X.509v3 certificate generation + TLS 1.3 (`vendor/k-crypto-tls`). |
| **TCP 256B VSR Binary** | `:8090` | 256-byte VSR `RequestHeader`/`ReplyHeader`/`EvictionHeader`, Result-Framed replies, 61 active commands, retired command rejection, live `POLL_MESSAGES_DEFERRED` (`106`) & `CANCEL_DEFERRED_REQUEST` (`108`). |
| **WebSocket 256B VSR** | `:8092` | RFC 6455 handshake (`SHA-1` Accept key), masked binary VSR framing, `PING`/`PONG` heartbeat. |
| **Storage Engine** | Disk + SQLite WAL | Iggy segment `.log` + 24B sparse `.index` + `XxHash3_64` bitrot detection + crash-recovery tail truncation + optional `KMQE1` Encrypt-then-MAC encryption-at-rest. |
| **Multi-Node VSR Cluster** | `--peers`, `--quorum`, `--auto-failover` | Physical TCP 256B VSR replication, follower write fencing (`503 not_leader`), manual & deterministic automatic heartbeat leader election, returning old-primary higher-view step-down & automatic catch-up sync, quorum loss safety (`503 quorum_unavailable`). |
| **Streaming Semantics** | All Protocols | Balanced / PartitionId / MessagesKey (`xxhash32`) partitioning, 7 polling strategies, idempotent producer epoch fencing + dedup, cooperative consumer group rebalancing + generation fencing. |

## Quickstart

```bash
# Run lockfile check, audit, 15 unit tests, zero-warning -O2 build, 100% full-platform E2E + 3-node cluster E2E, and 10-spec TLA+ verification
make all

# Individual targets
make test          # 15 unit tests across domain, infrastructure, application, interfaces
make build         # Compile ./build/kmq (-O2, 0 warnings)
make e2e           # Live multi-protocol E2E + 3-node cluster/auto-failover E2E + 100% surface coverage audit (>=95% gate)
make e2e-cluster   # Live 3-node VSR replication, follower fencing, SIGKILL manual & auto-failover, returning-node catch-up, quorum loss
make e2e-coverage  # Full-platform surface coverage ledger (52/52 HTTP, 61/61 VSR, 21/21 CLI, 21/21 Engine/Security/Chaos = 100.0%)
make verify        # 10 TLA+ specs / 38 invariants (Base + +1 + 38/38 mutants + 0 escape hatches)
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

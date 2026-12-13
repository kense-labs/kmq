# KMQ Architecture

KMQ is a **100% Pure-K** equivalent implementation of **Apache Iggy (`0.12.1-edge.5`)** designed with a strict **4-Layer KBoot Domain-Driven Design (DDD)** architecture, zero C shims, zero Rust, and zero OpenSSL.

## 1. Strict 4-Layer DDD Dependency Flow

```mermaid
flowchart TD
    I["Interfaces Layer (src/interfaces/)<br/>http_router.k · binary_router.k · client_sdk.k · cli.k"]
    A["Application Layer (src/application/)<br/>identity_service.k · topology_service.k · consumer_group_service.k · messaging_service.k · system_service.k"]
    D["Domain Layer (src/domain/) — 100% PURE (Zero I/O, SQL, HTTP, OS/FFI)<br/>identity_ctx.k · stream_ctx.k · message_ctx.k · consumer_group_ctx.k · cluster_ctx.k · wire_ctx.k"]
    F["Infrastructure Layer (src/infrastructure/)<br/>crypto_kmq.k · schema.k · segment_store.k · hot_engine.k · net_transport.k · vsr_replicator.k"]

    I --> A
    I --> F
    I --> D
    A --> D
    A --> F
    F --> D
```

### Layer Purity Rules
- **`src/domain/`**: Strictly pure value objects, aggregates, entities, domain invariants, hashing (`xxhash32`, `xxhash3_64`), and wire/batch binary codecs. Zero filesystem, zero SQLite, zero sockets, zero OS/FFI calls.
- **`src/infrastructure/`**: Concrete adapters for cryptography (`SHA-1`, `PBKDF2-SHA256`, `HS256 JWT`, `KMQE1` Encrypt-then-MAC), SQLite3 WAL metadata & `kboot_ddd` Outbox persistence, Apache Iggy segment `.log`/`.index` disk engine with bounded streaming indexed cold reader & uncommitted-tail truncation (`segment_store.k`), the write-through hot zero-copy engine (`hot_engine.k`: 2×32 MiB double-buffered canonical batch slab, O(1) hash + LRU across 256 hot partitions, 512 KiB coalescing log buffer, configurable `--fsync-mode`, backpressure rate-limiter, zero-copy JWT/User/Topic/VSR caches), Pure-K TLS 1.3 (with zero-downtime cert hot-reload) / HTTP 1.1 / TCP VSR / RFC 6455 WebSocket transport, and multi-node physical TCP VSR replication + quorum `vote_view` RPC (`vsr_replicator.k`).
- **`src/application/`**: Transactional CQRS Command/Query handlers orchestrating Domain invariants and Infrastructure adapters inside SQLite `BEGIN IMMEDIATE` transactions with `UnitOfWork` and Outbox commits.
- **`src/interfaces/`**: Multi-protocol transport routers (HTTP REST `:3000`, TCP 256B VSR `:8090`, WebSocket VSR `:8092`), Pure-K TCP client SDK, and `cordis_cli` CLI / async reactor.

## 2. Bounded Contexts

| Bounded Context | Domain Module | Application Service | Core Responsibilities & Invariants |
| :--- | :--- | :--- | :--- |
| **Identity & Access** | `src/domain/identity_ctx.k` | `src/application/identity_service.k` | Iggy error codes + HTTP status map, Users, 10 global + 6 stream + 4 topic RBAC permissions, HS256 JWT (revocation + `access_revision`), PAT (`iggy_pat_...`), secure root bootstrap. |
| **Stream Topology** | `src/domain/stream_ctx.k` | `src/application/topology_service.k` | Streams, Topics, Partitions, `xxhash32` / `xxhash3_64`, `Partitioning` (`Balanced`/`PartitionId`/`MessagesKey`), sealed-only `DeleteSegments`, retention sweep. |
| **Messaging & Log** | `src/domain/message_ctx.k` | `src/application/messaging_service.k` | Flat-arena `MessageList`, 256B `BatchHeader` + 48B `BatchMessageHeader`, 7 `PollingStrategy` kinds, idempotent producer epoch fencing + sequence dedup, deferred poll registry & wakeup. |
| **Consumer Groups** | `src/domain/consumer_group_ctx.k` | `src/application/consumer_group_service.k` | Consumer Groups, deterministic cooperative rebalancing, monotonic group generation, stale-generation fencing (`ERR_STALE_MEMBER_GENERATION = 5006`), bounded consumer offsets. |
| **Cluster & VSR** | `src/domain/cluster_ctx.k` | `src/application/system_service.k` | Cluster identity & nodes, VSR metadata `view`/`op`/`commit` monotonicity, client session eviction & request ordering, `pg1_` pagination cursors, live stats & Prometheus `/metrics`. |
| **Wire Protocol** | `src/domain/wire_ctx.k` | `src/interfaces/binary_router.k` | 256B VSR `RequestHeader`/`ReplyHeader`/`EvictionHeader`, Result-Framed reply codec, 61 active command codes, 12 retired code rejection guards. |

## 3. On-Disk Persistence & Security

- **Segment Layout (Apache Iggy compatible)**:
  `{data_dir}/streams/{stream_id}/topics/{topic_id}/partitions/{partition_id}/{start_offset:020}.log` & `.index`
- **24-Byte Sparse Index**: `(offset: u64 LE, timestamp: u64 LE, position: u64 LE)` enabling binary-search offset seeks.
- **Bitrot & Crash Safety**: Every batch carries `XxHash3_64` header & payload checksums verified on every read; startup runs `recover_segment_tail` to atomically truncate any torn tail and rebuild `.index`.
- **Encryption-at-Rest (`KMQE1`)**: Optional `KMQE1SEG` authenticated segment framing (SHA-256-CTR + Encrypt-then-MAC HMAC-SHA256); zero plaintext on disk when enabled.
- **Transport Security**: Pure-K ECDSA P-256 X.509v3 PKI & TLS 1.3 (`vendor/k-crypto-tls`) for HTTPS (`:3000`) and TLS VSR.

## 4. Formal Verification (TLA+ / TLC)

All 13 specifications under `specs/tla/` are code-anchored to git commits (`127823fb00df` / `dcbbdcecfcc5` / `6eb8862d083b` / `6e91a407e8dc` / `dc9e9b04335c`) via `anchors.sh`, exhaustively verified with deadlock checking enabled at both **Base** and **`+1` Larger** bounds (`model-check-design.sh`), proven non-vacuous via **50/50** planted able-to-fail mutants (`able-to-fail.sh`), and audited for **0 escape hatches** (`escape-hatches.sh`).

| # | TLA+ Spec | Invariants | Base Distinct States | `+1` Distinct States | Mutants Killed |
| :-: | :--- | :-: | :-: | :-: | :-: |
| 1 | `PartitionLogAndSegmentRoll.tla` | 4 | 5 | 9 | 4/4 |
| 2 | `IdempotentProducerDedup.tla` | 3 | 9 | 34 | 3/3 |
| 3 | `ConsumerGroupRebalanceFencing.tla` | 4 | 38 | 1,562 | 4/4 |
| 4 | `ConsumerOffsetMonotonicityAndCommit.tla` | 3 | 10 | 42 | 3/3 |
| 5 | `DeferredPollLifecycle.tla` | 4 | 110 | 1,196 | 4/4 |
| 6 | `VsrMetadataConsensusAndSession.tla` | 4 | 128 | 1,792 | 4/4 |
| 7 | `AuthJwtPatAndRbacSafety.tla` | 4 | 119 | 22,033 | 4/4 |
| 8 | `SegmentBitrotAndCrashRecovery.tla` | 4 | 66 | 132 | 4/4 |
| 9 | `MultiNodeVsrReplicationAndFailover.tla` | 4 | 46 | 176 | 4/4 |
| 10 | `AutoElectionAndNodeCatchUp.tla` | 4 | 75 | 791 | 4/4 |
| 11 | `HotCacheCoherencyAndLogRecovery.tla` | 4 | 60 | 158 | 4/4 |
| 12 | `VsrQuorumViewChangeAndFencing.tla` | 4 | 6,404 | 59,778 | 4/4 |
| 13 | `DurabilityFsyncAndBackpressure.tla` | 4 | 72 | 140 | 4/4 |
| **Total** | **13 Specs** | **50** | **7,142** | **87,843** | **50/50** |

# KMQ Architecture

KMQ is a **100% Pure-K** equivalent implementation of **Apache Iggy (`0.12.1-edge.5`)** designed with a strict **4-Layer KBoot Domain-Driven Design (DDD)** architecture, zero C shims, zero Rust, and zero OpenSSL.

## 1. Strict 4-Layer DDD Dependency Flow

```mermaid
flowchart TD
    I["Interfaces Layer (src/interfaces/)<br/>http_router.k · binary_router.k · client_sdk.k · cli.k"]
    A["Application Layer (src/application/)<br/>broker_runtime.k · identity_service.k · topology_service.k · consumer_group_service.k · messaging_service.k · system_service.k"]
    D["Domain Layer (src/domain/) — 100% PURE (Zero I/O, SQL, HTTP, OS/FFI)<br/>identity_ctx.k · stream_ctx.k · message_ctx.k · consumer_group_ctx.k · cluster_ctx.k · wire_ctx.k"]
    F["Infrastructure Layer (src/infrastructure/)<br/>crypto_kmq.k · schema.k · metadata_store.k · segment_store.k · hot_engine.k · net_transport.k · vsr_replicator.k"]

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
- **`src/interfaces/`**: Multi-protocol transport routers (HTTP REST `:3000`, TCP 256B VSR `:8090`, WebSocket VSR `:8092`), Pure-K TCP client SDK, and `kcli` CLI / async reactor.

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
- `schema::BrokerStore` owns the SQLite connections and holds an immediate SQLite transaction on a separate `kmq.lock` file before it opens `meta.db`. This prevents two brokers using the same data directory from maintaining competing write buffers. A killed process releases the lock. Keep this file in place while the server runs.
- `hot_engine` retains pending buffers, index updates and metadata until each step succeeds. A failed flush blocks eviction, snapshot publication and ballot decisions that rely on that checkpoint. The `always` mode syncs the log before atomically replacing its commit marker.
- Startup verifies active segments against SQLite sizes, message counts and synced lengths. A missing key, failed authentication, invalid frame or loss of checkpointed bytes stops startup. A short uncommitted suffix may be removed. Indexes are derived and can be rebuilt before SQLite publishes segment and partition rows in one transaction. File repair and SQL publication are separate operations, so restart must safely repeat them. Sealed segments are checked on cold reads.
- Topic quota and roll decisions use the exact encrypted frame that will be stored. Index appends require aligned entries, and the broker retains unflushed entries on error.
- `metadata_store` checks SQLite binding, execution and affected rows for checkpoint and view updates. Both decoded and direct poll paths use its offset writer. A failed auto-commit returns an error.
- Idempotent sends stage their producer row in a transaction before log I/O. The broker syncs the frame and commit marker, then commits the row. If commit fails the partition requires recovery. At startup the broker replays producer records beyond the previous checkpoint in the same transaction as the partition metadata. This covers a crash between log sync and SQLite commit.
- Password and PAT registration publish a session only after the row and metadata operation commit. Disconnected clients awaiting cleanup are marked evicted. The cleaner retries them. Startup removes stale transport sessions and group assignments, advancing the generation of each affected group once.
- A deletion removes metadata and queues numeric identifiers in `kmq_pending_deletions` within one SQLite transaction. `segment_gc` checks for live references under a writer lock, unlinks the requested files and acknowledges cleanup. Startup and retention retry pending work. Reused partitions must have an unoccupied path. An empty partition creates files on its first append.
- `broker_runtime` shares node role and replication decisions between the HTTP and binary routers. The CLI opens the store before starting its listeners, and commits startup only after binding the configured sockets in the native reactor. The KBoot reactor binds its own HTTP listener.
- Optional `KMQE1SEG` framing authenticates encrypted segment data. HTTPS uses TLS 1.3 via `kense-labs/k-crypto-tls` on port 3443 when enabled. The TCP and WebSocket VSR listeners require a protected network.

## 4. Formal verification

`make verify-recovery` runs TLC on four models in `specs/recovery/` and translates K and embedded SQL guards into Z3 queries. Every anchored file is checked against `anchors.sha256` before either solver runs. Review changed source and the property correspondence before updating hashes.

The recovery model varies the verified prefix, both checkpoints, authentication, and transaction success independently. It explores 3,210 distinct states for up to four batches. Each of the two invariants and the liveness property has a separate mutant with a required counterexample and an empty TLC queue. `ProducerRecovery` checks a single partition with two producers, a fixed epoch, four attempts and three sequence numbers. Its 1,164 distinct states cover rejected writes, acknowledgements after sync, interrupted commits and replay. Its three invariants and one liveness property each have an independent, fully explored counterexample.

`FileReclamation` explores 5,184 distinct states across three paths, three generations per path and two transient failures. It checks that live files survive, detached files remain scheduled and paths cannot be reused until acknowledgment. Cleanup must finish under weak fairness and bounded failures. All four properties have separate counterexamples with an empty TLC queue.

`SessionRecovery` explores 645 distinct states for three clients, one group, five operations and two transient startup failures. It checks that authenticated connections and assignments have stored client rows, that recovery fences lost assignments, and that recovery terminates under weak fairness. Each of its four properties has an independent counterexample.

The first three Z3 proofs cover `covers_checkpoint` and `can_grant_view_vote` across their full input widths, and the embedded SQL in `retire_segment_tx` for nonnegative signed 64-bit counts and sizes. Each has three independently checked counterexamples. A fourth proof checks that every signed SQLite value accepted by `valid_allocated_id` yields a nonzero, lossless unsigned 32-bit wire identifier. Removing either bound independently produces a counterexample. The stream, topic, user, client and consumer group allocators share this guard and check the current counter when reserving a value. These results cover the stated guards and bounded models. They do not establish whole-program refinement or physical storage durability.

`make verify-ci` also checks both sizes of the following 13 models, their historical code anchors, the unchanged model files, and 50 exact invariant failures. `make verify` runs the local model-check-design toolchain, including its action and escape-hatch audits.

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

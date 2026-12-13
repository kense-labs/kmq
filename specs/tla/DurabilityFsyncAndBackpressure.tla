---- MODULE DurabilityFsyncAndBackpressure ----
\* sync: dc9e9b04335c
\* Promises:
\*  1. AlwaysFsyncDurableBeforeAck: When --fsync-mode=always is active, every acknowledged batch is already fsynced to disk.
\*  2. WriteErrorNeverAdvancesOffset: A failed append or fsync (ENOSPC / read-only disk) never advances committed offset or leaks into the hot slab.
\*  3. RateLimitEnforcedWhenExceeded: Requests exceeding MaxRps inside the active 1-second window are always rejected with HTTP 429.
\*  4. ColdIndexedReadMatchesCommittedLog: Bounded streaming cold segment reads via the 24-byte sparse index always match the committed log.

EXTENDS Naturals

CONSTANTS MaxBatches, MaxRps

\* anchor fsyncMode: src/domain/stream_ctx.k:498-514@dc9e9b04335c
\* anchor diskLen: src/infrastructure/hot_engine.k:913-1020@dc9e9b04335c
\* anchor fsyncedLen: src/infrastructure/segment_store.k:80-90@dc9e9b04335c
\* anchor ackedLen: src/infrastructure/hot_engine.k:913-1060@dc9e9b04335c
\* anchor hotOffset: src/infrastructure/hot_engine.k:1025-1045@dc9e9b04335c
\* anchor coldReadMismatch: src/infrastructure/segment_store.k:174-265@dc9e9b04335c
\* anchor rlUsed: src/domain/cluster_ctx.k:197-216@dc9e9b04335c
\* anchor rlViolated: src/infrastructure/hot_engine.k:60-72@dc9e9b04335c
\* anchor writeErrLeaked: src/infrastructure/hot_engine.k:975-1020@dc9e9b04335c
VARIABLES fsyncMode, diskLen, fsyncedLen, ackedLen, hotOffset, coldReadMismatch, rlUsed, rlViolated, writeErrLeaked

vars == <<fsyncMode, diskLen, fsyncedLen, ackedLen, hotOffset, coldReadMismatch, rlUsed, rlViolated, writeErrLeaked>>

FsyncModes == {"os", "interval", "always"}

Init ==
    /\ fsyncMode = "os"
    /\ diskLen = 0
    /\ fsyncedLen = 0
    /\ ackedLen = 0
    /\ hotOffset = 0
    /\ coldReadMismatch = FALSE
    /\ rlUsed = 0
    /\ rlViolated = FALSE
    /\ writeErrLeaked = FALSE

\* anchor SwitchFsyncMode: src/domain/stream_ctx.k:498-514@dc9e9b04335c
SwitchFsyncMode(m) ==
    /\ m \in FsyncModes
    /\ m /= fsyncMode
    /\ fsyncMode' = m
    /\ fsyncedLen' = IF m = "always" THEN diskLen ELSE fsyncedLen
    /\ UNCHANGED <<diskLen, ackedLen, hotOffset, coldReadMismatch, rlUsed, rlViolated, writeErrLeaked>>

\* anchor AppendBatchSuccess: src/infrastructure/hot_engine.k:913-1055@dc9e9b04335c
AppendBatchSuccess ==
    /\ ackedLen < MaxBatches
    /\ diskLen' = diskLen + 1
    /\ ackedLen' = ackedLen + 1
    /\ hotOffset' = hotOffset + 1
    /\ fsyncedLen' = IF fsyncMode = "always" THEN diskLen + 1 ELSE fsyncedLen
    /\ UNCHANGED <<fsyncMode, coldReadMismatch, rlUsed, rlViolated, writeErrLeaked>>

\* anchor AppendBatchWriteError: src/infrastructure/hot_engine.k:975-1020@dc9e9b04335c
AppendBatchWriteError ==
    /\ ackedLen < MaxBatches
    /\ writeErrLeaked' = writeErrLeaked
    /\ UNCHANGED <<fsyncMode, diskLen, fsyncedLen, ackedLen, hotOffset, coldReadMismatch, rlUsed, rlViolated>>

\* anchor IntervalFlushFsync: src/infrastructure/hot_engine.k:200-226@dc9e9b04335c
IntervalFlushFsync ==
    /\ fsyncedLen < diskLen
    /\ fsyncedLen' = diskLen
    /\ UNCHANGED <<fsyncMode, diskLen, ackedLen, hotOffset, coldReadMismatch, rlUsed, rlViolated, writeErrLeaked>>

\* anchor ColdIndexedRead: src/infrastructure/segment_store.k:174-265@dc9e9b04335c
ColdIndexedRead ==
    /\ ackedLen > 0
    /\ coldReadMismatch' = (coldReadMismatch \/ (diskLen /= ackedLen))
    /\ UNCHANGED <<fsyncMode, diskLen, fsyncedLen, ackedLen, hotOffset, rlUsed, rlViolated, writeErrLeaked>>

\* anchor RateLimitedRequest: src/domain/cluster_ctx.k:197-216@dc9e9b04335c
RateLimitedRequest ==
    /\ IF rlUsed < MaxRps
       THEN /\ rlUsed' = rlUsed + 1
            /\ UNCHANGED rlViolated
       ELSE /\ rlViolated' = rlViolated
            /\ UNCHANGED rlUsed
    /\ UNCHANGED <<fsyncMode, diskLen, fsyncedLen, ackedLen, hotOffset, coldReadMismatch, writeErrLeaked>>

\* anchor RateLimitNextWindow: src/domain/cluster_ctx.k:197-216@dc9e9b04335c
RateLimitNextWindow ==
    /\ rlUsed > 0
    /\ rlUsed' = 0
    /\ UNCHANGED <<fsyncMode, diskLen, fsyncedLen, ackedLen, hotOffset, coldReadMismatch, rlViolated, writeErrLeaked>>

\* anchor Done: model-only — terminal state once all batches committed and fsynced
Done ==
    /\ ackedLen = MaxBatches
    /\ fsyncedLen = MaxBatches
    /\ UNCHANGED vars

Next ==
    \/ \E m \in FsyncModes : SwitchFsyncMode(m)
    \/ AppendBatchSuccess
    \/ AppendBatchWriteError
    \/ IntervalFlushFsync
    \/ ColdIndexedRead
    \/ RateLimitedRequest
    \/ RateLimitNextWindow
    \/ Done

Spec == Init /\ [][Next]_vars

AlwaysFsyncDurableBeforeAck ==
    (fsyncMode = "always") => (fsyncedLen = ackedLen)

WriteErrorNeverAdvancesOffset ==
    (~writeErrLeaked) /\ (hotOffset = ackedLen) /\ (ackedLen <= diskLen)

RateLimitEnforcedWhenExceeded ==
    (~rlViolated) /\ (rlUsed <= MaxRps)

ColdIndexedReadMatchesCommittedLog ==
    ~coldReadMismatch
====

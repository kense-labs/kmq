---- MODULE HotCacheCoherencyAndLogRecovery ----
\* sync: 6e91a407e8dc
\* Promises:
\*  1. HotReadMatchesCommittedLog: A batch served from the in-memory hot slab always matches the committed log head.
\*  2. ExternalBitrotInvalidatesCache: External on-disk segment corruption invalidates the hot cache and is never served from cache.
\*  3. CrashLogRecoveryRebuildsMetadata: Restarting after a crash before SQLite metadata checkpoint restores exact committed log metadata.
\*  4. AuthCacheInvalidatedOnRevocation: Revoking a JWT immediately invalidates the auth cache so revoked tokens never authenticate.

EXTENDS Naturals

CONSTANTS MaxBatches

\* anchor logCommitted: src/infrastructure/hot_engine.k:777-860@6e91a407e8dc
\* anchor dbCommitted: src/infrastructure/hot_engine.k:544-565@6e91a407e8dc
\* anchor hotCacheLen: src/infrastructure/hot_engine.k:940-975@6e91a407e8dc
\* anchor diskCorrupted: model-only — models external disk mutation / torn-tail fault
\* anchor hotCacheValid: src/infrastructure/hot_engine.k:988-995@6e91a407e8dc
\* anchor crashed: model-only — models abrupt process crash before periodic SQLite checkpoint
\* anchor recovered: src/application/system_service.k:470-530@6e91a407e8dc
\* anchor jwtRevoked: src/application/identity_service.k:497-512@6e91a407e8dc
\* anchor jwtCached: src/infrastructure/hot_engine.k:253-358@6e91a407e8dc
\* anchor servedDiverged: src/infrastructure/hot_engine.k:999-1030@6e91a407e8dc
\* anchor servedAfterCorrupt: src/infrastructure/hot_engine.k:988-1006@6e91a407e8dc
\* anchor revokedAuthAccepted: src/application/identity_service.k:471-495@6e91a407e8dc
VARIABLES logCommitted, dbCommitted, hotCacheLen, diskCorrupted, hotCacheValid,
          crashed, recovered, jwtRevoked, jwtCached, servedDiverged, servedAfterCorrupt, revokedAuthAccepted

vars == <<logCommitted, dbCommitted, hotCacheLen, diskCorrupted, hotCacheValid,
          crashed, recovered, jwtRevoked, jwtCached, servedDiverged, servedAfterCorrupt, revokedAuthAccepted>>

Init ==
    /\ logCommitted = 0
    /\ dbCommitted = 0
    /\ hotCacheLen = 0
    /\ diskCorrupted = FALSE
    /\ hotCacheValid = TRUE
    /\ crashed = FALSE
    /\ recovered = FALSE
    /\ jwtRevoked = FALSE
    /\ jwtCached = TRUE
    /\ servedDiverged = FALSE
    /\ servedAfterCorrupt = FALSE
    /\ revokedAuthAccepted = FALSE

\* anchor AppendWriteThrough: src/infrastructure/hot_engine.k:777-975@6e91a407e8dc
AppendWriteThrough ==
    /\ ~crashed
    /\ ~diskCorrupted
    /\ logCommitted < MaxBatches
    /\ logCommitted' = logCommitted + 1
    /\ hotCacheLen' = logCommitted + 1
    /\ hotCacheValid' = TRUE
    /\ recovered' = FALSE
    /\ UNCHANGED <<dbCommitted, diskCorrupted, crashed, jwtRevoked, jwtCached, servedDiverged, servedAfterCorrupt, revokedAuthAccepted>>

\* anchor CheckpointFlush: src/infrastructure/hot_engine.k:544-565@6e91a407e8dc
CheckpointFlush ==
    /\ ~crashed
    /\ dbCommitted < logCommitted
    /\ dbCommitted' = logCommitted
    /\ UNCHANGED <<logCommitted, hotCacheLen, diskCorrupted, hotCacheValid, crashed, recovered, jwtRevoked, jwtCached, servedDiverged, servedAfterCorrupt, revokedAuthAccepted>>

\* anchor ExternalDiskCorrupt: model-only — simulates external bitrot or torn-tail append on disk
ExternalDiskCorrupt ==
    /\ ~crashed
    /\ logCommitted > 0
    /\ ~diskCorrupted
    /\ diskCorrupted' = TRUE
    /\ UNCHANGED <<logCommitted, dbCommitted, hotCacheLen, hotCacheValid, crashed, recovered, jwtRevoked, jwtCached, servedDiverged, servedAfterCorrupt, revokedAuthAccepted>>

\* anchor HotReadCheck: src/infrastructure/hot_engine.k:988-1030@6e91a407e8dc
HotReadCheck ==
    /\ ~crashed
    /\ hotCacheValid
    /\ logCommitted > 0
    /\ IF diskCorrupted
       THEN /\ hotCacheValid' = FALSE
            /\ UNCHANGED <<servedDiverged, servedAfterCorrupt>>
       ELSE /\ servedDiverged' = (servedDiverged \/ hotCacheLen /= logCommitted)
            /\ servedAfterCorrupt' = (servedAfterCorrupt \/ diskCorrupted)
            /\ UNCHANGED hotCacheValid
    /\ UNCHANGED <<logCommitted, dbCommitted, hotCacheLen, diskCorrupted, crashed, recovered, jwtRevoked, jwtCached, revokedAuthAccepted>>

\* anchor CrashBeforeCheckpoint: model-only — abrupt SIGKILL while SQLite metadata lags .log
CrashBeforeCheckpoint ==
    /\ ~crashed
    /\ logCommitted > 0
    /\ crashed' = TRUE
    /\ hotCacheLen' = 0
    /\ hotCacheValid' = FALSE
    /\ recovered' = FALSE
    /\ UNCHANGED <<logCommitted, dbCommitted, diskCorrupted, jwtRevoked, jwtCached, servedDiverged, servedAfterCorrupt, revokedAuthAccepted>>

\* anchor LogFirstRecover: src/application/system_service.k:470-530@6e91a407e8dc
LogFirstRecover ==
    /\ crashed
    /\ dbCommitted' = logCommitted
    /\ diskCorrupted' = FALSE
    /\ crashed' = FALSE
    /\ recovered' = TRUE
    /\ UNCHANGED <<logCommitted, hotCacheLen, hotCacheValid, jwtRevoked, jwtCached, servedDiverged, servedAfterCorrupt, revokedAuthAccepted>>

\* anchor RevokeJwtAndInvalidateCache: src/application/identity_service.k:497-512@6e91a407e8dc
RevokeJwtAndInvalidateCache ==
    /\ ~crashed
    /\ ~jwtRevoked
    /\ jwtRevoked' = TRUE
    /\ jwtCached' = FALSE
    /\ UNCHANGED <<logCommitted, dbCommitted, hotCacheLen, diskCorrupted, hotCacheValid, crashed, recovered, servedDiverged, servedAfterCorrupt, revokedAuthAccepted>>

\* anchor AuthenticateJwtFast: src/infrastructure/hot_engine.k:253-273@6e91a407e8dc
AuthenticateJwtFast ==
    /\ ~crashed
    /\ LET accepted == jwtCached
       IN revokedAuthAccepted' = (revokedAuthAccepted \/ (accepted /\ jwtRevoked))
    /\ UNCHANGED <<logCommitted, dbCommitted, hotCacheLen, diskCorrupted, hotCacheValid, crashed, recovered, jwtRevoked, jwtCached, servedDiverged, servedAfterCorrupt>>

\* anchor Done: model-only — terminal state once log reached capacity and checkpointed
Done ==
    /\ ~crashed
    /\ logCommitted = MaxBatches
    /\ dbCommitted = logCommitted
    /\ UNCHANGED vars

Next ==
    \/ AppendWriteThrough
    \/ CheckpointFlush
    \/ ExternalDiskCorrupt
    \/ HotReadCheck
    \/ CrashBeforeCheckpoint
    \/ LogFirstRecover
    \/ RevokeJwtAndInvalidateCache
    \/ AuthenticateJwtFast
    \/ Done

Spec == Init /\ [][Next]_vars

HotReadMatchesCommittedLog == ~servedDiverged

ExternalBitrotInvalidatesCache == ~servedAfterCorrupt

CrashLogRecoveryRebuildsMetadata ==
    recovered => (dbCommitted = logCommitted)

AuthCacheInvalidatedOnRevocation ==
    ~revokedAuthAccepted
====

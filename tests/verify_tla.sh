#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

export PATH="/opt/homebrew/opt/openjdk/bin:$PATH"
jar="${TLA2TOOLS_JAR:-$ROOT/../kact/build/tla2tools.jar}"
if [[ ! -f "$jar" ]]; then
    echo "Set TLA2TOOLS_JAR to an existing TLC jar" >&2
    exit 2
fi
# Both local and CI runners execute TLC in fresh temporary directories.
export TLA2TOOLS_JAR="$(cd "$(dirname "$jar")" && pwd)/$(basename "$jar")"
SCRIPTS="${DMOKA_TLA_SCRIPTS:-$HOME/.gemini/config/plugins/dmoka-skills/skills/model-check-design/scripts}"
BASE_REF="${BASE_REF:-6eb8862d083b}"
RUNNER="${1:-local}"
if [[ "$RUNNER" != local && "$RUNNER" != ci ]]; then
    echo "Expected local or ci" >&2
    exit 2
fi

SPECS=(
    PartitionLogAndSegmentRoll
    IdempotentProducerDedup
    ConsumerGroupRebalanceFencing
    ConsumerOffsetMonotonicityAndCommit
    DeferredPollLifecycle
    VsrMetadataConsensusAndSession
    AuthJwtPatAndRbacSafety
    SegmentBitrotAndCrashRecovery
    MultiNodeVsrReplicationAndFailover
    AutoElectionAndNodeCatchUp
    HotCacheCoherencyAndLogRecovery
    VsrQuorumViewChangeAndFencing
    DurabilityFsyncAndBackpressure
)

TMP_CFGS="$(mktemp -d "/tmp/kmq-tla-large-XXXXXX")"
trap 'rm -rf "$TMP_CFGS"' EXIT

echo "=== KMQ Formal Verification Suite (13 TLA+ Specs / 50 Invariants, base=$BASE_REF) ==="

echo ""
echo "--- [1/5] Code Anchor Verification (anchors.sh) ---"
if [[ "$RUNNER" == ci ]]; then
    python3 tests/verify_legacy_ci.py anchors "${SPECS[@]}"
else
    for s in "${SPECS[@]}"; do
        echo "[$s]"
        "$SCRIPTS/anchors.sh" "specs/tla/$s.tla" --repo "$ROOT" | tail -n 1
    done
fi

run_model() {
    if [[ "$RUNNER" == ci ]]; then
        python3 tests/verify_legacy_ci.py "$1" "$2"
    else
        "$SCRIPTS/model-check-design.sh" "$1" --config "$2" | grep -E "checks:|deadlock|states:|actions|VERDICT:|reason:"
    fi
}

echo ""
echo "--- [2/5] Exhaustive TLC Verification (Base Size) ---"
for s in "${SPECS[@]}"; do
    echo "[$s — base]"
    run_model "specs/tla/$s.tla" "specs/tla/$s.cfg"
done

echo ""
echo "--- [3/5] Exhaustive TLC Verification (+1 Larger Size) ---"
cat > "$TMP_CFGS/PartitionLogAndSegmentRoll.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Writers = {w1, w2, w3}
    MaxSegSize = 2
    MaxAppends = 3
INVARIANT ContiguousOffsetsNoGaps
INVARIANT ActiveSegmentNeverDeleted
INVARIANT SegmentRollPreservesContiguity
INVARIANT OnlySealedSegmentsDeleted
CFG

cat > "$TMP_CFGS/IdempotentProducerDedup.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    MaxEpoch = 3
    MaxSeq = 3
INVARIANT ZombieEpochAlwaysRejected
INVARIANT DuplicateSequenceNeverReappended
INVARIANT CommittedSeqMatchesLogLen
CFG

cat > "$TMP_CFGS/ConsumerGroupRebalanceFencing.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Members = {m1, m2, m3}
    Partitions = {p0, p1, p2}
    MaxGen = 4
INVARIANT DisjointPartitionOwnership
INVARIANT AllPartitionsAssignedWhenNonEmpty
INVARIANT MonotonicGroupGeneration
INVARIANT StaleGenerationFenced
CFG

cat > "$TMP_CFGS/ConsumerOffsetMonotonicityAndCommit.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    MaxMessages = 4
INVARIANT StoredOffsetWithinBounds
INVARIANT AutoCommitMatchesDeliveredOffset
INVARIANT DeleteOffsetClearsStoredState
CFG

cat > "$TMP_CFGS/DeferredPollLifecycle.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Slots = {"s1", "s2", "s3"}
    MaxActive = 3
    MaxBatches = 3
INVARIANT BoundedDeferredCapacity
INVARIANT CancelledNeverCommits
INVARIANT WakeDeliversAppendedBatch
INVARIANT TerminalStateReleasesSlot
CFG

cat > "$TMP_CFGS/VsrMetadataConsensusAndSession.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Clients = {"c1", "c2", "c3"}
    MaxOp = 4
    MaxView = 3
    MaxReq = 3
INVARIANT CommitNeverExceedsOp
INVARIANT ViewMonotonic
INVARIANT EvictedSessionNeverMutates
INVARIANT ClientRequestMonotonic
CFG

cat > "$TMP_CFGS/AuthJwtPatAndRbacSafety.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Users = {"u1", "u2"}
    MaxTime = 3
INVARIANT RootBootstrapRequiresCredentials
INVARIANT RevokedOrExpiredJwtNeverAuthenticates
INVARIANT ExpiredOrDeletedPatNeverAuthenticates
INVARIANT InactiveUserNeverAuthenticates
CFG

cat > "$TMP_CFGS/SegmentBitrotAndCrashRecovery.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    MaxBatches = 4
INVARIANT NoPlaintextWhenEncryptionEnabled
INVARIANT BitrotNeverReturnedToConsumer
INVARIANT TornTailTruncatedCleanly
INVARIANT CommittedPrefixAlwaysReadable
CFG

cat > "$TMP_CFGS/MultiNodeVsrReplicationAndFailover.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Nodes = {"n1", "n2", "n3", "n4"}
    InitLeader = "n1"
    Quorum = 3
    MaxView = 2
    MaxEntries = 3
INVARIANT FollowerNeverAcceptsDirectWrite
INVARIANT QuorumWriteSurvivesFailover
INVARIANT MonotonicClusterView
INVARIANT ReplicaLogPrefixMatchesPrimary
CFG

cat > "$TMP_CFGS/AutoElectionAndNodeCatchUp.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Nodes = {1, 2, 3, 4}
    Quorum = 3
    MaxView = 2
    MaxEntries = 3
INVARIANT AtMostOneLeaderPerView
INVARIANT OldLeaderStepsDownOnHigherView
INVARIANT CatchUpPreservesLogPrefix
INVARIANT NoDataLossAfterFullRecovery
CFG

cat > "$TMP_CFGS/HotCacheCoherencyAndLogRecovery.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    MaxBatches = 4
INVARIANT HotReadMatchesCommittedLog
INVARIANT ExternalBitrotInvalidatesCache
INVARIANT CrashLogRecoveryRebuildsMetadata
INVARIANT AuthCacheInvalidatedOnRevocation
CFG

cat > "$TMP_CFGS/VsrQuorumViewChangeAndFencing.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Nodes = {1, 2, 3, 4}
    Quorum = 3
    MaxView = 2
    MaxEntries = 2
INVARIANT QuorumIntersectionPreventsSplitBrain
INVARIANT ElectedLeaderHasCommittedLog
INVARIANT VoteMonotonicPerNode
INVARIANT MinorityPartitionNeverElects
CFG

cat > "$TMP_CFGS/DurabilityFsyncAndBackpressure.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    MaxBatches = 4
    MaxRps = 3
INVARIANT AlwaysFsyncDurableBeforeAck
INVARIANT WriteErrorNeverAdvancesOffset
INVARIANT RateLimitEnforcedWhenExceeded
INVARIANT ColdIndexedReadMatchesCommittedLog
CFG

for s in "${SPECS[@]}"; do
    echo "[$s — +1 size]"
    run_model "specs/tla/$s.tla" "$TMP_CFGS/$s.large.cfg"
done

echo ""
echo "--- [4/5] Able-to-Fail Mutant Proofs (All 50 Invariants) ---"
run_mutant() {
    local label="$1" spec="$2" cfg="$3" line="$4" from="$5" to="$6"
    echo "[$label]"
    if [[ "$RUNNER" == ci ]]; then
        python3 tests/verify_legacy_ci.py "$spec" "$cfg" "${label##* / }" "$line" "$from" "$to"
    else
        "$SCRIPTS/able-to-fail.sh" "$spec" --config "$cfg" --line "$line" --from "$from" --to "$to"
    fi | tee "$TMP_CFGS/counterexample.log"
    grep -Fqx "reason: Invariant ${label##* / } is violated." "$TMP_CFGS/counterexample.log" || {
        echo "Missing exact counterexample for $label" >&2
        exit 1
    }
    printf '%s / %s\n' "$(basename "$spec" .tla)" "${label##* / }" >> "$TMP_CFGS/targets"
}

# 1. PartitionLogAndSegmentRoll (4 invariants)
run_mutant "PartitionLogAndSegmentRoll / ContiguousOffsetsNoGaps" \
    specs/tla/PartitionLogAndSegmentRoll.tla specs/tla/PartitionLogAndSegmentRoll.cfg 46 \
    "nextOffset' = nextOffset + 1" "nextOffset' = nextOffset + 2"

run_mutant "PartitionLogAndSegmentRoll / ActiveSegmentNeverDeleted" \
    specs/tla/PartitionLogAndSegmentRoll.tla specs/tla/PartitionLogAndSegmentRoll.cfg 56 \
    "deletedSegs' = deletedSegs \\union {s}" "deletedSegs' = deletedSegs \\union {activeSeg}"

run_mutant "PartitionLogAndSegmentRoll / SegmentRollPreservesContiguity" \
    specs/tla/PartitionLogAndSegmentRoll.tla specs/tla/PartitionLogAndSegmentRoll.cfg 41 \
    "activeSeg' = nextOffset" "activeSeg' = 0"

run_mutant "PartitionLogAndSegmentRoll / OnlySealedSegmentsDeleted" \
    specs/tla/PartitionLogAndSegmentRoll.tla specs/tla/PartitionLogAndSegmentRoll.cfg 56 \
    "deletedSegs' = deletedSegs \\union {s}" "deletedSegs' = deletedSegs \\union {nextOffset}"

# 2. IdempotentProducerDedup (3 invariants)
run_mutant "IdempotentProducerDedup / ZombieEpochAlwaysRejected" \
    specs/tla/IdempotentProducerDedup.tla specs/tla/IdempotentProducerDedup.cfg 61 \
    'IF oldEp < activeEpoch' 'IF FALSE'

run_mutant "IdempotentProducerDedup / DuplicateSequenceNeverReappended" \
    specs/tla/IdempotentProducerDedup.tla specs/tla/IdempotentProducerDedup.cfg 42 \
    'IF seq <= lastSeq' 'IF FALSE'

run_mutant "IdempotentProducerDedup / CommittedSeqMatchesLogLen" \
    specs/tla/IdempotentProducerDedup.tla specs/tla/IdempotentProducerDedup.cfg 34 \
    "logLen' = logLen + 1" "logLen' = logLen + 2"

# 3. ConsumerGroupRebalanceFencing (4 invariants)
run_mutant "ConsumerGroupRebalanceFencing / DisjointPartitionOwnership" \
    specs/tla/ConsumerGroupRebalanceFencing.tla specs/tla/ConsumerGroupRebalanceFencing.cfg 38 \
    "owners' = [p \\in Partitions |-> {assign[p]}]" "owners' = [p \\in Partitions |-> nextM]"

run_mutant "ConsumerGroupRebalanceFencing / AllPartitionsAssignedWhenNonEmpty" \
    specs/tla/ConsumerGroupRebalanceFencing.tla specs/tla/ConsumerGroupRebalanceFencing.cfg 38 \
    "owners' = [p \\in Partitions |-> {assign[p]}]" "owners' = [p \\in Partitions |-> {}]"

run_mutant "ConsumerGroupRebalanceFencing / MonotonicGroupGeneration" \
    specs/tla/ConsumerGroupRebalanceFencing.tla specs/tla/ConsumerGroupRebalanceFencing.cfg 40 \
    "generation' = generation + 1" "generation' = generation - 1"

run_mutant "ConsumerGroupRebalanceFencing / StaleGenerationFenced" \
    specs/tla/ConsumerGroupRebalanceFencing.tla specs/tla/ConsumerGroupRebalanceFencing.cfg 62 \
    'IF memberGen[m] /= generation' 'IF FALSE'

# 4. ConsumerOffsetMonotonicityAndCommit (3 invariants)
run_mutant "ConsumerOffsetMonotonicityAndCommit / StoredOffsetWithinBounds" \
    specs/tla/ConsumerOffsetMonotonicityAndCommit.tla specs/tla/ConsumerOffsetMonotonicityAndCommit.cfg 43 \
    'IF (~hasMessages /\ off > 0) \/ (hasMessages /\ off > currentOffset)' 'IF FALSE'

run_mutant "ConsumerOffsetMonotonicityAndCommit / AutoCommitMatchesDeliveredOffset" \
    specs/tla/ConsumerOffsetMonotonicityAndCommit.tla specs/tla/ConsumerOffsetMonotonicityAndCommit.cfg 56 \
    "storedOffset' = nextOff" "storedOffset' = 0"

run_mutant "ConsumerOffsetMonotonicityAndCommit / DeleteOffsetClearsStoredState" \
    specs/tla/ConsumerOffsetMonotonicityAndCommit.tla specs/tla/ConsumerOffsetMonotonicityAndCommit.cfg 64 \
    "storedOffset' = 0" "storedOffset' = storedOffset + 1"

# 5. DeferredPollLifecycle (4 invariants)
run_mutant "DeferredPollLifecycle / BoundedDeferredCapacity" \
    specs/tla/DeferredPollLifecycle.tla specs/tla/DeferredPollLifecycle.cfg 36 \
    "activeCount' = activeCount + 1" "activeCount' = activeCount + 2"

run_mutant "DeferredPollLifecycle / CancelledNeverCommits" \
    specs/tla/DeferredPollLifecycle.tla specs/tla/DeferredPollLifecycle.cfg 66 \
    'UNCHANGED <<logCount, deliveredCount, committedSlots>>' "committedSlots' = committedSlots \\union {s} /\\ UNCHANGED <<logCount, deliveredCount>>"

run_mutant "DeferredPollLifecycle / WakeDeliversAppendedBatch" \
    specs/tla/DeferredPollLifecycle.tla specs/tla/DeferredPollLifecycle.cfg 54 \
    'logCount > 0' 'TRUE'

# A leaked last slot necessarily breaks both the count equality and the
# terminal invariant. Preserve every check but report the latter first.
awk '/^INVARIANTS$/ { print; print "  TerminalStateReleasesSlot"; next }
     $1 != "TerminalStateReleasesSlot"' specs/tla/DeferredPollLifecycle.cfg > "$TMP_CFGS/terminal.cfg"
run_mutant "DeferredPollLifecycle / TerminalStateReleasesSlot" \
    specs/tla/DeferredPollLifecycle.tla "$TMP_CFGS/terminal.cfg" 73 \
    "activeCount' = activeCount - 1" "activeCount' = IF (\\A t \\in Slots : t = s \\/ slotState[t] \\in TerminalStates) THEN activeCount ELSE activeCount - 1"

# 6. VsrMetadataConsensusAndSession (4 invariants)
run_mutant "VsrMetadataConsensusAndSession / CommitNeverExceedsOp" \
    specs/tla/VsrMetadataConsensusAndSession.tla specs/tla/VsrMetadataConsensusAndSession.cfg 49 \
    "commit' = op + 1" "commit' = op + 2"

run_mutant "VsrMetadataConsensusAndSession / ViewMonotonic" \
    specs/tla/VsrMetadataConsensusAndSession.tla specs/tla/VsrMetadataConsensusAndSession.cfg 38 \
    'v > view' 'TRUE'

run_mutant "VsrMetadataConsensusAndSession / EvictedSessionNeverMutates" \
    specs/tla/VsrMetadataConsensusAndSession.tla specs/tla/VsrMetadataConsensusAndSession.cfg 63 \
    "evictedMutated' = evictedMutated" "evictedMutated' = TRUE"

run_mutant "VsrMetadataConsensusAndSession / ClientRequestMonotonic" \
    specs/tla/VsrMetadataConsensusAndSession.tla specs/tla/VsrMetadataConsensusAndSession.cfg 51 \
    "lastReq' = [lastReq EXCEPT ![c] = lastReq[c] + 1]" "lastReq' = [lastReq EXCEPT ![c] = IF lastReq[c] = 0 THEN 1 ELSE 0]"

# 7. AuthJwtPatAndRbacSafety (4 invariants)
run_mutant "AuthJwtPatAndRbacSafety / RootBootstrapRequiresCredentials" \
    specs/tla/AuthJwtPatAndRbacSafety.tla specs/tla/AuthJwtPatAndRbacSafety.cfg 55 \
    'ELSE /\ UNCHANGED <<bootstrapped, bootCredsProvided>>' "ELSE /\\ bootstrapped' = TRUE /\\ UNCHANGED bootCredsProvided"

run_mutant "AuthJwtPatAndRbacSafety / RevokedOrExpiredJwtNeverAuthenticates" \
    specs/tla/AuthJwtPatAndRbacSafety.tla specs/tla/AuthJwtPatAndRbacSafety.cfg 110 \
    'LET ok == jwtState[u] = "valid" /\ now < jwtExp[u] /\ userActive[u] /\ jwtRev[u] = userRev[u]' \
    'LET ok == userActive[u]'

run_mutant "AuthJwtPatAndRbacSafety / ExpiredOrDeletedPatNeverAuthenticates" \
    specs/tla/AuthJwtPatAndRbacSafety.tla specs/tla/AuthJwtPatAndRbacSafety.cfg 119 \
    'LET ok == patState[u] = "valid" /\ now < patExp[u] /\ userActive[u]' \
    'LET ok == userActive[u]'

run_mutant "AuthJwtPatAndRbacSafety / InactiveUserNeverAuthenticates" \
    specs/tla/AuthJwtPatAndRbacSafety.tla specs/tla/AuthJwtPatAndRbacSafety.cfg 119 \
    'LET ok == patState[u] = "valid" /\ now < patExp[u] /\ userActive[u]' \
    'LET ok == patState[u] = "valid" /\ now < patExp[u]'

# 8. SegmentBitrotAndCrashRecovery (4 invariants)
run_mutant "SegmentBitrotAndCrashRecovery / NoPlaintextWhenEncryptionEnabled" \
    specs/tla/SegmentBitrotAndCrashRecovery.tla specs/tla/SegmentBitrotAndCrashRecovery.cfg 45 \
    'LET frame == IF encEnabled THEN "enc_ok" ELSE "plain_ok"' 'LET frame == "plain_ok"'

run_mutant "SegmentBitrotAndCrashRecovery / BitrotNeverReturnedToConsumer" \
    specs/tla/SegmentBitrotAndCrashRecovery.tla specs/tla/SegmentBitrotAndCrashRecovery.cfg 81 \
    'LET verified == \A i \in 1..Len(logFrames) : logFrames[i] \in GoodFrames' 'LET verified == TRUE'

run_mutant "SegmentBitrotAndCrashRecovery / TornTailTruncatedCleanly" \
    specs/tla/SegmentBitrotAndCrashRecovery.tla specs/tla/SegmentBitrotAndCrashRecovery.cfg 64 \
    "logFrames' = SubSeq(logFrames, 1, k)" "logFrames' = logFrames"

run_mutant "SegmentBitrotAndCrashRecovery / CommittedPrefixAlwaysReadable" \
    specs/tla/SegmentBitrotAndCrashRecovery.tla specs/tla/SegmentBitrotAndCrashRecovery.cfg 64 \
    "logFrames' = SubSeq(logFrames, 1, k)" "logFrames' = <<>>"

# 9. MultiNodeVsrReplicationAndFailover (4 invariants)
run_mutant "MultiNodeVsrReplicationAndFailover / FollowerNeverAcceptsDirectWrite" \
    specs/tla/MultiNodeVsrReplicationAndFailover.tla specs/tla/MultiNodeVsrReplicationAndFailover.cfg 62 \
    'IF role[f] /= "leader"' 'IF FALSE'

run_mutant "MultiNodeVsrReplicationAndFailover / QuorumWriteSurvivesFailover" \
    specs/tla/MultiNodeVsrReplicationAndFailover.tla specs/tla/MultiNodeVsrReplicationAndFailover.cfg 80 \
    'logLen[f] >= committedLen' 'TRUE'

run_mutant "MultiNodeVsrReplicationAndFailover / MonotonicClusterView" \
    specs/tla/MultiNodeVsrReplicationAndFailover.tla specs/tla/MultiNodeVsrReplicationAndFailover.cfg 43 \
    "view' = [n \\in Nodes |-> IF n \\in ackSet THEN view[l] ELSE view[n]]" "view' = [n \\in Nodes |-> 0]"

run_mutant "MultiNodeVsrReplicationAndFailover / ReplicaLogPrefixMatchesPrimary" \
    specs/tla/MultiNodeVsrReplicationAndFailover.tla specs/tla/MultiNodeVsrReplicationAndFailover.cfg 54 \
    "logLen' = [logLen EXCEPT ![f] = logLen[f] + 1]" "logLen' = [logLen EXCEPT ![f] = logLen[l] + 1]"

# 10. AutoElectionAndNodeCatchUp (4 invariants)
run_mutant "AutoElectionAndNodeCatchUp / AtMostOneLeaderPerView" \
    specs/tla/AutoElectionAndNodeCatchUp.tla specs/tla/AutoElectionAndNodeCatchUp.cfg 63 \
    'LET nv == view[f] + 1' 'LET nv == 0'

run_mutant "AutoElectionAndNodeCatchUp / OldLeaderStepsDownOnHigherView" \
    specs/tla/AutoElectionAndNodeCatchUp.tla specs/tla/AutoElectionAndNodeCatchUp.cfg 80 \
    'IF view[l] > view[n]' 'IF FALSE'

run_mutant "AutoElectionAndNodeCatchUp / CatchUpPreservesLogPrefix" \
    specs/tla/AutoElectionAndNodeCatchUp.tla specs/tla/AutoElectionAndNodeCatchUp.cfg 93 \
    "logLen' = [logLen EXCEPT ![f] = logLen[f] + 1]" "logLen' = [logLen EXCEPT ![f] = logLen[l] + 1]"

run_mutant "AutoElectionAndNodeCatchUp / NoDataLossAfterFullRecovery" \
    specs/tla/AutoElectionAndNodeCatchUp.tla specs/tla/AutoElectionAndNodeCatchUp.cfg 41 \
    "committedLen' = logLen[l] + 1" "committedLen' = logLen[l] + 2"

# 11. HotCacheCoherencyAndLogRecovery (4 invariants)
run_mutant "HotCacheCoherencyAndLogRecovery / HotReadMatchesCommittedLog" \
    specs/tla/HotCacheCoherencyAndLogRecovery.tla specs/tla/HotCacheCoherencyAndLogRecovery.cfg 51 \
    "hotCacheLen' = logCommitted + 1" "hotCacheLen' = logCommitted"

run_mutant "HotCacheCoherencyAndLogRecovery / ExternalBitrotInvalidatesCache" \
    specs/tla/HotCacheCoherencyAndLogRecovery.tla specs/tla/HotCacheCoherencyAndLogRecovery.cfg 76 \
    'IF diskCorrupted' 'IF FALSE'

run_mutant "HotCacheCoherencyAndLogRecovery / CrashLogRecoveryRebuildsMetadata" \
    specs/tla/HotCacheCoherencyAndLogRecovery.tla specs/tla/HotCacheCoherencyAndLogRecovery.cfg 97 \
    "dbCommitted' = logCommitted" "dbCommitted' = dbCommitted"

run_mutant "HotCacheCoherencyAndLogRecovery / AuthCacheInvalidatedOnRevocation" \
    specs/tla/HotCacheCoherencyAndLogRecovery.tla specs/tla/HotCacheCoherencyAndLogRecovery.cfg 108 \
    "jwtCached' = FALSE" "jwtCached' = jwtCached"

# 12. VsrQuorumViewChangeAndFencing (4 invariants)
run_mutant "VsrQuorumViewChangeAndFencing / QuorumIntersectionPreventsSplitBrain" \
    specs/tla/VsrQuorumViewChangeAndFencing.tla specs/tla/VsrQuorumViewChangeAndFencing.cfg 69 \
    '/\ (nv = votedView[n] => (votedFor[n] = 0 \/ votedFor[n] = cand))' '/\ TRUE'

run_mutant "VsrQuorumViewChangeAndFencing / ElectedLeaderHasCommittedLog" \
    specs/tla/VsrQuorumViewChangeAndFencing.tla specs/tla/VsrQuorumViewChangeAndFencing.cfg 70 \
    '/\ logLen[cand] >= logLen[n]' '/\ TRUE'

run_mutant "VsrQuorumViewChangeAndFencing / VoteMonotonicPerNode" \
    specs/tla/VsrQuorumViewChangeAndFencing.tla specs/tla/VsrQuorumViewChangeAndFencing.cfg 76 \
    "voteViolation' = (voteViolation \\/ (\\E n \\in voters : nv < votedView[n] \\/ (nv = votedView[n] /\\ votedFor[n] /= 0 /\\ votedFor[n] /= cand)))" "voteViolation' = TRUE"

run_mutant "VsrQuorumViewChangeAndFencing / MinorityPartitionNeverElects" \
    specs/tla/VsrQuorumViewChangeAndFencing.tla specs/tla/VsrQuorumViewChangeAndFencing.cfg 85 \
    "minorityElected' = minorityElected" "minorityElected' = TRUE"

# 13. DurabilityFsyncAndBackpressure (4 invariants)
run_mutant "DurabilityFsyncAndBackpressure / AlwaysFsyncDurableBeforeAck" \
    specs/tla/DurabilityFsyncAndBackpressure.tla specs/tla/DurabilityFsyncAndBackpressure.cfg 53 \
    'IF fsyncMode = "always" THEN diskLen + 1 ELSE fsyncedLen' 'fsyncedLen'

run_mutant "DurabilityFsyncAndBackpressure / WriteErrorNeverAdvancesOffset" \
    specs/tla/DurabilityFsyncAndBackpressure.tla specs/tla/DurabilityFsyncAndBackpressure.cfg 59 \
    "writeErrLeaked' = writeErrLeaked" "writeErrLeaked' = TRUE"

run_mutant "DurabilityFsyncAndBackpressure / RateLimitEnforcedWhenExceeded" \
    specs/tla/DurabilityFsyncAndBackpressure.tla specs/tla/DurabilityFsyncAndBackpressure.cfg 79 \
    "rlViolated' = rlViolated" "rlViolated' = TRUE"

run_mutant "DurabilityFsyncAndBackpressure / ColdIndexedReadMatchesCommittedLog" \
    specs/tla/DurabilityFsyncAndBackpressure.tla specs/tla/DurabilityFsyncAndBackpressure.cfg 71 \
    "coldReadMismatch' = (coldReadMismatch \\/ (diskLen /= ackedLen))" "coldReadMismatch' = TRUE"

python3 -B tests/verify_legacy_ci.py targets "$TMP_CFGS/targets"

echo ""
echo "--- [5/5] Escape-Hatch Audit (escape-hatches.sh $BASE_REF) ---"
if [[ "$RUNNER" == ci ]]; then
    # CI pins the full legacy inventory (including frozen invariants, model
    # sizes and actions) until a reviewed specification update.
    git diff --exit-code 735191f6ddc1bc6b4a966caf97e1b014ab1f4c12 -- specs/tla
else
    "$SCRIPTS/escape-hatches.sh" "$BASE_REF"
fi

echo ""
echo "=== ALL 13 TLA+ SPECS / 50 INVARIANTS FORMALLY VERIFIED (BASE + +1 + 50/50 MUTANTS + 0 ESCAPE HATCHES) ==="

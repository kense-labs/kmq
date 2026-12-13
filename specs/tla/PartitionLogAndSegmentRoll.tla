---- MODULE PartitionLogAndSegmentRoll ----
\* sync: 127823fb00df
\* Promises:
\*  1. ContiguousOffsetsNoGaps: Concurrent appends produce strictly contiguous offsets 0..nextOffset-1.
\*  2. ActiveSegmentNeverDeleted: Retention cleaner / DeleteSegments never deletes the active open segment.
\*  3. SegmentRollPreservesContiguity: Segment roll seals previous active segment and opens next at nextOffset.
\*  4. OnlySealedSegmentsDeleted: Every deleted segment was sealed prior to deletion.

EXTENDS Naturals, FiniteSets

CONSTANTS Writers, MaxSegSize, MaxAppends

\* anchor nextOffset: src/application/messaging_service.k:232@127823fb00df
\* anchor activeSeg: src/application/messaging_service.k:248@127823fb00df
\* anchor activeSize: src/application/messaging_service.k:254@127823fb00df
\* anchor sealedSegs: src/application/messaging_service.k:275@127823fb00df
\* anchor deletedSegs: src/application/topology_service.k:715@127823fb00df
\* anchor committedOffsets: src/application/messaging_service.k:308@127823fb00df
\* anchor appendsDone: model-only — finite append bound for exhaustive TLC check
\* anchor pc: model-only — writer progress into SQLite BEGIN IMMEDIATE append tx
VARIABLES nextOffset, activeSeg, activeSize, sealedSegs, deletedSegs, committedOffsets, appendsDone, pc

vars == <<nextOffset, activeSeg, activeSize, sealedSegs, deletedSegs, committedOffsets, appendsDone, pc>>

Init ==
    /\ nextOffset = 0
    /\ activeSeg = 0
    /\ activeSize = 0
    /\ sealedSegs = {}
    /\ deletedSegs = {}
    /\ committedOffsets = {}
    /\ appendsDone = 0
    /\ pc = [w \in Writers |-> "ready"]

\* anchor AppendTx: src/application/messaging_service.k:133-348@127823fb00df
AppendTx(w) ==
    /\ pc[w] = "ready"
    /\ appendsDone < MaxAppends
    /\ IF activeSize > 0 /\ activeSize + 1 > MaxSegSize
       THEN /\ sealedSegs' = sealedSegs \union {activeSeg}
            /\ activeSeg' = nextOffset
            /\ activeSize' = 1
       ELSE /\ UNCHANGED <<sealedSegs, activeSeg>>
            /\ activeSize' = activeSize + 1
    /\ committedOffsets' = committedOffsets \union {nextOffset}
    /\ nextOffset' = nextOffset + 1
    /\ appendsDone' = appendsDone + 1
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED deletedSegs

\* anchor DeleteSealedSegment: src/application/topology_service.k:694-769@127823fb00df
DeleteSealedSegment ==
    /\ \E s \in sealedSegs :
        /\ s /= activeSeg
        /\ sealedSegs' = sealedSegs \ {s}
        /\ deletedSegs' = deletedSegs \union {s}
        /\ UNCHANGED <<nextOffset, activeSeg, activeSize, committedOffsets, appendsDone, pc>>

\* anchor Done: model-only — terminal state when all writers finished and no sealed segments remain to delete
Done ==
    /\ (\A w \in Writers : pc[w] = "done")
    /\ sealedSegs = {}
    /\ UNCHANGED vars

Next ==
    \/ \E w \in Writers : AppendTx(w)
    \/ DeleteSealedSegment
    \/ Done

Spec == Init /\ [][Next]_vars

ContiguousOffsetsNoGaps ==
    /\ Cardinality(committedOffsets) = nextOffset
    /\ \A k \in 0..(nextOffset) : k < nextOffset => k \in committedOffsets

ActiveSegmentNeverDeleted == activeSeg \notin deletedSegs

SegmentRollPreservesContiguity ==
    /\ activeSeg <= nextOffset
    /\ \A s \in sealedSegs : s < activeSeg

OnlySealedSegmentsDeleted ==
    \A s \in deletedSegs : s < activeSeg
====

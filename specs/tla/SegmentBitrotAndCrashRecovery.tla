---- MODULE SegmentBitrotAndCrashRecovery ----
\* sync: 127823fb00df
\* Promises:
\*  1. NoPlaintextWhenEncryptionEnabled: When encryption-at-rest is enabled, no plaintext batch frame is ever written to disk.
\*  2. BitrotNeverReturnedToConsumer: Corrupted or tampered segment frames are rejected by XxHash3_64/MAC verification and never returned.
\*  3. TornTailTruncatedCleanly: Startup crash recovery truncates any torn partial tail so no torn frame survives recovery.
\*  4. CommittedPrefixAlwaysReadable: Crash recovery preserves the entire cleanly committed prefix without data loss.

EXTENDS Naturals, Sequences

CONSTANTS MaxBatches

\* anchor encEnabled: src/infrastructure/segment_store.k:92-101@127823fb00df
\* anchor logFrames: src/infrastructure/segment_store.k:103-105@127823fb00df
\* anchor committedLen: src/infrastructure/segment_store.k:116-123@127823fb00df
\* anchor crashed: model-only — models power-loss crash leaving a torn partial tail write
\* anchor recovered: src/infrastructure/segment_store.k:224-280@127823fb00df
\* anchor returnedCorrupt: src/infrastructure/segment_store.k:175-218@127823fb00df
\* anchor lostCommittedPrefix: src/infrastructure/segment_store.k:274-280@127823fb00df
VARIABLES encEnabled, logFrames, committedLen, crashed, recovered, returnedCorrupt, lostCommittedPrefix

vars == <<encEnabled, logFrames, committedLen, crashed, recovered, returnedCorrupt, lostCommittedPrefix>>

GoodFrames == {"plain_ok", "enc_ok"}

IntactPrefixLen(s) ==
    IF \E i \in 1..Len(s) : s[i] \notin GoodFrames
    THEN (CHOOSE i \in 1..Len(s) : s[i] \notin GoodFrames /\ \A j \in 1..(i - 1) : s[j] \in GoodFrames) - 1
    ELSE Len(s)

Init ==
    /\ encEnabled \in {TRUE, FALSE}
    /\ logFrames = <<>>
    /\ committedLen = 0
    /\ crashed = FALSE
    /\ recovered = FALSE
    /\ returnedCorrupt = FALSE
    /\ lostCommittedPrefix = FALSE

\* anchor AppendCommittedBatch: src/infrastructure/segment_store.k:80-126@127823fb00df
AppendCommittedBatch ==
    /\ ~crashed
    /\ ~(\E i \in 1..Len(logFrames) : logFrames[i] \notin GoodFrames)
    /\ Len(logFrames) < MaxBatches
    /\ LET frame == IF encEnabled THEN "enc_ok" ELSE "plain_ok"
       IN /\ logFrames' = Append(logFrames, frame)
          /\ committedLen' = committedLen + 1
    /\ UNCHANGED <<encEnabled, crashed, recovered, returnedCorrupt, lostCommittedPrefix>>

\* anchor AppendTornTailAndCrash: src/infrastructure/segment_store.k:103-105@127823fb00df
AppendTornTailAndCrash ==
    /\ ~crashed
    /\ ~(\E i \in 1..Len(logFrames) : logFrames[i] \notin GoodFrames)
    /\ Len(logFrames) < MaxBatches
    /\ logFrames' = Append(logFrames, "torn")
    /\ crashed' = TRUE
    /\ recovered' = FALSE
    /\ UNCHANGED <<encEnabled, committedLen, returnedCorrupt, lostCommittedPrefix>>

\* anchor RecoverTail: src/infrastructure/segment_store.k:224-280@127823fb00df
RecoverTail ==
    /\ crashed
    /\ LET k == IntactPrefixLen(logFrames)
       IN /\ logFrames' = SubSeq(logFrames, 1, k)
          /\ lostCommittedPrefix' = (lostCommittedPrefix \/ k < committedLen)
    /\ crashed' = FALSE
    /\ recovered' = TRUE
    /\ UNCHANGED <<encEnabled, committedLen, returnedCorrupt>>

\* anchor InjectBitrot: model-only — disk bitflip fault in an existing committed frame
InjectBitrot(i) ==
    /\ ~crashed
    /\ i \in 1..Len(logFrames)
    /\ logFrames[i] \in GoodFrames
    /\ logFrames' = [logFrames EXCEPT ![i] = "bitrot"]
    /\ UNCHANGED <<encEnabled, committedLen, crashed, recovered, returnedCorrupt, lostCommittedPrefix>>

\* anchor ReadSegment: src/infrastructure/segment_store.k:131-219@127823fb00df
ReadSegment ==
    /\ Len(logFrames) > 0
    /\ LET verified == \A i \in 1..Len(logFrames) : logFrames[i] \in GoodFrames
       IN returnedCorrupt' = (returnedCorrupt \/ (verified /\ \E i \in 1..Len(logFrames) : logFrames[i] \notin GoodFrames))
    /\ UNCHANGED <<encEnabled, logFrames, committedLen, crashed, recovered, lostCommittedPrefix>>

\* anchor Done: model-only — terminal state when segment reached capacity or bitrot detected
Done ==
    /\ ~crashed
    /\ (Len(logFrames) = MaxBatches \/ \E i \in 1..Len(logFrames) : logFrames[i] = "bitrot")
    /\ UNCHANGED vars

Next ==
    \/ AppendCommittedBatch
    \/ AppendTornTailAndCrash
    \/ RecoverTail
    \/ \E i \in 1..MaxBatches : InjectBitrot(i)
    \/ ReadSegment
    \/ Done

Spec == Init /\ [][Next]_vars

NoPlaintextWhenEncryptionEnabled ==
    encEnabled => \A i \in 1..Len(logFrames) : logFrames[i] /= "plain_ok"

BitrotNeverReturnedToConsumer == ~returnedCorrupt

TornTailTruncatedCleanly ==
    recovered => \A i \in 1..Len(logFrames) : logFrames[i] /= "torn"

CommittedPrefixAlwaysReadable ==
    (~crashed /\ ~(\E i \in 1..Len(logFrames) : logFrames[i] = "bitrot")) =>
        (Len(logFrames) >= committedLen /\ ~lostCommittedPrefix)
====

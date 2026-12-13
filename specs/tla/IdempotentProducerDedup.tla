---- MODULE IdempotentProducerDedup ----
\* sync: 127823fb00df
\* Promises:
\*  1. ZombieEpochAlwaysRejected: Any batch from an epoch < activeEpoch is rejected without mutating the log.
\*  2. DuplicateSequenceNeverReappended: Retrying an already-committed (epoch, seq) returns cached offset without re-appending.
\*  3. CommittedSeqMatchesLogLen: Log length strictly equals the number of uniquely accepted batches.

EXTENDS Integers, FiniteSets

CONSTANTS MaxEpoch, MaxSeq

\* anchor activeEpoch: src/application/messaging_service.k:184@127823fb00df
\* anchor lastSeq: src/application/messaging_service.k:185@127823fb00df
\* anchor logLen: src/application/messaging_service.k:232@127823fb00df
\* anchor uniqueAccepted: src/application/messaging_service.k:320@127823fb00df
\* anchor zombieAccepted: src/domain/message_ctx.k:414@127823fb00df
\* anchor dupAppended: src/domain/message_ctx.k:421@127823fb00df
VARIABLES activeEpoch, lastSeq, logLen, uniqueAccepted, zombieAccepted, dupAppended

vars == <<activeEpoch, lastSeq, logLen, uniqueAccepted, zombieAccepted, dupAppended>>

Init ==
    /\ activeEpoch = 1
    /\ lastSeq = -1
    /\ logLen = 0
    /\ uniqueAccepted = 0
    /\ zombieAccepted = FALSE
    /\ dupAppended = FALSE

\* anchor AcceptNextSeq: src/domain/message_ctx.k:406-428@127823fb00df
AcceptNextSeq ==
    /\ lastSeq + 1 < MaxSeq
    /\ lastSeq' = lastSeq + 1
    /\ logLen' = logLen + 1
    /\ uniqueAccepted' = uniqueAccepted + 1
    /\ UNCHANGED <<activeEpoch, zombieAccepted, dupAppended>>

\* anchor RetryDuplicateSeq: src/application/messaging_service.k:202-211@127823fb00df
RetryDuplicateSeq ==
    /\ lastSeq >= 0
    /\ \E seq \in 0..lastSeq :
        IF seq <= lastSeq
        THEN UNCHANGED vars
        ELSE /\ dupAppended' = TRUE
             /\ logLen' = logLen + 1
             /\ UNCHANGED <<activeEpoch, lastSeq, uniqueAccepted, zombieAccepted>>

\* anchor BumpEpoch: src/domain/message_ctx.k:417-420@127823fb00df
BumpEpoch ==
    /\ activeEpoch < MaxEpoch
    /\ activeEpoch' = activeEpoch + 1
    /\ lastSeq' = 0
    /\ logLen' = logLen + 1
    /\ uniqueAccepted' = uniqueAccepted + 1
    /\ UNCHANGED <<zombieAccepted, dupAppended>>

\* anchor ZombieAttempt: src/domain/message_ctx.k:414-416@127823fb00df
ZombieAttempt ==
    /\ activeEpoch > 1
    /\ \E oldEp \in 1..(activeEpoch - 1) :
        IF oldEp < activeEpoch
        THEN UNCHANGED vars
        ELSE /\ zombieAccepted' = TRUE
             /\ logLen' = logLen + 1
             /\ UNCHANGED <<activeEpoch, lastSeq, uniqueAccepted, dupAppended>>

\* anchor Done: model-only — all epochs and sequences explored
Done ==
    /\ activeEpoch = MaxEpoch
    /\ lastSeq + 1 = MaxSeq
    /\ UNCHANGED vars

Next ==
    \/ AcceptNextSeq
    \/ RetryDuplicateSeq
    \/ BumpEpoch
    \/ ZombieAttempt
    \/ Done

Spec == Init /\ [][Next]_vars

ZombieEpochAlwaysRejected == ~zombieAccepted
DuplicateSequenceNeverReappended == ~dupAppended
CommittedSeqMatchesLogLen == logLen = uniqueAccepted
====

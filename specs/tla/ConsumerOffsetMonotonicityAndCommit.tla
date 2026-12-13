---- MODULE ConsumerOffsetMonotonicityAndCommit ----
\* sync: 127823fb00df
\* Promises:
\*  1. StoredOffsetWithinBounds: Any stored consumer offset never exceeds partition currentOffset (and is never set > 0 on empty partition).
\*  2. AutoCommitMatchesDeliveredOffset: PollNext with autoCommit stores the exact last delivered offset.
\*  3. DeleteOffsetClearsStoredState: DeleteConsumerOffset clears stored offset so hasStored = FALSE.

EXTENDS Naturals

CONSTANTS MaxMessages

\* anchor hasMessages: src/application/messaging_service.k:229@127823fb00df
\* anchor currentOffset: src/application/messaging_service.k:228@127823fb00df
\* anchor hasStored: src/application/messaging_service.k:582@127823fb00df
\* anchor storedOffset: src/application/messaging_service.k:583@127823fb00df
\* anchor lastDelivered: src/application/messaging_service.k:633@127823fb00df
\* anchor autoCommitMatch: src/application/messaging_service.k:635@127823fb00df
VARIABLES hasMessages, currentOffset, hasStored, storedOffset, lastDelivered, autoCommitMatch

vars == <<hasMessages, currentOffset, hasStored, storedOffset, lastDelivered, autoCommitMatch>>

Init ==
    /\ hasMessages = FALSE
    /\ currentOffset = 0
    /\ hasStored = FALSE
    /\ storedOffset = 0
    /\ lastDelivered = 0
    /\ autoCommitMatch = TRUE

\* anchor AppendMessage: src/application/messaging_service.k:232-310@127823fb00df
AppendMessage ==
    /\ (~hasMessages \/ currentOffset + 1 < MaxMessages)
    /\ IF ~hasMessages
       THEN /\ hasMessages' = TRUE
            /\ currentOffset' = 0
       ELSE /\ hasMessages' = TRUE
            /\ currentOffset' = currentOffset + 1
    /\ UNCHANGED <<hasStored, storedOffset, lastDelivered, autoCommitMatch>>

\* anchor StoreOffsetExplicit: src/domain/consumer_group_ctx.k:201-212@127823fb00df
StoreOffsetExplicit(off) ==
    /\ off \in 0..MaxMessages
    /\ IF (~hasMessages /\ off > 0) \/ (hasMessages /\ off > currentOffset)
       THEN UNCHANGED vars
       ELSE /\ hasStored' = TRUE
            /\ storedOffset' = off
            /\ UNCHANGED <<hasMessages, currentOffset, lastDelivered, autoCommitMatch>>

\* anchor PollNextAutoCommit: src/application/messaging_service.k:584-648@127823fb00df
PollNextAutoCommit ==
    /\ hasMessages
    /\ LET nextOff == IF hasStored THEN storedOffset + 1 ELSE 0 IN
       /\ nextOff <= currentOffset
       /\ lastDelivered' = nextOff
       /\ hasStored' = TRUE
       /\ storedOffset' = nextOff
       /\ autoCommitMatch' = (storedOffset' = lastDelivered')
       /\ UNCHANGED <<hasMessages, currentOffset>>

\* anchor DeleteOffset: src/application/messaging_service.k:507-531@127823fb00df
DeleteOffset ==
    /\ hasStored
    /\ hasStored' = FALSE
    /\ storedOffset' = 0
    /\ UNCHANGED <<hasMessages, currentOffset, lastDelivered, autoCommitMatch>>

\* anchor Done: model-only — all messages appended and consumed
Done ==
    /\ hasMessages
    /\ currentOffset + 1 = MaxMessages
    /\ hasStored
    /\ storedOffset = currentOffset
    /\ UNCHANGED vars

Next ==
    \/ AppendMessage
    \/ \E off \in 0..MaxMessages : StoreOffsetExplicit(off)
    \/ PollNextAutoCommit
    \/ DeleteOffset
    \/ Done

Spec == Init /\ [][Next]_vars

StoredOffsetWithinBounds ==
    hasStored => (IF hasMessages THEN storedOffset <= currentOffset ELSE storedOffset = 0)

AutoCommitMatchesDeliveredOffset == autoCommitMatch

DeleteOffsetClearsStoredState == (~hasStored) => (storedOffset = 0)
====

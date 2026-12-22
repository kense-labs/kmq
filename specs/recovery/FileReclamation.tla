---- MODULE FileReclamation ----
EXTENDS Naturals, FiniteSets

CONSTANTS Paths, MaxUses, FaultBudget

\* A path identifies a populated object. Deleting its SQLite row and
\* recording the deletion request share one writer transaction. The next
\* transaction may lose its acknowledgment after the physical unlink.
VARIABLES live, files, pending, uses, faults
vars == <<live, files, pending, uses, faults>>

Init ==
    /\ live = Paths
    /\ files = Paths
    /\ pending = {}
    /\ uses = [p \in Paths |-> 1]
    /\ faults = 0

Abort(p) ==
    /\ p \in live
    /\ faults < FaultBudget
    /\ faults' = faults + 1
    /\ files' = files
    /\ UNCHANGED <<live, pending, uses>>

Retire(p) ==
    /\ p \in live
    /\ live' = live \ {p}
    /\ pending' = pending \cup {p}
    /\ UNCHANGED <<files, uses, faults>>

Unlink(p) ==
    /\ p \in pending
    /\ p \notin live
    /\ p \in files
    /\ files' = files \ {p}
    /\ UNCHANGED <<live, pending, uses, faults>>

\* The tombstone remains durable if the process dies after an unlink.
CrashBeforeAck(p) ==
    /\ p \in pending
    /\ p \notin files
    /\ faults < FaultBudget
    /\ faults' = faults + 1
    /\ UNCHANGED <<live, files, pending, uses>>

Acknowledge(p) ==
    /\ p \in pending
    /\ p \notin live
    /\ p \notin files
    /\ pending' = pending \ {p}
    /\ UNCHANGED <<live, files, uses, faults>>

Reuse(p) ==
    /\ p \notin live
    /\ p \notin files
    /\ p \notin pending
    /\ uses[p] < MaxUses
    /\ live' = live \cup {p}
    /\ files' = files \cup {p}
    /\ uses' = [uses EXCEPT ![p] = @ + 1]
    /\ UNCHANGED <<pending, faults>>

Advance == \E p \in Paths : Abort(p) \/ Retire(p) \/ Unlink(p)
                         \/ CrashBeforeAck(p) \/ Acknowledge(p) \/ Reuse(p)
Next == Advance \/ (live = {} /\ pending = {} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance)

LiveFilesPreserved == live \subseteq files
DetachedFilesScheduled == files \subseteq (live \cup pending)
NoReuseBeforeAcknowledgment == live \cap pending = {}
CleanupTerminates == <>[](pending = {})
====

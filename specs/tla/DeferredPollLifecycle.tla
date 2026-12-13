---- MODULE DeferredPollLifecycle ----
\* sync: 127823fb00df
\* Promises:
\*  1. BoundedDeferredCapacity: Active deferred polls never exceed MaxActive and match waiting/cancelling slots.
\*  2. CancelledNeverCommits: A cancelled deferred poll never auto-commits a consumer offset.
\*  3. WakeDeliversAppendedBatch: A woken deferred poll only delivers after a batch is appended to the partition.
\*  4. TerminalStateReleasesSlot: Once all deferred polls reach a terminal state, zero slots remain allocated.

EXTENDS Naturals, FiniteSets

CONSTANTS Slots, MaxActive, MaxBatches

\* anchor slotState: src/application/messaging_service.k:45-55@127823fb00df
\* anchor activeCount: src/application/messaging_service.k:70-86@127823fb00df
\* anchor logCount: src/application/messaging_service.k:66-68@127823fb00df
\* anchor deliveredCount: src/interfaces/cli.k:190-202@127823fb00df
\* anchor committedSlots: src/interfaces/cli.k:232-236@127823fb00df
VARIABLES slotState, activeCount, logCount, deliveredCount, committedSlots

vars == <<slotState, activeCount, logCount, deliveredCount, committedSlots>>

TerminalStates == {"delivered", "cancelled_done", "timed_out"}

Init ==
    /\ slotState = [s \in Slots |-> "idle"]
    /\ activeCount = 0
    /\ logCount = 0
    /\ deliveredCount = [s \in Slots |-> 0]
    /\ committedSlots = {}

\* anchor RegisterDeferred: src/application/messaging_service.k:70-86@127823fb00df
RegisterDeferred(s) ==
    /\ slotState[s] = "idle"
    /\ activeCount < MaxActive
    /\ slotState' = [slotState EXCEPT ![s] = "waiting"]
    /\ activeCount' = activeCount + 1
    /\ UNCHANGED <<logCount, deliveredCount, committedSlots>>

\* anchor CancelDeferred: src/application/messaging_service.k:88-97@127823fb00df
CancelDeferred(s) ==
    /\ slotState[s] = "waiting"
    /\ slotState' = [slotState EXCEPT ![s] = "cancelled_pending"]
    /\ UNCHANGED <<activeCount, logCount, deliveredCount, committedSlots>>

\* anchor AppendBatch: src/application/messaging_service.k:66-68@127823fb00df
AppendBatch ==
    /\ logCount < MaxBatches
    /\ logCount' = logCount + 1
    /\ UNCHANGED <<slotState, activeCount, deliveredCount, committedSlots>>

\* anchor WakeDeliver: src/interfaces/cli.k:206-236@127823fb00df
WakeDeliver(s) ==
    /\ slotState[s] = "waiting"
    /\ logCount > 0
    /\ slotState' = [slotState EXCEPT ![s] = "delivered"]
    /\ activeCount' = activeCount - 1
    /\ deliveredCount' = [deliveredCount EXCEPT ![s] = logCount]
    /\ committedSlots' = committedSlots \union {s}
    /\ UNCHANGED logCount

\* anchor FinishCancelled: src/application/messaging_service.k:99-108@127823fb00df
FinishCancelled(s) ==
    /\ slotState[s] = "cancelled_pending"
    /\ slotState' = [slotState EXCEPT ![s] = "cancelled_done"]
    /\ activeCount' = activeCount - 1
    /\ UNCHANGED <<logCount, deliveredCount, committedSlots>>

\* anchor TimeoutSlot: src/interfaces/cli.k:224-230@127823fb00df
TimeoutSlot(s) ==
    /\ slotState[s] = "waiting"
    /\ logCount = 0
    /\ slotState' = [slotState EXCEPT ![s] = "timed_out"]
    /\ activeCount' = activeCount - 1
    /\ UNCHANGED <<logCount, deliveredCount, committedSlots>>

\* anchor Done: model-only — terminal state once all slots finished
Done ==
    /\ \A s \in Slots : slotState[s] \in TerminalStates
    /\ UNCHANGED vars

Next ==
    \/ \E s \in Slots : RegisterDeferred(s)
    \/ \E s \in Slots : CancelDeferred(s)
    \/ AppendBatch
    \/ \E s \in Slots : WakeDeliver(s)
    \/ \E s \in Slots : FinishCancelled(s)
    \/ \E s \in Slots : TimeoutSlot(s)
    \/ Done

Spec == Init /\ [][Next]_vars

BoundedDeferredCapacity ==
    /\ activeCount <= MaxActive
    /\ activeCount = Cardinality({s \in Slots : slotState[s] \in {"waiting", "cancelled_pending"}})

CancelledNeverCommits ==
    \A s \in Slots : slotState[s] \in {"cancelled_pending", "cancelled_done"} => s \notin committedSlots

WakeDeliversAppendedBatch ==
    \A s \in Slots : slotState[s] = "delivered" => (deliveredCount[s] > 0 /\ deliveredCount[s] <= logCount)

TerminalStateReleasesSlot ==
    (\A s \in Slots : slotState[s] \in TerminalStates) => activeCount = 0
====

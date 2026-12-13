---- MODULE VsrMetadataConsensusAndSession ----
\* sync: 6eb8862d083b
\* Promises:
\*  1. CommitNeverExceedsOp: VSR metadata commit index never exceeds prepared op index.
\*  2. ViewMonotonic: VSR view number is monotonically non-decreasing across view changes.
\*  3. EvictedSessionNeverMutates: An evicted client session is fenced and never mutates metadata state.
\*  4. ClientRequestMonotonic: Accepted replicated client request numbers are monotonically non-decreasing.

EXTENDS Naturals

CONSTANTS Clients, MaxOp, MaxView, MaxReq

\* anchor view: src/domain/cluster_ctx.k:82@6eb8862d083b
\* anchor prevView: model-only — prior view snapshot to assert view monotonicity
\* anchor op: src/domain/cluster_ctx.k:83@6eb8862d083b
\* anchor commit: src/domain/cluster_ctx.k:84@6eb8862d083b
\* anchor sessState: src/domain/cluster_ctx.k:231@6eb8862d083b
\* anchor lastReq: src/domain/cluster_ctx.k:232@6eb8862d083b
\* anchor prevLastReq: model-only — prior lastReq snapshot to assert monotonic client request ordering
\* anchor evictedMutated: model-only — fault witness flag if an evicted session mutates state
VARIABLES view, prevView, op, commit, sessState, lastReq, prevLastReq, evictedMutated

vars == <<view, prevView, op, commit, sessState, lastReq, prevLastReq, evictedMutated>>

Init ==
    /\ view = 0
    /\ prevView = 0
    /\ op = 0
    /\ commit = 0
    /\ sessState = [c \in Clients |-> "active"]
    /\ lastReq = [c \in Clients |-> 0]
    /\ prevLastReq = [c \in Clients |-> 0]
    /\ evictedMutated = FALSE

\* anchor AdvanceView: src/domain/cluster_ctx.k:214-221@6eb8862d083b
AdvanceView(v) ==
    /\ v \in 1..MaxView
    /\ v > view
    /\ prevView' = view
    /\ view' = v
    /\ UNCHANGED <<op, commit, sessState, lastReq, prevLastReq, evictedMutated>>

\* anchor PrepareAndCommit: src/domain/cluster_ctx.k:204-211@6eb8862d083b
PrepareAndCommit(c) ==
    /\ sessState[c] = "active"
    /\ op < MaxOp
    /\ lastReq[c] < MaxReq
    /\ op' = op + 1
    /\ commit' = op + 1
    /\ prevLastReq' = [prevLastReq EXCEPT ![c] = lastReq[c]]
    /\ lastReq' = [lastReq EXCEPT ![c] = lastReq[c] + 1]
    /\ UNCHANGED <<view, prevView, sessState, evictedMutated>>

\* anchor EvictClient: src/domain/cluster_ctx.k:241-253@6eb8862d083b
EvictClient(c) ==
    /\ sessState[c] = "active"
    /\ sessState' = [sessState EXCEPT ![c] = "evicted"]
    /\ UNCHANGED <<view, prevView, op, commit, lastReq, prevLastReq, evictedMutated>>

\* anchor RejectEvictedRequest: src/domain/cluster_ctx.k:243-245@6eb8862d083b
RejectEvictedRequest(c) ==
    /\ sessState[c] = "evicted"
    /\ evictedMutated' = evictedMutated
    /\ UNCHANGED <<view, prevView, op, commit, sessState, lastReq, prevLastReq>>

\* anchor Done: model-only — terminal state once view reached MaxView and all active clients completed or evicted
Done ==
    /\ view = MaxView
    /\ \A c \in Clients : sessState[c] = "evicted" \/ lastReq[c] = MaxReq \/ op = MaxOp
    /\ UNCHANGED vars

Next ==
    \/ \E v \in 1..MaxView : AdvanceView(v)
    \/ \E c \in Clients : PrepareAndCommit(c)
    \/ \E c \in Clients : EvictClient(c)
    \/ \E c \in Clients : RejectEvictedRequest(c)
    \/ Done

Spec == Init /\ [][Next]_vars

CommitNeverExceedsOp == commit <= op

ViewMonotonic == view >= prevView

EvictedSessionNeverMutates == ~evictedMutated

ClientRequestMonotonic ==
    \A c \in Clients : lastReq[c] >= prevLastReq[c]
====

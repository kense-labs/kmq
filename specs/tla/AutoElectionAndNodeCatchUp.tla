---- MODULE AutoElectionAndNodeCatchUp ----
\* sync: 6eb8862d083b
\* Promises:
\*  1. AtMostOneLeaderPerView: Deterministic lowest-ID auto-election never elects two distinct leaders in the same view.
\*  2. OldLeaderStepsDownOnHigherView: A restarting old leader observing a higher-view leader steps down to follower.
\*  3. CatchUpPreservesLogPrefix: Returning/lagging follower catch-up never exceeds or diverges from the Primary's prefix.
\*  4. NoDataLossAfterFullRecovery: Every quorum-committed entry persists across crash, auto-election, and full catch-up.

EXTENDS Naturals, FiniteSets

CONSTANTS Nodes, Quorum, MaxView, MaxEntries

\* anchor state: src/interfaces/cli.k:431-504@6eb8862d083b
\* anchor view: src/application/system_service.k:302-327@6eb8862d083b
\* anchor logLen: src/application/system_service.k:503-620@6eb8862d083b
\* anchor committedLen: src/domain/cluster_ctx.k:116-123@6eb8862d083b
\* anchor leadersByView: src/domain/cluster_ctx.k:136-146@6eb8862d083b
\* anchor staleLeaderActive: src/domain/cluster_ctx.k:150-154@6eb8862d083b
VARIABLES state, view, logLen, committedLen, leadersByView, staleLeaderActive

vars == <<state, view, logLen, committedLen, leadersByView, staleLeaderActive>>

Init ==
    /\ state = [n \in Nodes |-> IF n = 1 THEN "leader" ELSE "follower"]
    /\ view = [n \in Nodes |-> 0]
    /\ logLen = [n \in Nodes |-> 0]
    /\ committedLen = 0
    /\ leadersByView = [v \in 0..MaxView |-> IF v = 0 THEN {1} ELSE {}]
    /\ staleLeaderActive = FALSE

\* anchor QuorumAppend: src/infrastructure/vsr_replicator.k:114-131@6eb8862d083b
QuorumAppend(l, ackSet) ==
    /\ state[l] = "leader"
    /\ logLen[l] < MaxEntries
    /\ ackSet \in SUBSET Nodes
    /\ l \in ackSet
    /\ Cardinality(ackSet) >= Quorum
    /\ \A n \in ackSet : state[n] \in {"leader", "follower"} /\ view[n] <= view[l] /\ logLen[n] = logLen[l]
    /\ logLen' = [n \in Nodes |-> IF n \in ackSet THEN logLen[n] + 1 ELSE logLen[n]]
    /\ view' = [n \in Nodes |-> IF n \in ackSet THEN view[l] ELSE view[n]]
    /\ committedLen' = logLen[l] + 1
    /\ UNCHANGED <<state, leadersByView, staleLeaderActive>>

\* anchor CrashPrimary: model-only — models primary SIGKILL crash triggering heartbeat timeout
CrashPrimary(l) ==
    /\ state[l] = "leader"
    /\ view[l] < MaxView
    /\ Cardinality({n \in Nodes : state[n] \in {"leader", "follower"}}) > Quorum
    /\ state' = [state EXCEPT ![l] = "crashed"]
    /\ UNCHANGED <<view, logLen, committedLen, leadersByView, staleLeaderActive>>

\* anchor AutoElectLowestLive: src/domain/cluster_ctx.k:136-146@6eb8862d083b
AutoElectLowestLive(f) ==
    /\ ~(\E n \in Nodes : state[n] = "leader")
    /\ state[f] = "follower"
    /\ view[f] < MaxView
    /\ LET live == {n \in Nodes : state[n] \in {"leader", "follower"}}
           upToDate == {n \in live : \A y \in live : logLen[n] >= logLen[y]}
       IN /\ Cardinality(live) >= Quorum
          /\ f \in upToDate
          /\ \A x \in upToDate : f <= x
    /\ logLen[f] >= committedLen
    /\ LET nv == view[f] + 1
       IN /\ view' = [view EXCEPT ![f] = nv]
          /\ leadersByView' = [leadersByView EXCEPT ![nv] = leadersByView[nv] \union {f}]
    /\ state' = [state EXCEPT ![f] = "leader"]
    /\ UNCHANGED <<logLen, committedLen, staleLeaderActive>>

\* anchor RestartOldPrimary: model-only — crashed old primary reboots after a higher-view leader took over
RestartOldPrimary(n) ==
    /\ state[n] = "crashed"
    /\ \E l \in Nodes : state[l] = "leader" /\ view[l] > view[n]
    /\ state' = [state EXCEPT ![n] = "restarting_leader"]
    /\ UNCHANGED <<view, logLen, committedLen, leadersByView, staleLeaderActive>>

\* anchor ObserveHigherViewStepDown: src/domain/cluster_ctx.k:150-154@6eb8862d083b
ObserveHigherViewStepDown(n, l) ==
    /\ state[n] = "restarting_leader"
    /\ state[l] = "leader"
    /\ IF view[l] > view[n]
       THEN /\ state' = [state EXCEPT ![n] = "follower"]
            /\ view' = [view EXCEPT ![n] = view[l]]
            /\ UNCHANGED staleLeaderActive
       ELSE /\ staleLeaderActive' = TRUE
            /\ UNCHANGED <<state, view>>
    /\ UNCHANGED <<logLen, committedLen, leadersByView>>

\* anchor CatchUpStep: src/application/system_service.k:503-620@6eb8862d083b
CatchUpStep(l, f) ==
    /\ state[l] = "leader"
    /\ state[f] = "follower"
    /\ logLen[f] < logLen[l]
    /\ logLen' = [logLen EXCEPT ![f] = logLen[f] + 1]
    /\ view' = [view EXCEPT ![f] = view[l]]
    /\ UNCHANGED <<state, committedLen, leadersByView, staleLeaderActive>>

\* anchor Done: model-only — all nodes online and caught up to MaxEntries
Done ==
    /\ \E l \in Nodes : state[l] = "leader" /\ logLen[l] = MaxEntries
    /\ \A n \in Nodes : state[n] \in {"leader", "follower"} /\ logLen[n] = MaxEntries
    /\ UNCHANGED vars

Next ==
    \/ \E l \in Nodes : \E ackSet \in SUBSET Nodes : QuorumAppend(l, ackSet)
    \/ \E l \in Nodes : CrashPrimary(l)
    \/ \E f \in Nodes : AutoElectLowestLive(f)
    \/ \E n \in Nodes : RestartOldPrimary(n)
    \/ \E n, l \in Nodes : ObserveHigherViewStepDown(n, l)
    \/ \E l, f \in Nodes : CatchUpStep(l, f)
    \/ Done

Spec == Init /\ [][Next]_vars

AtMostOneLeaderPerView ==
    \A v \in 0..MaxView : Cardinality(leadersByView[v]) <= 1

OldLeaderStepsDownOnHigherView == ~staleLeaderActive

CatchUpPreservesLogPrefix ==
    \A l \in Nodes : state[l] = "leader" =>
        \A f \in Nodes : state[f] = "follower" => logLen[f] <= logLen[l]

NoDataLossAfterFullRecovery ==
    \A l \in Nodes : state[l] = "leader" => logLen[l] >= committedLen
====

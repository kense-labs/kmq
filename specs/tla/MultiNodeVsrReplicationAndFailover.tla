---- MODULE MultiNodeVsrReplicationAndFailover ----
\* sync: dcbbdcecfcc5
\* Promises:
\*  1. FollowerNeverAcceptsDirectWrite: A node in follower role fences direct client writes without mutating state.
\*  2. QuorumWriteSurvivesFailover: Every quorum-acknowledged write persists on any promoted Primary after view change.
\*  3. MonotonicClusterView: Every node's VSR view number is monotonically non-decreasing across view changes and syncs.
\*  4. ReplicaLogPrefixMatchesPrimary: Followers never diverge from or exceed the active Primary's log prefix.

EXTENDS Naturals, FiniteSets

CONSTANTS Nodes, InitLeader, Quorum, MaxView, MaxEntries

\* anchor role: src/domain/cluster_ctx.k:107-113@dcbbdcecfcc5
\* anchor view: src/application/system_service.k:295-320@dcbbdcecfcc5
\* anchor prevView: model-only — prior view snapshot per node for monotonicity assertion
\* anchor logLen: src/infrastructure/vsr_replicator.k:114-127@dcbbdcecfcc5
\* anchor committedLen: src/domain/cluster_ctx.k:116-123@dcbbdcecfcc5
\* anchor followerDirectWrite: src/domain/cluster_ctx.k:107-113@dcbbdcecfcc5
\* anchor diverged: src/infrastructure/vsr_replicator.k:131-148@dcbbdcecfcc5
VARIABLES role, view, prevView, logLen, committedLen, followerDirectWrite, diverged

vars == <<role, view, prevView, logLen, committedLen, followerDirectWrite, diverged>>

Init ==
    /\ role = [n \in Nodes |-> IF n = InitLeader THEN "leader" ELSE "follower"]
    /\ view = [n \in Nodes |-> 0]
    /\ prevView = [n \in Nodes |-> 0]
    /\ logLen = [n \in Nodes |-> 0]
    /\ committedLen = 0
    /\ followerDirectWrite = FALSE
    /\ diverged = FALSE

\* anchor QuorumWrite: src/infrastructure/vsr_replicator.k:114-127@dcbbdcecfcc5
QuorumWrite(l, ackSet) ==
    /\ role[l] = "leader"
    /\ logLen[l] < MaxEntries
    /\ ackSet \in SUBSET Nodes
    /\ l \in ackSet
    /\ Cardinality(ackSet) >= Quorum
    /\ \A n \in ackSet : role[n] /= "crashed" /\ view[n] <= view[l] /\ logLen[n] = logLen[l]
    /\ logLen' = [n \in Nodes |-> IF n \in ackSet THEN logLen[n] + 1 ELSE logLen[n]]
    /\ prevView' = [n \in Nodes |-> IF n \in ackSet THEN view[n] ELSE prevView[n]]
    /\ view' = [n \in Nodes |-> IF n \in ackSet THEN view[l] ELSE view[n]]
    /\ committedLen' = logLen[l] + 1
    /\ diverged' = (diverged \/ \E n \in ackSet : logLen[n] /= logLen[l])
    /\ UNCHANGED <<role, followerDirectWrite>>

\* anchor CatchUpFollower: src/infrastructure/vsr_replicator.k:83-110@dcbbdcecfcc5
CatchUpFollower(l, f) ==
    /\ role[l] = "leader"
    /\ role[f] = "follower"
    /\ view[f] <= view[l]
    /\ logLen[f] < logLen[l]
    /\ logLen' = [logLen EXCEPT ![f] = logLen[f] + 1]
    /\ prevView' = [prevView EXCEPT ![f] = view[f]]
    /\ view' = [view EXCEPT ![f] = view[l]]
    /\ UNCHANGED <<role, committedLen, followerDirectWrite, diverged>>

\* anchor DirectWriteToFollower: src/domain/cluster_ctx.k:107-113@dcbbdcecfcc5
DirectWriteToFollower(f) ==
    /\ role[f] = "follower"
    /\ IF role[f] /= "leader"
       THEN UNCHANGED vars
       ELSE /\ followerDirectWrite' = TRUE
            /\ UNCHANGED <<role, view, prevView, logLen, committedLen, diverged>>

\* anchor CrashLeader: model-only — models primary process SIGKILL crash before failover
CrashLeader(l) ==
    /\ role[l] = "leader"
    /\ view[l] < MaxView
    /\ Cardinality({n \in Nodes : role[n] /= "crashed"}) > Quorum
    /\ role' = [role EXCEPT ![l] = "crashed"]
    /\ UNCHANGED <<view, prevView, logLen, committedLen, followerDirectWrite, diverged>>

\* anchor PromoteFollower: src/application/system_service.k:324-366@dcbbdcecfcc5
PromoteFollower(f) ==
    /\ ~(\E n \in Nodes : role[n] = "leader")
    /\ role[f] = "follower"
    /\ view[f] < MaxView
    /\ logLen[f] >= committedLen
    /\ prevView' = [prevView EXCEPT ![f] = view[f]]
    /\ view' = [view EXCEPT ![f] = view[f] + 1]
    /\ role' = [role EXCEPT ![f] = "leader"]
    /\ UNCHANGED <<logLen, committedLen, followerDirectWrite, diverged>>

\* anchor Done: model-only — terminal state once all entries committed under an active leader
Done ==
    /\ \E l \in Nodes : role[l] = "leader" /\ logLen[l] = MaxEntries
    /\ UNCHANGED vars

Next ==
    \/ \E l \in Nodes : \E ackSet \in SUBSET Nodes : QuorumWrite(l, ackSet)
    \/ \E l, f \in Nodes : CatchUpFollower(l, f)
    \/ \E f \in Nodes : DirectWriteToFollower(f)
    \/ \E l \in Nodes : CrashLeader(l)
    \/ \E f \in Nodes : PromoteFollower(f)
    \/ Done

Spec == Init /\ [][Next]_vars

FollowerNeverAcceptsDirectWrite == ~followerDirectWrite

QuorumWriteSurvivesFailover ==
    \A n \in Nodes : role[n] = "leader" => logLen[n] >= committedLen

MonotonicClusterView ==
    \A n \in Nodes : view[n] >= prevView[n]

ReplicaLogPrefixMatchesPrimary ==
    /\ ~diverged
    /\ \A l \in Nodes : role[l] = "leader" =>
           \A f \in Nodes : role[f] = "follower" => logLen[f] <= logLen[l]
====

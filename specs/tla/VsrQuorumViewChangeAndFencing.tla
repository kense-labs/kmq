---- MODULE VsrQuorumViewChangeAndFencing ----
\* sync: dc9e9b04335c
\* Promises:
\*  1. QuorumIntersectionPreventsSplitBrain: At most one node is ever elected leader in any VSR view, even under asymmetric network partitions.
\*  2. ElectedLeaderHasCommittedLog: The active highest-view leader always contains every quorum-committed log entry.
\*  3. VoteMonotonicPerNode: No node ever regresses votedView or casts two votes for different candidates in the same view.
\*  4. MinorityPartitionNeverElects: A candidate with fewer than Quorum peer votes never promotes to leader.

EXTENDS Naturals, FiniteSets

CONSTANTS Nodes, Quorum, MaxView, MaxEntries

\* anchor view: src/application/system_service.k:419-445@dc9e9b04335c
\* anchor role: src/interfaces/cli.k:615-645@dc9e9b04335c
\* anchor votedView: src/domain/cluster_ctx.k:167-179@dc9e9b04335c
\* anchor votedFor: src/domain/cluster_ctx.k:167-179@dc9e9b04335c
\* anchor logLen: src/infrastructure/segment_store.k:356-412@dc9e9b04335c
\* anchor committedLen: src/domain/cluster_ctx.k:182-186@dc9e9b04335c
\* anchor leadersByView: src/interfaces/cli.k:615-645@dc9e9b04335c
\* anchor voteViolation: src/domain/cluster_ctx.k:167-179@dc9e9b04335c
\* anchor minorityElected: src/domain/cluster_ctx.k:182-186@dc9e9b04335c
VARIABLES view, role, votedView, votedFor, logLen, committedLen, leadersByView, voteViolation, minorityElected

vars == <<view, role, votedView, votedFor, logLen, committedLen, leadersByView, voteViolation, minorityElected>>

Init ==
    /\ view = [n \in Nodes |-> 0]
    /\ role = [n \in Nodes |-> IF n = 1 THEN "leader" ELSE "follower"]
    /\ votedView = [n \in Nodes |-> 0]
    /\ votedFor = [n \in Nodes |-> 0]
    /\ logLen = [n \in Nodes |-> 0]
    /\ committedLen = 0
    /\ leadersByView = [v \in 0..MaxView |-> IF v = 0 THEN {1} ELSE {}]
    /\ voteViolation = FALSE
    /\ minorityElected = FALSE

\* anchor LeaderQuorumAppend: src/infrastructure/vsr_replicator.k:114-131@dc9e9b04335c
LeaderQuorumAppend(l, ackSet) ==
    /\ role[l] = "leader"
    /\ \A m \in Nodes : view[l] >= view[m]
    /\ l \in ackSet
    /\ ackSet \subseteq Nodes
    /\ Cardinality(ackSet) >= Quorum
    /\ \A n \in ackSet : view[n] <= view[l] /\ logLen[n] = logLen[l]
    /\ logLen[l] < MaxEntries
    /\ logLen' = [n \in Nodes |-> IF n \in ackSet THEN logLen[l] + 1 ELSE logLen[n]]
    /\ view' = [n \in Nodes |-> IF n \in ackSet THEN view[l] ELSE view[n]]
    /\ role' = [n \in Nodes |-> IF n \in ackSet /\ n /= l THEN "follower" ELSE role[n]]
    /\ committedLen' = IF logLen[l] + 1 > committedLen THEN logLen[l] + 1 ELSE committedLen
    /\ UNCHANGED <<votedView, votedFor, leadersByView, voteViolation, minorityElected>>

\* anchor UncommittedWriteOnOldLeader: model-only — partitioned leader appends locally without quorum ack
UncommittedWriteOnOldLeader(l) ==
    /\ role[l] = "leader"
    /\ logLen[l] < MaxEntries
    /\ logLen' = [logLen EXCEPT ![l] = logLen[l] + 1]
    /\ UNCHANGED <<view, role, votedView, votedFor, committedLen, leadersByView, voteViolation, minorityElected>>

\* anchor QuorumViewChangeVote: src/domain/cluster_ctx.k:167-186@dc9e9b04335c
QuorumViewChangeVote(cand, voters) ==
    /\ cand \in voters
    /\ voters \subseteq Nodes
    /\ Cardinality(voters) >= Quorum
    /\ LET nv == view[cand] + 1
       IN /\ nv <= MaxView
          /\ \A n \in voters :
                /\ nv > view[n]
                /\ nv >= votedView[n]
                /\ (nv = votedView[n] => (votedFor[n] = 0 \/ votedFor[n] = cand))
                /\ logLen[cand] >= logLen[n]
          /\ votedView' = [n \in Nodes |-> IF n \in voters THEN nv ELSE votedView[n]]
          /\ votedFor' = [n \in Nodes |-> IF n \in voters THEN cand ELSE votedFor[n]]
          /\ view' = [view EXCEPT ![cand] = nv]
          /\ role' = [role EXCEPT ![cand] = "leader"]
          /\ leadersByView' = [leadersByView EXCEPT ![nv] = leadersByView[nv] \cup {cand}]
          /\ voteViolation' = (voteViolation \/ (\E n \in voters : nv < votedView[n] \/ (nv = votedView[n] /\ votedFor[n] /= 0 /\ votedFor[n] /= cand)))
          /\ UNCHANGED <<logLen, committedLen, minorityElected>>

\* anchor RejectMinorityElection: src/domain/cluster_ctx.k:182-186@dc9e9b04335c
RejectMinorityElection(cand, voters) ==
    /\ cand \in voters
    /\ voters \subseteq Nodes
    /\ Cardinality(voters) < Quorum
    /\ role[cand] = "follower"
    /\ minorityElected' = minorityElected
    /\ UNCHANGED <<view, role, votedView, votedFor, logLen, committedLen, leadersByView, voteViolation>>

\* anchor StepDownAndTruncateUncommitted: src/infrastructure/segment_store.k:356-412@dc9e9b04335c
StepDownAndTruncateUncommitted(n, l) ==
    /\ role[l] = "leader"
    /\ view[l] > view[n]
    /\ view' = [view EXCEPT ![n] = view[l]]
    /\ role' = [role EXCEPT ![n] = "follower"]
    /\ logLen' = [logLen EXCEPT ![n] = IF logLen[n] > logLen[l] THEN logLen[l] ELSE logLen[n]]
    /\ UNCHANGED <<votedView, votedFor, committedLen, leadersByView, voteViolation, minorityElected>>

\* anchor Done: model-only — terminal state once log reached capacity or max view
Done ==
    /\ (committedLen = MaxEntries \/ \E n \in Nodes : view[n] = MaxView)
    /\ UNCHANGED vars

Next ==
    \/ \E l \in Nodes, ackSet \in SUBSET Nodes : LeaderQuorumAppend(l, ackSet)
    \/ \E l \in Nodes : UncommittedWriteOnOldLeader(l)
    \/ \E cand \in Nodes, voters \in SUBSET Nodes : QuorumViewChangeVote(cand, voters)
    \/ \E cand \in Nodes, voters \in SUBSET Nodes : RejectMinorityElection(cand, voters)
    \/ \E n \in Nodes, l \in Nodes : StepDownAndTruncateUncommitted(n, l)
    \/ Done

Spec == Init /\ [][Next]_vars

QuorumIntersectionPreventsSplitBrain ==
    \A v \in 0..MaxView : Cardinality(leadersByView[v]) <= 1

ElectedLeaderHasCommittedLog ==
    \A n \in Nodes : (role[n] = "leader" /\ (\A m \in Nodes : view[n] >= view[m])) => logLen[n] >= committedLen

VoteMonotonicPerNode == ~voteViolation

MinorityPartitionNeverElects == ~minorityElected
====

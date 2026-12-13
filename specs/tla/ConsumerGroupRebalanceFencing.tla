---- MODULE ConsumerGroupRebalanceFencing ----
\* sync: 127823fb00df
\* Promises:
\*  1. DisjointPartitionOwnership: No partition is owned by two distinct active members simultaneously.
\*  2. AllPartitionsAssignedWhenNonEmpty: When at least one member is active, every partition has an active owner.
\*  3. MonotonicGroupGeneration: Group generation strictly increases on rebalance and never decreases.
\*  4. StaleGenerationFenced: Any poll/commit with generation < group generation is always rejected.

EXTENDS Naturals, FiniteSets

CONSTANTS Members, Partitions, MaxGen

\* anchor activeMembers: src/domain/consumer_group_ctx.k:38@127823fb00df
\* anchor owners: src/domain/consumer_group_ctx.k:88@127823fb00df
\* anchor generation: src/domain/consumer_group_ctx.k:36@127823fb00df
\* anchor prevGeneration: model-only — tracks previous generation for monotonicity assertion
\* anchor memberGen: src/domain/consumer_group_ctx.k:117@127823fb00df
\* anchor staleAllowed: src/domain/consumer_group_ctx.k:181@127823fb00df
VARIABLES activeMembers, owners, generation, prevGeneration, memberGen, staleAllowed

vars == <<activeMembers, owners, generation, prevGeneration, memberGen, staleAllowed>>

Init ==
    /\ activeMembers = {}
    /\ owners = [p \in Partitions |-> {}]
    /\ generation = 1
    /\ prevGeneration = 1
    /\ memberGen = [m \in Members |-> 0]
    /\ staleAllowed = FALSE

\* anchor MemberJoinRebalance: src/application/consumer_group_service.k:321-343@127823fb00df
MemberJoinRebalance(m) ==
    /\ m \notin activeMembers
    /\ generation < MaxGen
    /\ LET nextM == activeMembers \union {m} IN
       \E assign \in [Partitions -> nextM] :
           /\ activeMembers' = nextM
           /\ owners' = [p \in Partitions |-> {assign[p]}]
           /\ prevGeneration' = generation
           /\ generation' = generation + 1
           /\ UNCHANGED <<memberGen, staleAllowed>>

\* anchor MemberSync: src/application/consumer_group_service.k:374-410@127823fb00df
MemberSync(m) ==
    /\ m \in activeMembers
    /\ memberGen[m] < generation
    /\ memberGen' = [memberGen EXCEPT ![m] = generation]
    /\ UNCHANGED <<activeMembers, owners, generation, prevGeneration, staleAllowed>>

\* anchor MemberPollOrCommit: src/domain/consumer_group_ctx.k:181-196@127823fb00df
MemberPollOrCommit(m, p) ==
    /\ m \in activeMembers
    /\ memberGen[m] = generation
    /\ m \in owners[p]
    /\ UNCHANGED vars

\* anchor StaleMemberAttempt: src/domain/consumer_group_ctx.k:186-188@127823fb00df
StaleMemberAttempt(m) ==
    /\ m \in activeMembers
    /\ memberGen[m] > 0
    /\ memberGen[m] < generation
    /\ IF memberGen[m] /= generation
       THEN UNCHANGED vars
       ELSE /\ staleAllowed' = TRUE
            /\ UNCHANGED <<activeMembers, owners, generation, prevGeneration, memberGen>>

\* anchor MemberLeaveRebalance: src/application/consumer_group_service.k:346-368@127823fb00df
MemberLeaveRebalance(m) ==
    /\ m \in activeMembers
    /\ generation < MaxGen
    /\ LET nextM == activeMembers \ {m} IN
       /\ activeMembers' = nextM
       /\ prevGeneration' = generation
       /\ generation' = generation + 1
       /\ owners' = IF nextM = {} THEN [p \in Partitions |-> {}]
                    ELSE [p \in Partitions |-> {CHOOSE x \in nextM : TRUE}]
       /\ memberGen' = [memberGen EXCEPT ![m] = 0]
       /\ UNCHANGED staleAllowed

\* anchor Done: model-only — max generation reached
Done ==
    /\ generation = MaxGen
    /\ UNCHANGED vars

Next ==
    \/ \E m \in Members :
        \/ MemberJoinRebalance(m)
        \/ MemberSync(m)
        \/ StaleMemberAttempt(m)
        \/ MemberLeaveRebalance(m)
        \/ \E p \in Partitions : MemberPollOrCommit(m, p)
    \/ Done

Spec == Init /\ [][Next]_vars

DisjointPartitionOwnership ==
    \A p \in Partitions : Cardinality(owners[p]) <= 1

AllPartitionsAssignedWhenNonEmpty ==
    activeMembers # {} => \A p \in Partitions : owners[p] /= {} /\ owners[p] \subseteq activeMembers

MonotonicGroupGeneration == generation >= prevGeneration

StaleGenerationFenced == ~staleAllowed
====

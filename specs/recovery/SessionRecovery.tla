---- MODULE SessionRecovery ----
EXTENDS Naturals, FiniteSets

CONSTANTS Clients, MaxSteps, FailureBudget

\* One group and a finite set of live connections. The SQLite client row,
\* group membership and generation survive crashes. Connections do not.
VARIABLES active, rows, members, generation, minimum, recovering, steps, failures
vars == <<active, rows, members, generation, minimum, recovering, steps, failures>>

Init ==
    /\ active = {}
    /\ rows = {}
    /\ members = {}
    /\ generation = 1
    /\ minimum = 1
    /\ recovering = FALSE
    /\ steps = 0
    /\ failures = 0

Serving ==
    /\ ~recovering
    /\ steps < MaxSteps
    /\ steps' = steps + 1
    /\ UNCHANGED <<recovering, failures, minimum>>

Register(c, saved) ==
    /\ Serving
    /\ c \notin rows
    /\ active' = IF saved THEN active \cup {c} ELSE active
    /\ rows' = IF saved THEN rows \cup {c} ELSE rows
    /\ UNCHANGED <<members, generation>>

Join(c) ==
    /\ Serving
    /\ c \in active \cap rows
    /\ c \notin members
    /\ members' = members \cup {c}
    /\ generation' = generation + 1
    /\ UNCHANGED <<active, rows>>

\* If cleanup fails the connection still closes. The evicted row and
\* membership stay available for a later retry or startup cleanup.
Disconnect(c, saved) ==
    /\ Serving
    /\ c \in rows
    /\ active' = active \ {c}
    /\ rows' = IF saved THEN rows \ {c} ELSE rows
    /\ members' = IF saved THEN members \ {c} ELSE members
    /\ generation' = IF saved /\ c \in members THEN generation + 1 ELSE generation

Crash ==
    /\ ~recovering
    /\ steps < MaxSteps
    /\ steps' = steps + 1
    /\ active' = {}
    /\ recovering' = TRUE
    /\ minimum' = IF members = {} THEN generation ELSE generation + 1
    /\ UNCHANGED <<rows, members, generation, failures>>

Retry ==
    /\ recovering
    /\ failures < FailureBudget
    /\ failures' = failures + 1
    /\ UNCHANGED <<active, rows, members, generation, minimum, recovering, steps>>

Expire ==
    /\ recovering
    /\ rows' = {}
    /\ members' = {}
    /\ generation' = IF members = {} THEN generation ELSE generation + 1
    /\ recovering' = FALSE
    /\ UNCHANGED <<steps, active, minimum, failures>>

Advance == (\E c \in Clients, saved \in BOOLEAN : Register(c, saved) \/ Join(c) \/ Disconnect(c, saved))
           \/ Crash \/ Retry \/ Expire
Next == Advance \/ (steps = MaxSteps /\ ~recovering /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance)

AuthenticatedSessionsPersisted == active \subseteq rows
MembershipHasSession == members \subseteq rows
LostAssignmentsFenced == ~recovering => generation >= minimum
SessionRecoveryTerminates == recovering ~> ~recovering
====

---- MODULE ProducerRecovery ----
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Producers, MaxAttempts, MaxSequence

\* One partition, two independent producers in a fixed epoch. Sequence
\* numbers use 1..MaxSequence so 0 denotes no previously recorded batch.
\* One transition per write stage, including the uncertain COMMIT window.
VARIABLES phase, attempts, producer, requested, disk, stored, head, confirmed
vars == <<phase, attempts, producer, requested, disk, stored, head, confirmed>>

Count(p, n) == Cardinality({i \in 1..n : disk[i][1] = p})

Init ==
    /\ phase = "ready"
    /\ attempts = 0
    /\ producer \in Producers
    /\ requested = 0
    /\ disk = <<>>
    /\ stored = [p \in Producers |-> 0]
    /\ head = 0
    /\ confirmed = [p \in Producers |-> 0]

\* check_idemp_producer only appends the next sequence. A retry of an
\* already recorded batch can be acknowledged without touching the log.
Request(p, n) ==
    /\ phase = "ready"
    /\ attempts < MaxAttempts
    /\ attempts' = attempts + 1
    /\ producer' = p
    /\ requested' = n
    /\ phase' = IF n = stored[p] + 1 THEN "staged" ELSE "ready"
    /\ confirmed' = IF n <= stored[p] /\ n > confirmed[p]
                     THEN [confirmed EXCEPT ![p] = n] ELSE confirmed
    /\ UNCHANGED <<disk, stored, head>>

\* SQLite staging or the file append can fail. No ack is published.
Reject ==
    /\ phase = "staged"
    /\ phase' = "ready"
    /\ confirmed' = confirmed
    /\ UNCHANGED <<attempts, producer, requested, disk, stored, head>>

Sync ==
    /\ phase = "staged"
    /\ disk' = Append(disk, <<producer, requested>>)
    /\ phase' = "durable"
    /\ UNCHANGED <<attempts, producer, requested, stored, head, confirmed>>

Commit ==
    /\ phase = "durable"
    /\ stored' = [stored EXCEPT ![producer] = requested]
    /\ confirmed' = [confirmed EXCEPT ![producer] = requested]
    /\ head' = head + 1
    /\ phase' = "ready"
    /\ UNCHANGED <<attempts, producer, requested, disk>>

\* After fsync, a crash or uncertain SQL commit requires restart replay.
Interrupt ==
    /\ phase = "durable"
    /\ phase' = "recovery"
    /\ UNCHANGED <<attempts, producer, requested, disk, stored, head, confirmed>>

Recover ==
    /\ phase = "recovery"
    /\ stored' = [p \in Producers |-> Count(p, Len(disk))]
    /\ head' = Len(disk)
    /\ phase' = "ready"
    /\ UNCHANGED <<attempts, producer, requested, disk, confirmed>>

Terminal == attempts = MaxAttempts /\ phase = "ready"
Advance == (\E p \in Producers, n \in 1..MaxSequence : Request(p, n))
           \/ Reject \/ Sync \/ Commit \/ Interrupt \/ Recover
Next == Advance \/ (Terminal /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance)

SequentialFrames ==
    \A i \in 1..Len(disk) : disk[i][2] = Count(disk[i][1], i)

AcknowledgedOnlyAfterSync ==
    \A p \in Producers : confirmed[p] <= Count(p, Len(disk))

ProducerAndHeadPublishedTogether ==
    phase = "ready" => (head = Len(disk) /\ (\A p \in Producers : stored[p] = Count(p, head)))

ProducerRecoveryTerminates == <>Terminal
====

---- MODULE SegmentRecovery ----
EXTENDS Naturals

CONSTANT MaxBatches

\* One active log and one SQLite transaction. Inputs vary independently:
\* a torn suffix may have reached disk, a previous checkpoint may be
\* ahead of the readable prefix, authentication can fail, and SQL can
\* abort after the segment row was staged. All lengths are batch counts.
VARIABLES original, checkpoint, synced, verified, authentic, sqlOK,
          phase, disk, segment, partition

vars == <<original, checkpoint, synced, verified, authentic, sqlOK,
          phase, disk, segment, partition>>
inputs == <<original, checkpoint, synced, verified, authentic, sqlOK>>

Init ==
    /\ original \in 0..MaxBatches
    /\ checkpoint \in 0..MaxBatches
    /\ synced \in 0..MaxBatches
    /\ verified \in 0..original
    /\ authentic \in BOOLEAN
    /\ sqlOK \in BOOLEAN
    /\ phase = "validate"
    /\ disk = original
    /\ segment = checkpoint
    /\ partition = checkpoint

\* segment_store::reconcile_segment validates the whole prefix and both
\* checkpoints before repairing any tail.
Validate ==
    /\ phase = "validate"
    /\ IF authentic /\ verified >= synced /\ verified >= checkpoint
       THEN /\ disk' = verified
            /\ phase' = "publish"
       ELSE /\ UNCHANGED disk
            /\ phase' = "rejected"
    /\ UNCHANGED <<inputs, segment, partition>>

\* system_service::cmd_recover_all_segments wraps both updates in one
\* transaction. Outside the transaction only committed values are visible.
Publish ==
    /\ phase = "publish"
    /\ segment' = IF sqlOK THEN verified ELSE segment
    /\ partition' = IF sqlOK THEN verified ELSE partition
    /\ phase' = IF sqlOK THEN "ready" ELSE "rejected"
    /\ UNCHANGED <<inputs, disk>>

Terminal == phase \in {"rejected", "ready"}
Advance == Validate \/ Publish
Next == Advance \/ (Terminal /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance)

InvalidInputPreserved ==
    (~authentic \/ verified < checkpoint \/ verified < synced) =>
        (disk = original /\ segment = checkpoint /\ partition = checkpoint /\
         phase \in {"validate", "rejected"})

AtomicPublication ==
    IF phase = "ready"
    THEN sqlOK /\ disk = verified /\ segment = disk /\ partition = disk
    ELSE segment = checkpoint /\ partition = checkpoint

RecoveryTerminates == <>Terminal
====

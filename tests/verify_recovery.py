"""Exhaustive recovery checks and unsigned proofs derived from K guards."""

import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "specs/recovery"
STORE = ROOT / "src/infrastructure/segment_store.k"
JAR = Path(os.environ.get("TLA2TOOLS_JAR", ROOT / ".tools/tla2tools.jar")).resolve()
VARS = ("valid_bytes", "valid_msgs", "db_bytes", "db_msgs", "synced_bytes")


def checked(condition, message):
    if not condition:
        raise RuntimeError(message)


def verify_anchors():
    anchors = {}
    for line in (SPEC / "anchors.sha256").read_text().splitlines():
        digest, path = line.split()
        checked(path not in anchors, f"Duplicate anchor {path}")
        anchors[path] = digest
    checked(set(anchors) == {
        "src/infrastructure/segment_store.k",
        "src/infrastructure/segment_gc.k",
        "src/application/consumer_group_service.k",
        "src/application/identity_service.k",
        "src/interfaces/binary_router.k",
        "specs/recovery/SessionRecovery.tla",
        "specs/recovery/SessionRecovery.cfg",
        "src/application/topology_service.k",
        "src/domain/stream_ctx.k",
        "specs/recovery/FileReclamation.tla",
        "specs/recovery/FileReclamation.cfg",
        "src/infrastructure/hot_engine.k",
        "src/infrastructure/metadata_store.k",
        "src/domain/cluster_ctx.k",
        "src/domain/message_ctx.k",
        "src/application/system_service.k",
        "src/application/messaging_service.k",
        "src/application/broker_runtime.k",
        "src/infrastructure/schema.k",
        "specs/recovery/ProducerRecovery.tla",
        "specs/recovery/ProducerRecovery.cfg",
        "src/interfaces/cli.k",
        "specs/recovery/SegmentRecovery.tla",
        "specs/recovery/SegmentRecovery.cfg",
    }, "Incomplete recovery anchors")
    for path, digest in anchors.items():
        actual = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
        checked(actual == digest, f"Recovery proof is stale, review {path}")


def prove_checkpoint():
    # Translate the complete K guard, accepting only a conjunction of
    # comparisons between the declared u64 inputs. A changed grammar fails.
    source = STORE.read_text()
    matches = re.findall(r"fn covers_checkpoint\(([^)]*)\) -> bool \{\s*return ([^;]+);\s*\}", source)
    checked(len(matches) == 1, "Missing or ambiguous checkpoint guard")
    params, body = matches[0]
    checked([word.strip() for word in params.split(",")] == [f"{v}: u64" for v in VARS],
            "Unexpected checkpoint guard signature")
    terms = []
    for condition in body.split(" && "):
        match = re.fullmatch(r"(\w+) >= (\w+)", condition)
        checked(match and all(v in VARS for v in match.groups()), f"Unsupported guard {condition}")
        terms.append(f"(bvuge {match[1]} {match[2]})")
    checked(len(set(terms)) == len(terms) == 3, "Expected three distinct checkpoint guards")

    # Independent requirement: accepting a prefix that loses even one
    # byte or message from a durable checkpoint must be impossible.
    declarations = "\n".join(f"(declare-const {v} (_ BitVec 64))" for v in VARS)
    loss = "(or (bvult valid_bytes db_bytes) (bvult valid_msgs db_msgs) (bvult valid_bytes synced_bytes))"

    def solve(guards, expected):
        query = f"""(set-logic QF_BV)
{declarations}
(assert (and {' '.join(guards)}))
(assert {loss})
(check-sat)
"""
        if expected == "sat":
            query += f"(get-value ({' '.join(VARS)}))\n"
        proc = subprocess.run(["z3", "-in"], input=query, text=True, capture_output=True,
                              check=True, timeout=30)
        lines = proc.stdout.splitlines()
        checked(not proc.stderr and lines and lines[0] == expected, proc.stdout + proc.stderr)
        if expected == "unsat":
            checked(len(lines) == 1, proc.stdout)
            print("Z3 covers_checkpoint unsat")
            return
        values = dict((k, int(v, 16)) for k, v in re.findall(r"\((\w+) #x([0-9a-f]+)\)", proc.stdout))
        checked(set(values) == set(VARS), "Missing Z3 counterexample")
        vb, vm, db, dm, sync = (values[v] for v in VARS)
        checked(vb < db or vm < dm or vb < sync, "Spurious counterexample")
        print(f"Z3 removed {set(terms) - set(guards)} sat {values}")

    solve(terms, "unsat")
    for i in range(len(terms)):
        solve(terms[:i] + terms[i+1:], "sat")


def prove_vote():
    """Derive the vote guard from the ordered early returns in the K function."""
    source = (ROOT / "src/domain/cluster_ctx.k").read_text()
    matches = re.findall(r"fn can_grant_view_vote\(([^)]*)\) -> bool \{(.*?)^\}", source, re.S | re.M)
    checked(len(matches) == 1, "Missing or ambiguous vote guard")
    params, body = matches[0]
    widths = {"local_view": 32, "last_voted_view": 32, "last_voted_for": 32,
              "local_log_len": 64, "candidate_view": 32, "candidate_id": 32,
              "candidate_log_len": 64}
    signature = [f"{k}: u{v}" for k, v in widths.items()]
    checked([p.strip() for p in params.split(",")] == signature, "Unexpected vote signature")

    def translate(k_source):
        gates = []
        while k_source.strip() != "return true;":
            step = re.match(r"\s*if ([^{}]+)\s*\{\s*return false;\s*\}", k_source)
            checked(step, "Unrecognized vote control flow")
            k_source = k_source[step.end():]
            # The grammar permits comparisons joined by either && or ||.
            # Unhandled expressions or types need a proof update.
            expr = step[1].strip()
            checked(not ("||" in expr and "&&" in expr), "Unsupported mixed expression")
            join, op = (" || ", "or") if "||" in expr else (" && ", "and")
            terms = []
            for part in expr.split(join):
                m = re.fullmatch(r"(\w+) (==|!=|<|<=) (\w+)", part)
                checked(m, f"Unsupported vote condition {part}")
                left, comp, right = m.groups()
                checked(left in widths, f"Unknown input {left}")
                if right == "0":
                    right = f"(_ bv0 {widths[left]})"
                else:
                    checked(widths.get(right) == widths[left], f"Invalid input {right}")
                compare = {"==": "=", "!=": "distinct", "<": "bvult", "<=": "bvule"}[comp]
                terms.append(f"({compare} {left} {right})")
            rejection = terms[0] if len(terms) == 1 else f"({op} {' '.join(terms)})"
            gates.append(f"(not {rejection})")
        return f"(and {' '.join(gates)})"

    declarations = "\n".join(f"(declare-const {k} (_ BitVec {w}))" for k, w in widths.items())
    violation = """(or (= candidate_id (_ bv0 32))
        (bvuge local_view candidate_view)
        (bvugt last_voted_view candidate_view)
        (and (= candidate_view last_voted_view) (distinct last_voted_for (_ bv0 32))
             (distinct candidate_id last_voted_for))
        (bvugt local_log_len candidate_log_len))"""
    mutations = {
        "stale_view": " || candidate_view <= local_view",
        "double_vote": "if candidate_view == last_voted_view && last_voted_for != 0 && last_voted_for != candidate_id {\n        return false;\n    }",
        "stale_log": "if candidate_log_len < local_log_len { return false; }",
    }
    for name, removed in [("original", None), *mutations.items()]:
        if removed:
            checked(body.count(removed) == 1, f"Stale vote mutation {name}")
        acceptance = translate(body.replace(removed, "") if removed else body)
        query = f"(set-logic QF_BV)\n{declarations}\n(assert {acceptance})\n(assert {violation})\n(check-sat)\n"
        if removed:
            # Keep the proof over all bit patterns. Require counterexamples
            # representable by actual wire node IDs as an additional check.
            query = query.replace("(check-sat)", """(assert (bvule candidate_id (_ bv127 32)))
(assert (bvule last_voted_for (_ bv127 32)))
(check-sat)""")
            query += f"(get-value ({' '.join(widths)}))\n"
        proc = subprocess.run(["z3", "-in"], input=query, text=True, capture_output=True,
                              check=True, timeout=30)
        expected = "sat" if removed else "unsat"
        checked(not proc.stderr and proc.stdout.splitlines()[0] == expected,
                proc.stdout + proc.stderr)
        if removed:
            values = {k: int(v, 16) for k, v in re.findall(r"\((\w+) #x([0-9a-f]+)\)", proc.stdout)}
            checked(set(values) == set(widths), "Missing vote witness")
            lv, vv, vf, ll, cv, cid, cl = (values[k] for k in widths)
            faults = {"stale_view": cv <= lv, "double_vote": cv == vv and vf not in (0, cid),
                      "stale_log": cl < ll}
            checked(faults[name] and sum(faults.values()) == 1 and cid != 0 and cv >= vv,
                    f"Spurious vote witness {values}")
            print(f"Z3 can_grant_view_vote {name} sat {values}")
        else:
            checked(proc.stdout.strip() == "unsat", proc.stdout)
            print("Z3 can_grant_view_vote unsat")


def prove_identifier():
    source = (ROOT / "src/infrastructure/metadata_store.k").read_text()
    matches = re.findall(r"fn valid_allocated_id\(value: i64\) -> bool \{\s*return ([^;]+);\s*\}", source)
    checked(len(matches) == 1, "Missing or ambiguous ID guard")
    operators = {">": "bvsgt", ">=": "bvsge", "<": "bvslt", "<=": "bvsle"}
    guards = []
    for clause in matches[0].split(" && "):
        match = re.fullmatch(r"value (>=?|<=?) (\d+)", clause)
        checked(match and int(match[2]) <= 2**63 - 1, f"Unexpected ID guard {clause}")
        guards.append(f"({operators[match[1]]} value (_ bv{match[2]} 64))")
    checked(len(set(guards)) == len(guards) == 2, "Expected two distinct ID bounds")
    # A successful narrow-to-u32 conversion must be nonzero and invertible
    # by zero extension, including for every negative signed SQLite value.
    for omit in [None, *guards]:
        conditions = " ".join(g for g in guards if g != omit)
        query = f"""(set-logic QF_BV)
(declare-const value (_ BitVec 64))
(define-fun narrowed () (_ BitVec 32) ((_ extract 31 0) value))
(assert (and {conditions}))
(assert (or (= narrowed (_ bv0 32)) (not (= ((_ zero_extend 32) narrowed) value))))
(check-sat)
"""
        if omit:
            query += "(get-value (value))\n"
        proc = subprocess.run(["z3", "-in"], input=query, capture_output=True, text=True, timeout=15)
        checked(proc.returncode == 0 and not proc.stderr, proc.stderr or proc.stdout)
        if not omit:
            checked(proc.stdout.strip() == "unsat", proc.stdout)
            print("Z3 valid_allocated_id unsat")
        else:
            match = re.fullmatch(r"sat\n\(\(value #x([a-f0-9]{16})\)\)", proc.stdout.strip())
            checked(match, proc.stdout)
            value = int(match[1], 16)
            checked(not 0 < value <= 2**32 - 1, f"Spurious ID witness {value}")
            print(f"Z3 valid_allocated_id removed {omit} sat value={value}")


def prove_retirement():
    # Translate the actual SQL UPDATE and both parameter positions. Integer
    # inputs are SQLite row counts / byte counts, bounded to signed int64.
    source = (ROOT / "src/application/topology_service.k").read_text()
    transaction = source.split("fn retire_segment_tx(", 1)[1].split("fn retire_candidates(", 1)[0]
    checked(all(transaction.count(f"seg.{field} > 0x7fffffffffffffff") == 1
                for field in ("start_offset", "size_bytes", "messages_count")),
            "Missing signed SQLite range checks")
    checked(transaction.count("let args: i64[5] = [seg.size_bytes as! i64, seg.messages_count as! i64, "
                              "seg.stream_id, seg.topic_id, seg.partition_id];") == 1,
            "Stale retirement SQL bindings")
    matches = re.findall(
        r"UPDATE kmq_partitions\s+SET (.+?)\s+WHERE stream_id=\?3 AND topic_id=\?4 AND partition_id=\?5"
        r"\s+AND ([^\n]+)\s+\"\"\", args\[\.\.\]\)", transaction)
    checked(len(matches) == 1, "Missing or ambiguous segment retirement update")
    cols = ("segments_count", "size_bytes", "messages_count")
    incoming = {"1": "1", "?1": "remove_bytes", "?2": "remove_messages"}
    symbols = (*cols, "remove_bytes", "remove_messages")
    assignments, condition = matches[0]
    post = {}
    for assign in assignments.split(", "):
        match = re.fullmatch(r"(\w+)=\1-(1|\?[12])", assign)
        checked(match and match[1] in cols and match[1] not in post, f"Unsupported update {assign}")
        post[match[1]] = f"(- {match[1]} {incoming[match[2]]})"
    checked(set(post) == set(cols), "Missing partition counter")
    guards = []
    for term in condition.split(" AND "):
        match = re.fullmatch(r"(\w+)(>=|>)(1|\?[12])", term)
        checked(match and match[1] in cols, f"Unsupported retirement predicate {term}")
        guards.append(f"({match[2]} {match[1]} {incoming[match[3]]})")
    checked(len(set(guards)) == len(guards) == 3, "Expected three distinct retirement predicates")
    declarations = "\n".join(f"(declare-const {name} Int)\n(assert (and (>= {name} 0) "
                             f"(<= {name} 9223372036854775807)))" for name in symbols)
    violation = (f"(or (< {post[cols[0]]} 1) (< {post[cols[1]]} 0) (< {post[cols[2]]} 0) "
                 f"(not (= {post[cols[0]]} (- segments_count 1))) "
                 f"(not (= {post[cols[1]]} (- size_bytes remove_bytes))) "
                 f"(not (= {post[cols[2]]} (- messages_count remove_messages))))")
    for omit in [None, *guards]:
        checks = " ".join(g for g in guards if g != omit)
        query = f"(set-logic QF_LIA)\n{declarations}\n(assert (and {checks}))\n(assert {violation})\n(check-sat)\n"
        if omit:
            query += f"(get-value ({' '.join(symbols)}))\n"
        proc = subprocess.run(["z3", "-in"], input=query, capture_output=True, text=True, timeout=15)
        checked(proc.returncode == 0 and not proc.stderr, proc.stderr or proc.stdout)
        if not omit:
            checked(proc.stdout.strip() == "unsat", proc.stdout)
            print("Z3 retire_segment_tx unsat")
        else:
            values = {k: int(v) for k, v in re.findall(r"\((\w+) (\d+)\)", proc.stdout)}
            checked(proc.stdout.startswith("sat\n") and set(values) == set(symbols), proc.stdout)
            checked(values["segments_count"] < 2 or values["size_bytes"] < values["remove_bytes"]
                    or values["messages_count"] < values["remove_messages"], f"Spurious witness {values}")
            print(f"Z3 retire_segment_tx removed {omit} sat {values}")


def verify_tlc(module, liveness, mutants):
    checked(JAR.is_file(), "Set TLA2TOOLS_JAR to tla2tools.jar")
    source = (SPEC / f"{module}.tla").read_text()
    cfg = (SPEC / f"{module}.cfg").read_text()
    checks = re.findall(r"^(INVARIANT|PROPERTY) (\w+)$", cfg, re.M)
    checked([name for _, name in checks] == list(mutants), "Mutant coverage mismatch")
    checked([name for kind, name in checks if kind == "PROPERTY"] == [liveness],
            "Expected a single liveness check")

    def run(model, name, code, complete):
        with tempfile.TemporaryDirectory(prefix="kmq-tlc-") as tmp:
            path = Path(tmp)
            (path / f"{module}.tla").write_text(model)
            (path / f"{module}.cfg").write_text(cfg)
            command = ["java", "-XX:+UseParallelGC", "-cp", str(JAR), "tlc2.TLC",
                       "-workers", "1", "-cleanup", "-config", f"{module}.cfg"]
            if complete and code == 12:
                command.append("-continue")
            proc = subprocess.run(command + [module], cwd=path, text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
            output = proc.stdout
        expected_rc = 0 if complete and code == 12 else code
        checked(proc.returncode == expected_rc, output[-2000:])
        errors = set(re.findall("^Error: (.*)$", output, re.M))
        if code == 0:
            checked(not errors and "Model checking completed. No error has been found." in output,
                    output[-2000:])
        elif code == 12:
            checked(errors == {f"Invariant {name} is violated.", "The behavior up to this point is:"}
                    and "State 2:" in output, str(errors))
        else:
            # TLC 1.7.4 reports a generic temporal failure. It identifies
            # this exact property because the config has only one PROPERTY.
            trace = "The following behavior constitutes a counter-example:"
            checked(errors in ({f"Temporal property {name} was violated.", trace},
                               {"Temporal properties were violated.", trace})
                    and "Stuttering" in output, str(errors))
        if complete:
            match = re.search(r"^\d+ states generated, \d+ distinct states found, 0 states left on queue\.$",
                              output, re.M)
            checked(match and "Finished checking temporal properties" in output, output[-2000:])
            print(f"TLC {name} {'counterexample' if code else 'pass'} {match[0]}")

    run(source, module, 0, True)
    for kind, name in checks:
        old, new = mutants[name]
        checked(source.count(old) == 1, f"Stale mutation {name}")
        mutant = source.replace(old, new)
        if kind == "INVARIANT":
            # Require standard TLC's safety failure first. The second pass
            # reports all violations and exhausts the mutant state space.
            run(mutant, name, 12, False)
            run(mutant, name, 12, True)
        else:
            run(mutant, name, 13, True)


if __name__ == "__main__":
    verify_anchors()
    prove_checkpoint()
    prove_vote()
    prove_retirement()
    prove_identifier()
    verify_tlc("SegmentRecovery", "RecoveryTerminates", {
        "InvalidInputPreserved": ("IF authentic", "IF TRUE"),
        "AtomicPublication": ("segment' = IF sqlOK THEN verified ELSE segment", "segment' = verified"),
        "RecoveryTerminates": ('phase\' = "publish"', 'phase\' = "validate"'),
    })
    verify_tlc("ProducerRecovery", "ProducerRecoveryTerminates", {
        "SequentialFrames": ("Append(disk, <<producer, requested>>)", "Append(disk, <<producer, 0>>)"),
        "AcknowledgedOnlyAfterSync": ("confirmed' = confirmed", "confirmed' = [confirmed EXCEPT ![producer] = requested]"),
        "ProducerAndHeadPublishedTogether": ("head' = Len(disk)", "head' = head"),
        "ProducerRecoveryTerminates": (
            "head' = Len(disk)\n    /\\ phase' = \"ready\"",
            "head' = Len(disk)\n    /\\ phase' = \"recovery\"",
        ),
    })
    verify_tlc("FileReclamation", "CleanupTerminates", {
        "LiveFilesPreserved": ("files' = files\n", "files' = files \\ {p}\n"),
        "DetachedFilesScheduled": ("pending' = pending \\cup {p}", "pending' = pending"),
        "NoReuseBeforeAcknowledgment": ("p \\notin pending", "TRUE"),
        "CleanupTerminates": ("pending' = pending \\ {p}", "pending' = pending"),
    })
    verify_tlc("SessionRecovery", "SessionRecoveryTerminates", {
        "AuthenticatedSessionsPersisted": (
            "active' = IF saved THEN active \\cup {c} ELSE active", "active' = active \\cup {c}"),
        "MembershipHasSession": ("members' = IF saved THEN members \\ {c} ELSE members", "members' = members"),
        "LostAssignmentsFenced": (
            "generation' = IF members = {} THEN generation ELSE generation + 1", "generation' = generation"),
        "SessionRecoveryTerminates": ("recovering' = FALSE", "recovering' = TRUE"),
    })

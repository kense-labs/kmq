"""Run the repository's TLA+ cases in CI without machine-local tooling."""

from pathlib import Path
import re
import subprocess
import sys
import tempfile

from verify_recovery import JAR, ROOT, checked


def declared(cfg):
    # Both INVARIANT Name and INVARIANTS followed by one name per line.
    return set(re.findall(r"^(?:INVARIANT[ \t]+|[ \t]+)(\w+)[ \t]*$", cfg, re.M))


def verify_targets(path):
    targets = path.read_text().splitlines()
    required = {f"{cfg.stem} / {name}"
                for cfg in (ROOT / "specs/tla").glob("*.cfg")
                for name in declared(cfg.read_text())}
    checked(len(targets) == len(set(targets)) == len(required) == 50 and set(targets) == required,
            f"Incomplete or duplicate mutant coverage. Missing {required - set(targets)}, "
            f"unexpected {set(targets) - required}, total {len(targets)}")
    print(f"Verified exact counterexamples for all {len(targets)} distinct invariants")


def verify_anchors(specs):
    files = sorted((ROOT / "specs/tla").glob("*.tla"))
    checked({p.stem for p in files} == set(specs) and len(specs) == 13, "Incomplete TLC inventory")
    total = 0
    for path in files:
        source = path.read_text()
        anchors = re.findall(r"^\\\* anchor \w+: (.+)$", source, re.M)
        checked(anchors, f"Missing anchors for {path}")
        for anchor in anchors:
            if anchor.startswith("model-only "):
                continue
            match = re.fullmatch(r"(src/[\w/.]+\.k):(\d+)(?:-(\d+))?@([0-9a-f]+)", anchor)
            checked(match, f"Unsupported anchor {anchor}")
            name, first, last, rev = match.groups()
            lines = subprocess.check_output(["git", "show", f"{rev}:{name}"], text=True).splitlines()
            checked(1 <= int(first) <= int(last or first) <= len(lines), f"Invalid anchor {anchor}")
            total += 1
    print(f"Validated {total} source references against the revisions pinned in the TLA+ specs")


def check_model(spec, config, mutation):
    source, cfg = spec.read_text(), config.read_text()
    checked(declared(cfg) == declared(spec.with_suffix(".cfg").read_text()) and declared(cfg),
            f"Inconsistent checks in {config}")
    if mutation:
        name, line, old, new = mutation
        lines = source.splitlines(keepends=True)
        idx = int(line) - 1
        checked(name in declared(cfg) and old != new and lines[idx].count(old) == 1,
                f"Invalid mutation for {name}")
        lines[idx] = lines[idx].replace(old, new, 1)
        source = "".join(lines)
    with tempfile.TemporaryDirectory(prefix="kmq-tlc-") as tmp:
        root = Path(tmp)
        (root / spec.name).write_text(source)
        (root / "case.cfg").write_text(cfg)
        command = ["java", "-XX:+UseParallelGC", "-cp", str(JAR), "tlc2.TLC",
                   "-workers", "1", "-cleanup", "-config", "case.cfg", spec.stem]
        proc = subprocess.run(command, cwd=root, text=True, timeout=180,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        log = proc.stdout
    if mutation:
        checked(proc.returncode == 12 and f"Error: Invariant {name} is violated." in log
                and "State 2:" in log, log[-2400:])
        print(f"reason: Invariant {name} is violated.")
    else:
        stats = re.search(r"^[\d,]+ states generated, [\d,]+ distinct states found, 0 states left on queue\.$",
                          log, re.M)
        checked(proc.returncode == 0 and stats and "Model checking completed. No error has been found." in log,
                log[-2400:])
        print(stats[0])


if __name__ == "__main__":
    if sys.argv[1] == "anchors":
        verify_anchors(sys.argv[2:])
    elif sys.argv[1] == "targets":
        verify_targets(Path(sys.argv[2]))
    else:
        check_model(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:])

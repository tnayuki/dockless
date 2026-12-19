#!/usr/bin/env python3
"""A pull request's conformance claims: the tests it says now pass on dockless, and whether they do.

A claim is a line of the pull request's description:

    Conformance: SUITE ARCH TEST [CASES]

SUITE is gvisor or ltp, ARCH arm64, amd64 or 386 (386: LTP's only), TEST a test of the suite (gVisor's
binary, as socket_ip_udp_loopback_test; LTP's name in runtest/syscalls, as accept01), CASES (gVisor's
only) googletest's patterns joined by colons, as AllUDPSockets/*:AllUDPSockets/AllSocketPairTest.Foo/0;
none is every case. A claim covers the cases it names that pass on Linux; it holds when each of them
passes on dockless. A line that starts with "Conformance:" and is not a claim is an error.

    claims.py parse BODY_FILE CLAIMS_FILE      the claims to CLAIMS_FILE; to stdout, the workflow's outputs
                                               (targets: a JSON list of {suite, arch, runner, only});
                                               exits 3 when a Conformance: line is not a claim
    claims.py passing CLAIMS_FILE SUITE ARCH LINUX_RESULTS_DIR OUT_FILE
                                               run-in-container.sh's /p/passing.txt for the claimed cases
    claims.py check CLAIMS_FILE RESULTS_DIR OUT_FILE
                                               whether they hold, in Markdown; exits 1 when one does not
                                               (or a side's results are missing or cut short: an
                                               infrastructure failure, not a verdict on the claim)
"""
import fnmatch
import importlib.util
import json
import os
import re
import sys
from collections import defaultdict

spec = importlib.util.spec_from_file_location("report", os.path.join(os.path.dirname(os.path.abspath(__file__)), "report.py"))
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)

RUNNERS = {"arm64": "ubuntu-24.04-arm", "amd64": "ubuntu-24.04", "386": "ubuntu-24.04"}
SUITE_ARCHS = {"gvisor": {"arm64", "amd64"}, "ltp": {"arm64", "amd64", "386"}}
CLAIM = re.compile(r"^\s*Conformance:\s*(\S+)\s+(\S+)\s+(\S+)(?:\s+(\S+))?\s*$", re.IGNORECASE)
CLAIMISH = re.compile(r"^\s*Conformance:", re.IGNORECASE)
COMMENT_BUDGET = 60000  # a comment holds 65536 characters; the rest of it, the workflow's


class Missing(Exception):
    """A side's results that are not there, or a run cut short."""


def read(path):
    """[(suite, arch, test, [patterns])] of CLAIMS_FILE (its lines: suite, arch, test, patterns or *)."""
    claims = []
    for line in open(path):
        parts = line.split()
        if len(parts) == 4:
            claims.append((parts[0], parts[1], parts[2], parts[3].split(":")))
    return claims


def parse(body, out):
    claims, errors = [], []
    for line in open(body, errors="replace"):
        text = line.strip().strip("`")
        m = CLAIM.match(text)
        if not m:
            if CLAIMISH.match(text):
                errors.append(f"{text}: not SUITE ARCH TEST [CASES]")
            continue
        suite, arch, test, cases = m.group(1).lower(), m.group(2), m.group(3), m.group(4)
        if arch not in SUITE_ARCHS.get(suite, ()):
            errors.append(f"{line.strip()}: no {suite} on {arch}")
        elif not re.fullmatch(r"[\w.+-]+", test):
            errors.append(f"{line.strip()}: {test} is not a test's name")
        elif suite == "ltp" and cases:
            errors.append(f"{line.strip()}: an LTP test has no cases to name")
        else:
            claims.append((suite, arch, test, cases or "*"))
    for e in errors:
        print(f"::error::{e}", file=sys.stderr)
    if errors:
        sys.exit(3)  # (the workflow tells these from claims.py failing otherwise by this status)
    with open(out, "w") as f:
        for c in claims:
            f.write(" ".join(c) + "\n")
    tests = defaultdict(list)
    for suite, arch, test, _ in claims:
        if test not in tests[(suite, arch)]:
            tests[(suite, arch)].append(test)
    targets = [{"suite": s, "arch": a, "runner": RUNNERS[a], "only": " ".join(t)} for (s, a), t in sorted(tests.items())]
    print(f"targets={json.dumps(targets)}")
    print(f"any={'true' if targets else 'false'}")


def covers(claims, suite, arch, test, case):
    for s, a, t, patterns in claims:
        if (s, a, t) == (suite, arch, test) and any(fnmatch.fnmatchcase(case, p) for p in patterns):
            return True
    return False


def side_dirs(root, suite, arch, side):
    """SIDE's results for SUITE on ARCH, each run to its end (run-in-container.sh's complete), or Missing."""
    dirs = [os.path.join(root, e) for e in sorted(os.listdir(root)) if os.path.isdir(os.path.join(root, e))
            and re.fullmatch(rf"results-{suite}-{arch}-{side}(?:-\d+)?", e)] if os.path.isdir(root) else []
    if not dirs:
        raise Missing(f"no {side} results for {suite} {arch}")
    short = [d for d in dirs if not (os.path.exists(os.path.join(d, "complete"))
                                     and os.path.exists(os.path.join(d, "status.txt")))]
    if short:
        raise Missing(f"the {side} run of {suite} {arch} was cut short")
    return dirs


def linux_passes(claims, suite, arch, root):
    cases, _ = report.load(side_dirs(root, suite, arch, "linux"), suite)
    return sorted(k for k, s in cases.items() if s == "pass" and covers(claims, suite, arch, k[0], k[1] or "*"))


def passing(claims_file, suite, arch, root, out):
    try:
        base = linux_passes(read(claims_file), suite, arch, root)
    except Missing as e:
        sys.exit(f"claims.py: {e}")
    by_test = defaultdict(list)
    for test, case in base:
        by_test[test].append(case)
    with open(out, "w") as f:
        for test, cs in by_test.items():
            f.write(test + ("" if suite == "ltp" else " " + ":".join(cs)) + "\n")
    print(f"{len(base)} claimed cases of {len(by_test)} tests pass on Linux")


def check(claims_file, root, out):
    claims = read(claims_file)
    md = ["## Conformance claims", "",
          "The cases this pull request says now pass on dockless (its `Conformance:` lines) that pass on Linux, "
          "run on dockless built from it (macOS runner, the translator).", "",
          "| claim | pass on Linux | pass on dockless | |", "|---|---:|---:|---|"]
    failed, refuted, notes, infra = False, False, [], []
    for suite, arch in sorted({(c[0], c[1]) for c in claims}):
        mine_claims = [c for c in claims if (c[0], c[1]) == (suite, arch)]
        try:
            base = linux_passes(claims, suite, arch, root)
            dcases, dtests = report.load(side_dirs(root, suite, arch, "dockless"), suite)
        except Missing as e:
            failed = True
            infra.append(str(e))
            for c in mine_claims:
                label = f"`{suite} {arch} {c[2]}" + ("" if c[3] == ["*"] else " " + ":".join(c[3])) + "`"
                md.append(f"| {label} | | | not checked: {e} |")
            continue
        results = list(report.compare(base, dcases, dtests))
        for c in mine_claims:
            mine = [(k, s) for k, s in results if covers([c], suite, arch, k[0], k[1] or "*")]
            ok = sum(1 for _, s in mine if s == "pass")
            label = f"`{suite} {arch} {c[2]}" + ("" if c[3] == ["*"] else " " + ":".join(c[3])) + "`"
            if not mine:
                verdict = "no case of it passes on Linux"
            elif ok == len(mine):
                verdict = "holds"
            else:
                verdict = "does not hold"
                notes.append((label, [(k[1] or k[0], s) for k, s in mine if s != "pass"]))
            failed |= verdict != "holds"
            refuted |= verdict != "holds"
            md.append(f"| {label} | {len(mine)} | {ok} | {verdict} |")
    ends = []
    if refuted:
        ends.append("A claim does not hold: the check fails.")
    if infra:
        ends.append("A side's results are missing or cut short (" + "; ".join(infra) + "): an infrastructure "
                    "failure, not a verdict on those claims" + ("" if refuted else ". The check fails; run it again")
                    + ".")
    end = " ".join(ends) or "Every claim holds."
    full = md + ["", end]
    # (the table, as many rows as the comment holds: a description may claim hundreds; the log has it all)
    head = md[:6]
    rows = md[6:]
    room = COMMENT_BUDGET // 2 - len("\n".join(head))
    kept = []
    for r in rows:
        if room - len(r) - 1 < 0:
            kept.append(f"| … {len(rows) - len(kept)} more claims: the Check job's log has them all | | | |")
            break
        kept.append(r)
        room -= len(r) + 1
    md = head + kept
    # (the cases each claim lost, as many as the comment holds)
    budget = COMMENT_BUDGET - len("\n".join(md)) - len(end) - 200
    for label, lost in notes:
        part = ["", f"### {label}", "", "| case | on dockless |", "|---|---|"]
        part += [f"| {case} | {s} |" for case, s in lost[:50]]
        if len(lost) > 50:
            part.append(f"| … {len(lost) - 50} more | |")
        text = "\n".join(part)
        if len(text) > budget:
            md += ["", "… the other claims' cases are in the run's results."]
            break
        md += part
        budget -= len(text) + 1
    md += ["", end]
    open(out, "w").write("\n".join(md) + "\n")
    print("\n".join(full))
    sys.exit(1 if failed else 0)


def main():
    cmd = sys.argv[1]
    if cmd == "parse":
        return parse(sys.argv[2], sys.argv[3])
    if cmd == "passing":
        return passing(*sys.argv[2:7])
    if cmd == "check":
        return check(*sys.argv[2:5])
    sys.exit(f"claims.py: {cmd} is not a command")


if __name__ == "__main__":
    main()

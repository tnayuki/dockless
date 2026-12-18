#!/usr/bin/env python3
"""A pull request's conformance claims: the tests it says now pass on dockless, and whether they do.

A claim is a line of the pull request's description:

    Conformance: SUITE ARCH TEST [CASES]

SUITE is gvisor or ltp, ARCH arm64, amd64 or 386 (386: LTP's only), TEST a test of the suite (gVisor's
binary, as socket_ip_udp_loopback_test; LTP's name in runtest/syscalls, as accept01), CASES (gVisor's
only) googletest's patterns joined by colons, as AllUDPSockets/*:AllUDPSockets/AllSocketPairTest.Foo/0;
none is every case. A claim covers the cases it names that pass on Linux; it holds when each of them
passes on dockless.

    claims.py parse BODY_FILE CLAIMS_FILE      the claims to CLAIMS_FILE; to stdout, the workflow's outputs
                                               (targets: a JSON list of {suite, arch, runner, only})
    claims.py passing CLAIMS_FILE SUITE ARCH LINUX_RESULTS_DIR OUT_FILE
                                               run-in-container.sh's /p/passing.txt for the claimed cases
    claims.py check CLAIMS_FILE RESULTS_DIR OUT_FILE
                                               whether they hold, in Markdown; exits 1 when one does not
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
        m = CLAIM.match(line.strip().strip("`"))
        if not m:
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
        sys.exit(1)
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


def linux_passes(claims, suite, arch, root):
    dirs = [os.path.join(root, e) for e in sorted(os.listdir(root))
            if re.fullmatch(rf"results-{suite}-{arch}-linux(?:-\d+)?", e)]
    cases, _ = report.load(dirs, suite)
    return sorted(k for k, s in cases.items() if s == "pass" and covers(claims, suite, arch, k[0], k[1] or "*"))


def passing(claims_file, suite, arch, root, out):
    base = linux_passes(read(claims_file), suite, arch, root)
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
    failed, notes = False, []
    for suite, arch in sorted({(c[0], c[1]) for c in claims}):
        base = linux_passes(claims, suite, arch, root)
        dirs = [os.path.join(root, e) for e in sorted(os.listdir(root))
                if re.fullmatch(rf"results-{suite}-{arch}-dockless(?:-\d+)?", e)]
        dcases, dtests = report.load(dirs, suite)
        results = list(report.compare(base, dcases, dtests))
        for c in [c for c in claims if (c[0], c[1]) == (suite, arch)]:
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
            md.append(f"| {label} | {len(mine)} | {ok} | {verdict} |")
    for label, lost in notes:
        md += ["", f"### {label}", "", "| case | on dockless |", "|---|---|"]
        md += [f"| {case} | {s} |" for case, s in lost[:50]]
        if len(lost) > 50:
            md.append(f"| … {len(lost) - 50} more | |")
    md += ["", "Every claim holds." if not failed else "A claim does not hold: the check fails."]
    open(out, "w").write("\n".join(md) + "\n")
    print("\n".join(md))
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

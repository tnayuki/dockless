#!/usr/bin/env python3
"""Compares the conformance run's results on dockless with Linux's, case by case.

    scripts/conformance/report.py RESULTS_DIR OUT_DIR
    scripts/conformance/report.py --passing SUITE LINUX_RESULTS_DIR OUT_FILE   (what passed on Linux)

RESULTS_DIR holds a directory per run (the workflow's artifacts): results-SUITE-ARCH-linux-SHARD and
results-SUITE-ARCH-dockless-SHARD, each with run-in-container.sh's status.txt and the tests' output.
What passes on Linux is what dockless is measured against: a case Linux fails or skips (in the same
container, on the runner's kernel) says nothing about dockless. OUT_DIR gets report.md (also the job's
summary) and report.json, every case that passed on Linux and not on dockless with why.
"""
import json
import os
import re
import sys
from collections import defaultdict


def ltp_status(rc):
    # LTP's exit status is a mask of its results: 32 alone is TCONF, the test not applicable here
    if rc == 0:
        return "pass"
    if rc == 32:
        return "skip"
    if rc == 124:
        return "timeout"
    return f"fail (exit {rc})"


def load(dirs, suite):
    """{(test, case): status} and {test: (exit status, seconds)} over the shards' directories."""
    cases, tests = {}, {}
    for d in dirs:
        path = os.path.join(d, "status.txt")
        if not os.path.exists(path):
            continue
        for line in open(path):
            parts = line.split()
            if len(parts) != 3:
                continue
            name, rc, secs = parts[0], int(parts[1]), int(parts[2])
            tests[name] = (rc, secs)
            if suite == "ltp":
                cases[(name, "")] = ltp_status(rc)
                continue
            # googletest's lines, every run of the test (run-in-container.sh runs it again past a case that hung
            # or killed it; those cases are in NAME.died)
            try:
                log = open(os.path.join(d, name + ".log"), errors="replace")
            except OSError:
                continue
            for line in log:
                m = CASE.match(line)
                if m:
                    cases[(name, m.group(2))] = {"OK": "pass", "FAILED": "fail", "SKIPPED": "skip"}[m.group(1)]
            try:
                for line in open(os.path.join(d, name + ".died")):
                    parts = line.split()
                    if len(parts) == 2:
                        cases[(name, parts[0])] = died(int(parts[1]))
            except OSError:
                pass
    return cases, tests


# (a parameterized case's line has ", where GetParam() = ..." between its name and its time)
CASE = re.compile(r"^\[ +(OK|FAILED|SKIPPED) +\] ([^\s,]+)(?:, where .*)? \(\d+ ms\)$")


def died(rc):
    if rc == 124 or rc == 137:
        return "hung"
    if rc > 128:
        return f"killed by signal {rc - 128}"
    return f"exit {rc}"


def why_missing(tests, name):
    if name not in tests:
        return "not run"
    return f"not reached ({died(tests[name][0])})"


def compare(base, dcases, dtests):
    """(case, status on dockless) for each case of BASE, the (test, case) pairs that passed on Linux."""
    # (a parameterized case that hung or died stands for its test's other parameters, not run after it)
    died_like = {}
    for (t, c), st in dcases.items():
        if (st == "hung" or st.startswith("killed")) and re.search(r"/\d+$", c):
            died_like.setdefault((t, c.rsplit("/", 1)[0]), f"{st} (as {c.rsplit('/', 1)[1]})")
    for k in base:
        like = died_like.get((k[0], k[1].rsplit("/", 1)[0])) if re.search(r"/\d+$", k[1]) else None
        yield k, dcases.get(k) or like or why_missing(dtests, k[0])


def passing(suite, root, out):
    """What passed on Linux, for run-in-container.sh's /p/passing.txt: gVisor's a line per test (the test,
    then its cases joined by colons), LTP's a name a line."""
    dirs = [os.path.join(root, e) for e in sorted(os.listdir(root)) if re.fullmatch(r"results-\w+-\w+-linux(?:-\d+)?", e)]
    cases, _ = load(dirs, suite)
    by_test = defaultdict(list)
    for (test, case), status in sorted(cases.items()):
        if status == "pass":
            by_test[test].append(case)
    with open(out, "w") as f:
        for test, cs in by_test.items():
            f.write(test + ("" if suite == "ltp" else " " + ":".join(cs)) + "\n")
    print(f"{sum(len(v) for v in by_test.values())} cases of {len(by_test)} tests passed on Linux")


def main():
    if sys.argv[1] == "--passing":
        return passing(sys.argv[2], sys.argv[3], sys.argv[4])
    root, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    runs = defaultdict(lambda: {"linux": [], "dockless": []})
    for entry in sorted(os.listdir(root)):
        m = re.fullmatch(r"results-(\w+)-(\w+)-(linux|dockless)(?:-\d+)?", entry)
        if m:
            runs[(m.group(1), m.group(2))][m.group(3)].append(os.path.join(root, entry))

    md = ["# Linux conformance", ""]
    md.append("Cases that pass on Linux (Docker on a GitHub runner, the same image) and how many of them pass on "
              "dockless (macOS runner, the translator), which runs only those.")
    md.append("")
    md.append("| suite | arch | Linux passes | dockless passes | % |")
    md.append("|---|---|---:|---:|---:|")
    details, summary = [], {}
    for (suite, arch), sides in sorted(runs.items()):
        lcases, _ = load(sides["linux"], suite)
        dcases, dtests = load(sides["dockless"], suite)
        base = sorted(k for k, s in lcases.items() if s == "pass")
        lost = defaultdict(list)
        passed = 0
        for k, s in compare(base, dcases, dtests):
            if s == "pass":
                passed += 1
            else:
                lost[k[0]].append((k[1], s))
        pct = f"{100 * passed / len(base):.1f}" if base else "-"
        md.append(f"| {suite} | {arch} | {len(base)} | {passed} | {pct} |")
        summary[f"{suite}-{arch}"] = {
            "linux_pass": len(base), "dockless_pass": passed,
            "lost": {t: [{"case": c, "status": s} for c, s in v] for t, v in sorted(lost.items())},
            "dockless_seconds": {t: v[1] for t, v in sorted(dtests.items())},
        }
        details.append(f"## {suite} {arch}")
        details.append("")
        if not lost:
            details.append("Everything that passes on Linux passes on dockless.")
        else:
            details.append("| test | cases lost | why (first cases) |")
            details.append("|---|---:|---|")
            for t, v in sorted(lost.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:150]:
                why = sorted({s for _, s in v})
                first = ", ".join(c for c, _ in v[:3] if c)
                cell = "; ".join(why) + (f" — {first}" if first else "")
                details.append(f"| {t} | {len(v)} | {cell} |")
            if len(lost) > 150:
                details.append(f"| … {len(lost) - 150} more in report.json | | |")
        details.append("")
    md += [""] + details
    open(os.path.join(out, "report.md"), "w").write("\n".join(md) + "\n")
    json.dump(summary, open(os.path.join(out, "report.json"), "w"), indent=1)
    print("\n".join(md[:8 + len(runs)]))


if __name__ == "__main__":
    main()

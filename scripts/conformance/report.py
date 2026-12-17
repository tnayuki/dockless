#!/usr/bin/env python3
"""Compares the conformance run's results on dockless with Linux's, case by case.

    scripts/conformance/report.py RESULTS_DIR OUT_DIR

RESULTS_DIR holds a directory per run (the workflow's artifacts): results-SUITE-ARCH-linux and
results-SUITE-ARCH-dockless-SHARD, each with run-in-container.sh's status.txt (and googletest's reports).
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
            try:
                report = json.load(open(os.path.join(d, name + ".json")))
            except (OSError, ValueError):
                continue  # it died before googletest wrote its report: see the caller
            for ts in report.get("testsuites", []):
                for tc in ts.get("testsuite", []):
                    key = f"{ts['name']}.{tc['name']}"
                    if tc.get("result") == "SKIPPED" or tc.get("status") == "NOTRUN":
                        cases[(name, key)] = "skip"
                    elif tc.get("failures"):
                        cases[(name, key)] = "fail"
                    else:
                        cases[(name, key)] = "pass"
    return cases, tests


def why_missing(tests, name):
    if name not in tests:
        return "not run"
    rc = tests[name][0]
    if rc == 124 or rc == 137:
        return "timeout"
    if rc > 128:
        return f"killed by signal {rc - 128}"
    return f"no report (exit {rc})"


def main():
    root, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    runs = defaultdict(lambda: {"linux": [], "dockless": []})
    for entry in sorted(os.listdir(root)):
        m = re.fullmatch(r"results-(\w+)-(\w+)-(linux|dockless)(?:-\d+)?", entry)
        if m:
            runs[(m.group(1), m.group(2))][m.group(3)].append(os.path.join(root, entry))

    md = ["# Linux conformance", ""]
    md.append("Cases that pass on Linux (Docker on a GitHub runner, the same image) and how many of them pass on "
              "dockless (macOS runner, the translator).")
    md.append("")
    md.append("| suite | arch | Linux passes | dockless passes | % | dockless only |")
    md.append("|---|---|---:|---:|---:|---:|")
    details, summary = [], {}
    for (suite, arch), sides in sorted(runs.items()):
        lcases, _ = load(sides["linux"], suite)
        dcases, dtests = load(sides["dockless"], suite)
        base = sorted(k for k, s in lcases.items() if s == "pass")
        lost = defaultdict(list)
        passed = 0
        for k in base:
            s = dcases.get(k) or why_missing(dtests, k[0])
            if s == "pass":
                passed += 1
            else:
                lost[k[0]].append((k[1], s))
        extra = sum(1 for k, s in dcases.items() if s == "pass" and lcases.get(k) != "pass")
        pct = f"{100 * passed / len(base):.1f}" if base else "-"
        md.append(f"| {suite} | {arch} | {len(base)} | {passed} | {pct} | {extra} |")
        summary[f"{suite}-{arch}"] = {
            "linux_pass": len(base), "dockless_pass": passed, "dockless_only": extra,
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

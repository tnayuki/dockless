#!/usr/bin/env python3
"""Compares the conformance run's results on dockless with Linux's (or Windows'), case by case.

    scripts/conformance/report.py RESULTS_DIR OUT_DIR [--expect LINUX_SHARDS DOCKLESS_SHARDS SUITE-ARCH...]
    scripts/conformance/report.py --passing SUITE ARCH LINUX_RESULTS_DIR OUT_FILE   (what passed on Linux)
    scripts/conformance/report.py --new ARCH DOCKLESS_SHARD_DIR   (LTP's tests to run again: new failures)

RESULTS_DIR holds a directory per run (the workflow's artifacts): results-SUITE-ARCH-linux-SHARD and
results-SUITE-ARCH-dockless-SHARD, each with run-in-container.sh's status.txt and the tests' output.
The Windows suites' (windows/run.py's, libuv's and Go's) are results-SUITE-ARCH-windows-SHARD beside dockless's:
what passes on Windows is their baseline as Linux's is the Linux suites'.
What passes on Linux is what dockless is measured against: a case Linux fails or skips (in the same
container, on the runner's kernel) says nothing about dockless. OUT_DIR gets report.md (also the job's
summary) and report.json, every case that passed on Linux and not on dockless with why.

With --expect, each SUITE-ARCH is to have LINUX_SHARDS shards on Linux and DOCKLESS_SHARDS on dockless, each
run to its end (run-in-container.sh's `complete`). A dockless shard missing or cut short would count what
it did not run as lost; a Linux one shrinks the baseline (what did not run there is not run on dockless
either). Both are listed in the report, and OUT_DIR/complete says "true" only when every dockless shard is
there: the report to publish.

LTP's failures are held against known-failures.txt: OUT_DIR/new.txt lists those not in it, a line each
(empty: none), for the workflow to fail on. A shard's `again` directory is a second run of its new
failures: a test that passes there passes.
"""
import fnmatch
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


KNOWN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known-failures.txt")
ARCHES = ("arm64", "amd64", "386")


def known_failures():
    """{test: the architectures it is known to fail on} and the flaky tests, of known-failures.txt."""
    known, flaky = {}, set()
    for n, line in enumerate(open(KNOWN), 1):
        words = line.split("#")[0].split()
        if not words:
            continue
        test, on = words[0], words[1:]
        if test in known or test in flaky or not on or (on != ["flaky"] and set(on) - set(ARCHES)):
            sys.exit(f"report: known-failures.txt:{n}: not TEST ARCH... or TEST flaky, or a test twice: {line.strip()}")
        if on == ["flaky"]:
            flaky.add(test)
        else:
            known[test] = set(on)
    return known, flaky


def passed_again(d):
    """The tests of the shard's directory D that passed when run a second time (D/again)."""
    try:
        lines = [line.split() for line in open(os.path.join(d, "again", "status.txt"))]
    except OSError:
        return set()
    return {p[0] for p in lines if len(p) == 3 and p[1] == "0"}


def new_failures(arch, d):
    """The tests to run again: LTP's of the shard's directory D that failed and are not known to. (Only
    what passed on Linux ran there. With many of them something is broken, not flaky: none.)"""
    known, flaky = known_failures()
    cases, _ = load([d], "ltp")
    new = sorted(t for (t, _), st in cases.items() if st != "pass" and t not in flaky and arch not in known.get(t, ()))
    if len(new) > 20:
        print(f"report: {len(new)} new failures, not run again", file=sys.stderr)
        return
    print(" ".join(new))


def against_known(runs):
    """The report's section on LTP's failures against the known ones, and the new ones ("ARCH TEST: status")."""
    known, flaky = known_failures()
    new, gone, again = [], defaultdict(list), []
    for (suite, arch), sides in sorted(runs.items()):
        if suite != "ltp":
            continue
        lcases, _ = load(sides["linux"], suite)
        dcases, dtests = load(sides["dockless"], suite)
        again += [f"{arch} {t}" for d in sides["dockless"] for t in sorted(passed_again(d))]
        for (t, _), st in compare(sorted(k for k, s in lcases.items() if s == "pass"), dcases, dtests):
            # (not run: its shard was cut short, and the job of that failed by itself; or left out by ONLY)
            if t in flaky or st == "not run":
                continue
            if st == "pass" and arch in known.get(t, ()):
                gone[t].append(arch)
            elif st != "pass" and arch not in known.get(t, ()):
                new.append(f"{arch} {t}: {st}")
    lines = []
    if new:
        lines += ["## New failures", "", "They pass on Linux and are not in `scripts/conformance/known-failures.txt`:", ""]
        lines += [f"- {n}" for n in new] + [""]
    if gone:
        lines += ["## Known failures that pass now", "", "To take off `scripts/conformance/known-failures.txt`:", ""]
        lines += [f"- {t} {' '.join(on)}" for t, on in sorted(gone.items())] + [""]
    if again:
        lines += ["## Passed only the second time", "", ", ".join(again), ""]
    return lines, new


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
                cases[(name, "")] = "pass" if name in passed_again(d) else ltp_status(rc)
                continue
            if suite == "libuv":
                cases[(name, "")] = libuv_status(os.path.join(d, name + ".log"), name, rc)
                continue
            if suite == "go":
                cases[(name, "")] = go_status(os.path.join(d, name), name.partition(".")[2], rc)
                continue
            # googletest's lines, every run of the test (run-in-container.sh runs it again past a case that hung
            # or killed it; those cases are in NAME.died)
            try:
                log = open(os.path.join(d, name + ".log"), encoding="utf-8", errors="replace")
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


def libuv_status(log, name, rc):
    # its runner's TAP line for the test (test/runner.c), or how the run of it ended without one
    try:
        for line in open(log, encoding="utf-8", errors="replace"):
            m = re.match(rf"^(ok|not ok) \d+ - {re.escape(name)}( # SKIP)?", line)
            if m:
                return "skip" if m.group(2) else "pass" if m.group(1) == "ok" else f"fail (exit {rc})"
    except OSError:
        pass
    return exited(rc)


def go_status(path, test, rc):
    # the testing package's line for the test; one that passed in a program that then failed did not pass. (Its log is
    # path~.log when path.log is that of a test whose name differs in case alone)
    verdict = None
    d, name = os.path.split(path)
    log = path + ("~.log" if os.path.isdir(d) and name + "~.log" in os.listdir(d) else ".log")
    try:
        for line in open(log, encoding="utf-8", errors="replace"):
            m = re.search(rf"--- (PASS|SKIP|FAIL): {re.escape(test)} \(", line)
            if m:
                verdict = m.group(1)
            elif line.startswith("panic: test timed out"):
                return "hung"
    except OSError:
        pass
    if verdict == "FAIL":
        return f"fail (exit {rc})"
    if rc == 0:
        return {"PASS": "pass", "SKIP": "skip"}.get(verdict, "not run")
    return exited(rc)


def exited(rc):
    if rc == 124:
        return "hung"
    return f"exit 0x{rc & 0xFFFFFFFF:08x}" if rc < 0 or rc > 255 else f"exit {rc}"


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


def param_base(case):
    """A parameterized case's name without its parameter's (Prefix/Suite.Test/3, Prefix/Suite.Test/Name:
    after a slash past the test's name), or None."""
    _, dot, rest = case.partition(".")
    return case.rsplit("/", 1)[0] if dot and "/" in rest else None


def compare(base, dcases, dtests):
    """(case, status on dockless) for each case of BASE, the (test, case) pairs that passed on Linux."""
    # (a parameterized case that hung or died stands for its test's other parameters, not run after it)
    died_like = {}
    for (t, c), st in dcases.items():
        if (st == "hung" or st.startswith("killed")) and param_base(c):
            died_like.setdefault((t, param_base(c)), f"{st} (as {c.rsplit('/', 1)[1]})")
    for k in base:
        like = died_like.get((k[0], param_base(k[1]))) if param_base(k[1]) else None
        yield k, dcases.get(k) or like or why_missing(dtests, k[0])


def passing(suite, arch, root, out):
    """What passed on Linux, for run-in-container.sh's /p/passing.txt: gVisor's a line per test (the test,
    then its cases joined by colons), LTP's a name a line."""
    dirs = [os.path.join(root, e) for e in (sorted(os.listdir(root)) if os.path.isdir(root) else [])
            if re.fullmatch(rf"results-{suite}-{arch}-(?:linux|windows)(?:-\d+)?", e)]
    cases, _ = load(dirs, suite)
    by_test = defaultdict(list)
    for (test, case), status in sorted(cases.items()):
        if status == "pass":
            by_test[test].append(case)
    with open(out, "w") as f:
        for test, cs in by_test.items():
            f.write(test + ("" if suite in ("ltp", "libuv", "go") else " " + ":".join(cs)) + "\n")
    print(f"{sum(len(v) for v in by_test.values())} cases of {len(by_test)} tests passed on the baseline")


def asked_for(only, runs):
    """The report's section on a run of some tests (ONLY, names or patterns): each of them on both sides, not
    just what was lost. Also the patterns that no test of any suite run matched."""
    lines, seen = ["## The tests asked for", "", "| suite | arch | test | Linux | dockless |", "|---|---|---|---|---|"], set()
    for (suite, arch), sides in sorted(runs.items()):
        lcases, ltests = load(sides["linux"], suite)
        dcases, dtests = load(sides["dockless"], suite)
        seen |= set(ltests) | set(dtests)
        on_dockless = defaultdict(list)
        for (t, _), st in compare(sorted(k for k, s in lcases.items() if s == "pass"), dcases, dtests):
            on_dockless[t].append(st)
        for t in sorted(set(ltests) | set(dtests)):
            linux = [s for (test, _), s in lcases.items() if test == t]
            if suite == "ltp":
                left = "".join(linux) or "not run"
                right = "".join(on_dockless[t]) or "-"
            else:
                left = f"{linux.count('pass')} of {len(linux)} cases"
                right = f"{on_dockless[t].count('pass')} of {len(on_dockless[t])}" if on_dockless[t] else "-"
            lines.append(f"| {suite} | {arch} | {t} | {left} | {right} |")
    unmatched = [p for p in only.split() if not fnmatch.filter(seen, p)]
    if unmatched:
        lines += ["", f"**No test ran for:** {' '.join(f'`{p}`' for p in unmatched)}"]
    return lines + [""], unmatched


def main():
    if sys.argv[1] == "--passing":
        return passing(*sys.argv[2:6])
    if sys.argv[1] == "--new":
        return new_failures(*sys.argv[2:4])
    root, out = sys.argv[1], sys.argv[2]
    expect = None
    if len(sys.argv) > 3 and sys.argv[3] == "--expect":
        expect = {"linux": int(sys.argv[4]), "dockless": int(sys.argv[5]), "targets": sys.argv[6:]}
    os.makedirs(out, exist_ok=True)
    # (a Windows suite's baseline, Windows, is in Linux's place)
    runs, os_name = defaultdict(lambda: {"linux": [], "dockless": []}), "Linux"
    shards = defaultdict(set)  # (suite, arch, side): the shards that ran to their end
    # (no results at all, as when no shard uploaded any: an empty directory, all of it missing)
    for entry in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        m = re.fullmatch(r"results-(\w+)-(\w+)-(linux|windows|dockless)(?:-(\d+))?", entry)
        if m:
            side = "dockless" if m.group(3) == "dockless" else "linux"
            if m.group(3) == "windows":
                os_name = "Windows"
            runs[(m.group(1), m.group(2))][side].append(os.path.join(root, entry))
            if os.path.exists(os.path.join(root, entry, "complete")):
                shards[(m.group(1), m.group(2), side)].add(int(m.group(4) or 0))

    missing = {}  # "suite-arch": {"linux": [shards], "dockless": [shards]}
    if expect:
        for target in expect["targets"]:
            suite, arch = target.split("-", 1)
            runs[(suite, arch)]  # (a target with no results at all is still one)
            lacks = {side: [n for n in range(expect[side]) if n not in shards[(suite, arch, side)]]
                     for side in ("linux", "dockless")}
            if lacks["linux"] or lacks["dockless"]:
                missing[target] = lacks
    # (no results at all is not a complete run, with --expect or without)
    complete = bool(runs) and not any(v["dockless"] for v in missing.values())

    md = [f"# {os_name} conformance", ""]
    if missing:
        md.append("**Incomplete run.** Shards missing or cut short (a job that failed, or lost its runner):")
        md.append("")
        for target, lacks in sorted(missing.items()):
            parts = [f"{side} {', '.join(map(str, v))}" for side, v in lacks.items() if v]
            md.append(f"- {target}: {'; '.join(parts)}")
        md.append("")
        md.append("A dockless shard missing counts its tests as lost; a Linux one leaves its tests out of both "
                  "columns." + ("" if complete else " This report is not published."))
        md.append("")
    md.append(f"Cases that pass on {os_name} (Docker on a GitHub runner, the same image) and how many of them pass on "
              "dockless (macOS runner, the translator), which runs only those.")
    md.append("")
    md.append(f"| suite | arch | {os_name} passes | dockless passes | % |")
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
        if missing.get(f"{suite}-{arch}", {}).get("dockless"):
            pct += " (incomplete)"
        md.append(f"| {suite} | {arch} | {len(base)} | {passed} | {pct} |")
        summary[f"{suite}-{arch}"] = {
            f"{os_name.lower()}_pass": len(base), "dockless_pass": passed,
            "missing_shards": missing.get(f"{suite}-{arch}", {"linux": [], "dockless": []}),
            "lost": {t: [{"case": c, "status": s} for c, s in v] for t, v in sorted(lost.items())},
            "dockless_seconds": {t: v[1] for t, v in sorted(dtests.items())},
        }
        details.append(f"## {suite} {arch}")
        details.append("")
        if not base:
            details.append(f"No baseline: nothing of it passed on {os_name} in this run, so nothing was measured.")
        elif not lost:
            details.append(f"Everything that passes on {os_name} passes on dockless.")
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
    # (ONLY: the tests the run was limited to, as run-in-container.sh took them)
    only, unmatched = os.environ.get("ONLY", ""), []
    if only.strip():
        section, unmatched = asked_for(only, runs)
        md += [""] + section
    section, new = against_known(runs)
    md += [""] + section + details
    open(os.path.join(out, "report.md"), "w").write("\n".join(md) + "\n")
    json.dump(summary, open(os.path.join(out, "report.json"), "w"), indent=1)
    open(os.path.join(out, "complete"), "w").write("true\n" if complete else "false\n")
    open(os.path.join(out, "new.txt"), "w").write("".join(n + "\n" for n in new))
    print("\n".join(md[: md.index("|---|---|---:|---:|---:|") + 1 + len(runs)]))
    if unmatched:
        sys.exit(f"report: no test ran for {' '.join(unmatched)}")


if __name__ == "__main__":
    main()

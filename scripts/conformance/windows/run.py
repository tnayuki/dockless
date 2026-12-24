#!/usr/bin/env python3
"""Runs a shard of a built Windows suite through `docker run`, on whatever DOCKER_HOST is: Docker on a
windows-2025 runner (the baseline) or dockless serve on a Mac. The container is the same image either way.

    scripts/conformance/windows/run.py SUITE SUITE_DIR RESULTS_DIR [SHARD SHARDS]
      SUITE libuv, or go (some of Go's standard packages' tests, a test PACKAGE.TEST)

PASSING: a passing.txt of report.py --passing (a test a line), to run only what passed on Windows.
TIMEOUT: the seconds a test may take (default 300); STARTUP: the seconds a container may take to begin
its first test (default 900). DOCKER_RUN: more `docker run` options, space-separated.

dockless's Windows containers take no mounts and no `docker exec`, so the suite goes in on the container's
stdin (a tar its tar.exe unpacks at C:\\c) and the results come out on its stdout, the same on both sides.
The script in the container marks each test's begin and end; a test that does not end within TIMEOUT is
noted as hung (124), its container removed, and the rest run in a new one. RESULTS_DIR gets status.txt
(a line per test: name, exit status, seconds, as ../run-in-container.sh writes it), NAME.log (its output;
NAME~.log for a name that differs from an earlier one in case alone), tests.txt (the tests of the suite,
listed by its own program) and the containers' output as they gave it: container-N.out what the script wrote,
container-N.err the rest (dockless's own messages, docker's errors), kept apart so none comes in the middle of
a test's line.
"""
import io
import os
import queue
import re
import subprocess
import sys
import tarfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DOCKER = os.environ.get("DOCKER", "docker")


def pinned(name):
    for line in open(os.path.join(HERE, "versions.sh")):
        m = re.match(rf"{name}=(\S+)", line)
        if m:
            return m.group(1)
    sys.exit(f"run: {name} is not in versions.sh")


def bundle(suite, suite_dir, tests):
    """The tar for the container's stdin: the suite under c/, its script as c/run.cmd, the tests to run."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        tar.add(suite_dir, arcname="c")
        for name, data in (("c/run.cmd", open(os.path.join(HERE, f"run-{suite}.cmd"), "rb").read()),
                           ("c/tests.txt", "".join(t + "\n" for t in tests).encode())):
            data = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")  # cmd's own line ends
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), int(time.time())
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class Container:
    """A `docker run -i` of the image with the suite on its stdin; its output a line at a time."""
    count = 0

    def __init__(self, image, data, args, out):
        Container.count += 1
        self.name = f"wconf-{os.getpid()}-{Container.count}"
        cmd = [DOCKER, "run", "-i", "--rm", "--name", self.name, "--platform", "windows/amd64",
               "--network", "none", *os.environ.get("DOCKER_RUN", "").split(),
               "-e", f"UV_TEST_TIMEOUT_MULTIPLIER={os.environ.get('UV_TEST_TIMEOUT_MULTIPLIER', '1')}",
               image, "cmd", "/c", "tar -xf - -C C:\\ && C:\\c\\run.cmd " + args]
        with open(os.path.splitext(out.name)[0] + ".err", "wb") as err:
            self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        self.lines = queue.Queue()
        self.out = out

        def feed():
            try:
                self.proc.stdin.write(data)
                self.proc.stdin.close()
            except OSError:
                pass

        def read():
            for raw in self.proc.stdout:
                out.write(raw)
                out.flush()
                self.lines.put(raw.decode("utf-8", "replace").rstrip("\r\n"))
            self.lines.put(None)

        threading.Thread(target=feed, daemon=True).start()
        threading.Thread(target=read, daemon=True).start()

    def line(self, deadline):
        """The next line, None at the end of the output, or TimeoutError past DEADLINE (time.monotonic())."""
        try:
            return self.lines.get(timeout=max(0.0, deadline - time.monotonic()))
        except queue.Empty:
            raise TimeoutError from None

    def remove(self):
        subprocess.run([DOCKER, "rm", "-f", self.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def pull(image):
    for attempt in range(8):
        if subprocess.run([DOCKER, "pull", "-q", "--platform", "windows/amd64", image]).returncode == 0:
            return
        time.sleep((attempt + 1) * 15)
    sys.exit(f"run: cannot pull {image}")


def listed(suite, suite_dir, image, results, startup):
    """The suite's tests, as its programs list them in the container (libuv's: a name a line, then its
    helpers in parentheses; Go's as run-go.cmd names them)."""
    with open(os.path.join(results, "list.out"), "wb") as out:
        c = Container(image, bundle(suite, suite_dir, []), "list", out)
        names, deadline = [], time.monotonic() + startup
        try:
            while (line := c.line(deadline)) is not None and line != "##dockless done":
                if re.match(r"^[a-z0-9_]+", line) and not line.startswith("##"):
                    names.append(line.split()[0])
        except TimeoutError:
            sys.exit("run: listing the tests took too long")
        finally:
            c.remove()
    if not names:
        sys.exit("run: the suite listed no tests (list.out)")
    return names


def main():
    suite, suite_dir, results = sys.argv[1], os.path.abspath(sys.argv[2]), sys.argv[3]
    shard, shards = (int(sys.argv[4]), int(sys.argv[5])) if len(sys.argv) > 5 else (0, 1)
    if suite not in ("libuv", "go"):
        sys.exit(f"run: {suite} is not a suite")
    timeout, startup = int(os.environ.get("TIMEOUT", "300")), int(os.environ.get("STARTUP", "900"))
    os.makedirs(results, exist_ok=True)
    image = pinned("WINDOWS_IMAGE")
    pull(image)

    if os.environ.get("PASSING"):
        tests = [line.split()[0] for line in open(os.environ["PASSING"]) if line.strip()]
    else:
        tests = listed(suite, suite_dir, image, results, startup)
    open(os.path.join(results, "tests.txt"), "w").write("".join(t + "\n" for t in tests))
    todo = [t for i, t in enumerate(tests) if i % shards == shard]
    print(f"run: {len(todo)} of {len(tests)} tests in shard {shard} of {shards}", flush=True)

    status = open(os.path.join(results, "status.txt"), "w")
    runs, idle_runs, logs = 0, 0, {}
    while todo:
        runs += 1
        out = open(os.path.join(results, f"container-{runs}.out"), "wb")
        c = Container(image, bundle(suite, suite_dir, todo), "", out)
        current, log, began, deadline = None, None, 0.0, time.monotonic() + startup
        done = []
        try:
            while True:
                line = c.line(deadline)
                if line is None or line == "##dockless done":
                    break
                # (an end after a last line of the test's without its line end)
                m = re.search(r"##dockless (?:(begin) (\S+)|(end) (\S+) (-?\d+))$", line)
                kind, name = (m.group(1) or m.group(3), m.group(2) or m.group(4)) if m else (None, None)
                if kind == "begin":
                    current, began = name, time.monotonic()
                    # (on Windows the default is a code page, without most of what a test may write)
                    # (and names that differ in case alone are one file's, there and on a Mac: the second's is NAME~.log)
                    again = logs.setdefault(current.lower(), current) != current
                    log = open(os.path.join(results, current + ("~.log" if again else ".log")), "w", encoding="utf-8")
                    deadline = began + timeout
                elif kind == "end" and current == name:
                    if m.start():
                        log.write(line[:m.start()] + "\n")
                    log.close()
                    status.write(f"{current} {int(m.group(5))} {int(time.monotonic() - began)}\n")
                    status.flush()
                    done.append(current)
                    current, log, deadline = None, None, time.monotonic() + timeout
                elif log:
                    log.write(line + "\n")
        except TimeoutError:
            pass
        c.remove()
        out.close()
        if current:
            # hung (past TIMEOUT) or the container went in the middle of it: noted, and on past it
            log.close()
            status.write(f"{current} 124 {int(time.monotonic() - began)}\n")
            status.flush()
            done.append(current)
            print(f"run: {current} did not end; on in a new container", flush=True)
        todo = [t for t in todo if t not in set(done)]
        idle_runs = 0 if done else idle_runs + 1
        if todo and idle_runs >= 2:
            sys.exit(f"run: two containers in a row ran no test; {len(todo)} left not run")
    status.close()
    open(os.path.join(results, ".done"), "w").close()


if __name__ == "__main__":
    main()

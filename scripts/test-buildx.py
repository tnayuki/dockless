#!/usr/bin/env python3
"""Exercise the actual Buildx CLI with a dedicated Dockless store and private sockets."""

import argparse

import base64
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

from buildx_network import exercise as exercise_network
from buildx_policy import exercise as exercise_policy

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / ".test-data/tools"
AUTH = base64.b64encode(b"fixture:fixture").decode()


def repository(root, name, files, child=None):
    repo = root / (name + ".git")
    work = root / name
    work.mkdir()

    def git(*args):
        return subprocess.check_output(
            ["/usr/bin/git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args],
            cwd=work, env=dict(PATH="/usr/bin:/bin", HOME=str(root), GIT_CONFIG_NOSYSTEM="1"), text=True,
        ).strip()

    git("init", "-q")
    for path, data in files.items():
        (work / path).write_text(data)
    if child:
        (work / ".gitmodules").write_text('[submodule "dep"]\n\tpath = dep\n\turl = ../child.git\n')
    git("add", ".")
    if child:
        git("update-index", "--add", "--cacheinfo", "160000", child, "dep")
    git("commit", "-qm", "test")
    git("clone", "--bare", "-q", ".", str(repo))
    git("--git-dir=" + str(repo), "update-server-info")
    return git("rev-parse", "HEAD")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, data=b"", kind="application/octet-stream", **headers):
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Type", kind)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def serve(self):
        url = urlsplit(self.path)
        path = url.path
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if path == "/old.git/info/refs":
            return self.reply(301, Location="/parent.git/info/refs?" + url.query)
        if self.headers.get("Authorization") != "Basic " + AUTH:
            return self.reply(401, **{"WWW-Authenticate": 'Basic realm="fixture"'})
        if path.startswith(("/child.git/", "/parent.git/")):
            item = (self.server.root / path[1:]).resolve()
            if self.server.root / path.split("/")[1] in item.parents and item.is_file():
                return self.reply(200, item.read_bytes(), "text/plain")
        if self.command == "POST":
            if path == "/v2/test/blobs/uploads/":
                return self.reply(307, Location="/uploads/new")
            if path == "/uploads/new":
                return self.reply(202, Location="next?state=kept")
        if self.command == "PUT":
            if path == "/uploads/next":
                return self.reply(308, Location="/done?" + url.query)
            if path == "/done":
                query = parse_qs(url.query)
                digest = "sha256:" + hashlib.sha256(body).hexdigest()
                if query == {"digest": [digest], "state": ["kept"]}:
                    self.server.objects["/v2/test/blobs/" + digest] = (body, "application/octet-stream")
                    return self.reply(201)
            if path.startswith("/v2/test/manifests/"):
                digest = "sha256:" + hashlib.sha256(body).hexdigest()
                self.server.objects[path] = self.server.objects["/v2/test/manifests/" + digest] = (body, self.headers["Content-Type"])
                return self.reply(201)
        if self.command == "GET" and path in self.server.objects:
            self.server.reads.add(path)
            return self.reply(200, *self.server.objects[path])
        self.reply(404)

    do_GET = do_POST = do_PUT = serve


@contextmanager
def engine(tmp, env):
    sock = tmp / "docker.sock"
    remote = tmp / "bk.sock"
    env.update(DOCKER_HOST="unix://" + str(sock), DOCKLESS_TEST_LOCAL_GIT="1", DOCKLESS_TEST_LOCAL_PUSH="1",
               DOCKLESS_HOME=str(ROOT / ".test-data/buildx-home"), DOCKLESS_BUILDKIT_HISTORY_LOGS="1")
    # A deliberately denied source makes the guest frontend log a stack trace.
    # Preserve the server output for diagnostics when an expectation fails.
    with tempfile.TemporaryFile() as logs:
        proc = subprocess.Popen([ROOT / "bin/dockless", "serve", "--socket", sock, "--buildkit-socket", remote],
                                env=env, stderr=logs)
        try:
            for _ in range(150):
                if proc.poll() is not None:
                    raise RuntimeError("test server exited")
                if sock.is_socket() and remote.is_socket():
                    yield "unix://" + str(remote)
                    return
                time.sleep(.1)
            raise TimeoutError("test server did not start")
        except Exception:
            logs.seek(0)
            print(logs.read().decode(errors="replace"))
            raise
        finally:
            proc.terminate()
            proc.wait(timeout=15)


def exercise_native(docker, root):
    name = "dedicated"
    worker = "buildx_buildkit_" + name + "0"
    recipe = root / "project/Dockerfile"
    old = recipe.read_bytes()
    platforms = "linux/arm64,linux/amd64"
    docker("buildx", "create", "--driver", "docker-container", "--name", name,
           "--driver-opt", "memory=2g,cpu-quota=150000,cpu-period=100000")
    try:
        inspection = docker("buildx", "inspect", "--bootstrap", name)
        assert "docker-container" in inspection, inspection
        assert any(line.strip().endswith("overlayfs") and "worker.snapshotter" in line for line in inspection.splitlines()), inspection
        docker("exec", worker, "sh", "-ec", """
            test "$(uname -s)" = Linux
            test -x /usr/bin/buildkit-runc
            test "$(cat /sys/fs/cgroup/memory.max)" = 2147483648
            test "$(cat /sys/fs/cgroup/cpu.max)" = '150000 100000'
            mkdir /sys/fs/cgroup/check && rmdir /sys/fs/cgroup/check
            mkdir /mnt/test && mount -t tmpfs none /mnt/test && umount /mnt/test
            rmdir /mnt/test
        """)
        # Exercise the kernel interfaces with small, static programs on both instruction sets.
        probes = root / "probes"
        probes.mkdir()
        for arch, target in (("arm64", "aarch64"), ("amd64", "x86_64")):
            for case in ("mount", "overlay", "stacked", "metacopy", "mountapi", "idmap", "propagation",
                         "ns", "pidns", "cgroup", "fs", "rights", "probe"):
                output = root / "project" / arch if case == "probe" else probes / (case + "-" + arch)
                subprocess.run(["zig", "cc", "-target", target + "-linux-musl", "-static", "-Os", "-Wall", "-Wextra", "-Werror",
                                ROOT / "scripts/buildkit-native" / (case + ".c"), "-o", output], check=True)
                if case != "probe":
                    guest = ["--network", "none", "-v", str(probes) + ":/probes:ro", "--entrypoint", "/probes/" + output.name,
                             "moby/buildkit:buildx-stable-1"]
                    if case == "rights":
                        guest = ["--tmpfs", "/transfer:rw,size=1m", *guest, "/transfer"]
                    elif case == "overlay":
                        guest = ["-v", "/overlay-volume", *guest]
                    docker("run", "--rm", "--pull=never", "--privileged", *guest)
                    if case in ("mount", "overlay", "stacked", "metacopy", "mountapi", "idmap", "propagation"):
                        docker("run", "--rm", "--pull=never", *guest, "denied")
        print("OverlayFS, metacopy, mount propagation, ID mapping, namespace, filesystem, keyring and cgroup "
              "probes passed on arm64 and amd64", flush=True)
        recipe.write_text('FROM scratch\nARG TARGETARCH\nCOPY $TARGETARCH /probe\nRUN ["/probe", "record"]\n')
        build = ["buildx", "build", "--builder", name, "--progress=plain", "--platform", platforms]
        docker(*build, "--no-cache", "--load", "-t", "worker-multi:1", ".")
        for arch, uname in (("arm64", "aarch64"), ("amd64", "x86_64")):
            output = docker("run", "--rm", "--pull=never", "--platform", "linux/" + arch, "worker-multi:1", "/probe", "read")
            assert output.strip() == uname, output
        docker("buildx", "stop", name)
        docker("buildx", "inspect", "--bootstrap", name)
        replay = docker(*build, "-o", "type=local,dest=../worker-out", ".")
        assert replay.count("CACHED") >= 2, replay
        for arch, uname in (("arm64", "aarch64"), ("amd64", "x86_64")):
            assert (root / "worker-out" / ("linux_" + arch) / "arch").read_text().strip() == uname

        # A cache mount persists across instructions. Secret and tmpfs contents must disappear.
        (root / "mount-secret").write_text("native-check")
        recipe.write_text(
            'FROM scratch\nCOPY arm64 /probe\n'
            'RUN --mount=type=cache,target=/work --mount=type=tmpfs,target=/temporary '
            '--mount=type=secret,id=check,required=true ["/probe", "seed"]\n'
            'RUN --mount=type=cache,target=/work --mount=type=tmpfs,target=/temporary ["/probe", "verify"]\n'
        )
        docker("buildx", "build", "--builder", name, "--platform", "linux/arm64", "--no-cache",
               "--secret", "id=check,src=../mount-secret", "-o", "type=local,dest=../mount-out", ".")
        assert (root / "mount-out/verified").read_text() == "native-check"
        for path in ("work/marker", "temporary/marker", "run/secrets/check"):
            assert not (root / "mount-out" / path).exists(), path
        print("Native RUN cache persistence and secret and tmpfs isolation passed", flush=True)

        # Verify the same merged tree in the next snapshot and in the image imported by --load.
        recipe.write_text(
            'FROM scratch\nCOPY arm64 /probe\n'
            'RUN ["/probe", "layer-seed"]\nRUN ["/probe", "layer-edit"]\nRUN ["/probe", "layer-verify"]\n'
        )
        docker("buildx", "build", "--builder", name, "--platform", "linux/arm64", "--no-cache",
               "--load", "-t", "worker-layers:1", ".")
        docker("run", "--rm", "--pull=never", "worker-layers:1", "/probe", "layer-verify")
        print("OverlayFS copy-up, whiteouts and directory replacement survived image export and load", flush=True)
    finally:
        recipe.write_bytes(old)
        # A failed bootstrap may not have created a volume yet.
        if worker in docker("ps", "-a", "--format", "{{.Names}}").splitlines():
            try:
                if worker + "_state" in docker("volume", "ls", "-q").splitlines():
                    docker("buildx", "rm", "-f", name)
            finally:
                if worker in docker("ps", "-a", "--format", "{{.Names}}").splitlines():
                    docker("rm", "-f", worker)
    print("Docker-container, OverlayFS, cgroup limits, nested mounts, cross-platform RUN, --load and restart cache passed", flush=True)


def exercise(root, server, native_worker):
    host = "127.0.0.1:" + str(server.server_port)
    config = root / "config"
    config.mkdir()
    (config / "cli-plugins").symlink_to(TOOLS / "config/cli-plugins")
    (config / "config.json").write_text(json.dumps({"auths": {host: {"auth": AUTH}}}))
    env = dict(PATH="/usr/bin:/bin:/usr/sbin:/sbin", HOME=str(root), DOCKER_CONFIG=str(config), BUILDX_CONFIG=str(root / "buildx"))
    project = root / "project"
    project.mkdir()
    (project / "data").write_text("ok")
    recipe = project / "Dockerfile"
    recipe.write_text("FROM scratch\nCOPY data /test\n")

    def docker(*args, changes=None, failure=None):
        result = subprocess.run([TOOLS / "docker", *args], env={**env, **(changes or {})}, cwd=project,
                                timeout=180, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if (result.returncode != 0) != bool(failure) or (failure and failure not in result.stdout):
            raise RuntimeError(result.stdout)
        return result.stdout

    with engine(root, env) as remote:
        assert docker("info", "--format", "{{.DockerRootDir}}").strip() == env["DOCKLESS_HOME"]
        child = repository(root, "child", {"file": "submodule"})
        repository(root, "parent", {"Dockerfile": "FROM scratch\nCOPY dep/file /file\n"}, child)
        docker("buildx", "build", "--secret", "id=GIT_AUTH_HEADER." + host + ",env=GIT_HEADER",
               "-o", "type=local,dest=../git", "http://" + host + "/old.git", changes={"GIT_HEADER": "Basic " + AUTH})
        assert (root / "git/file").read_text() == "submodule"
        print("Git redirects and private submodules passed", flush=True)

        # Select a different frontend reference without another Internet download.
        images = docker("image", "ls", "-a", "--digests", "--format", "{{.Repository}}@{{.Digest}}")
        frontend = next(line for line in images.splitlines() if line.startswith("docker/dockerfile@sha256:"))
        alias = host + "/frontend:test"
        docker("tag", frontend, alias)
        original = recipe.read_text()
        recipe.write_text("# syntax=" + alias + "\n" + original)
        docker("buildx", "build", "-o", "type=local,dest=../syntax", ".")
        assert (root / "syntax/test").read_text() == "ok"
        recipe.write_text(original)
        print("Custom Dockerfile syntax passed", flush=True)

        image = host + "/test:v1"
        docker("buildx", "build", "--provenance=false", "--push", "-t", image, ".")
        assert "/v2/test/manifests/v1" in server.objects
        # Move the local tag. A forced pull must still return the published bytes.
        (project / "data").write_text("stale")
        docker("buildx", "build", "--load", "-t", image, ".")
        recipe.write_text("FROM " + host + "/missing:v1\n")
        policy = root / "policy.json"
        changes = {"EXPERIMENTAL_BUILDKIT_SOURCE_POLICY": str(policy)}
        rule = {"action": "DENY", "selector": {"identifier": "docker-image://*"}}
        policy.write_text(json.dumps({"version": 1, "rules": [rule]}))
        docker("buildx", "build", ".", changes=changes, failure="denied by policy")
        rule = {"action": "CONVERT", "selector": {"identifier": "docker-image://" + host + "/missing:*"},
                "updates": {"identifier": "docker-image://" + host + "/test:$1"}}
        policy.write_text(json.dumps({"version": 1, "rules": [rule]}))
        docker("buildx", "build", "--pull", "-o", "type=local,dest=../pull", ".", changes=changes)
        assert "/v2/test/manifests/v1" in server.reads and (root / "pull/test").read_text() == "ok"
        print("Registry authentication, upload redirects and source policies passed", flush=True)

        recipe.write_text("FROM scratch\nCOPY data /test\n")
        def check_load(tag, *builder):
            docker("buildx", "build", *builder, "--platform", "linux/arm64,linux/amd64", "--load", "-t", tag, ".")
            for arch in ("arm64", "amd64"):
                inspected = docker("image", "inspect", "--platform", "linux/" + arch, "--format", "{{.Architecture}}", tag)
                assert inspected.strip() == arch
            # A local-only image must also resolve through the frontend's
            # ResolveSourceMeta call, with no attempt to fetch this name.
            before = recipe.read_bytes()
            try:
                recipe.write_text("FROM " + tag + "\nCOPY data /copied\n")
                output = "../from-" + tag.split(":")[0]
                docker("buildx", "build", *builder, "--platform", "linux/arm64,linux/amd64", "-o", "type=local,dest=" + output, ".")
                for arch in ("arm64", "amd64"):
                    folder = project / output / ("linux_" + arch)
                    assert (folder / "test").read_text() == (folder / "copied").read_text() == "stale"
            finally:
                recipe.write_bytes(before)

        check_load("multi-test:1")
        docker("buildx", "create", "--driver", "remote", "--name", "isolated", remote)
        docker("buildx", "inspect", "--bootstrap", "isolated")
        check_load("load-multi:1", "--builder", "isolated")
        for kind in ("local", "tar"):
            output = "../conflict-" + kind
            docker("buildx", "build", "--builder", "isolated", "--platform", "linux/arm64,linux/amd64",
                   "-o", "type=" + kind + ",platform-split=false,dest=" + output, ".", failure="duplicate export path")
            destination = project / output
            assert not destination.exists() or (not any(destination.iterdir()) if kind == "local" else destination.stat().st_size == 0)
        docker("buildx", "build", "--builder", "isolated", "--load", "-t", "load-test:1", "--metadata-file", "../result.json", ".")
        ref = json.loads((root / "result.json").read_text())["buildx.build.ref"].split("/")[-1]
        logs = docker("buildx", "history", "logs", "--builder", "isolated", "--progress=plain", ref)
        assert "COPY data /test" in logs
        docker("buildx", "history", "rm", "--builder", "isolated", ref)
        assert "sha256:" in docker("image", "inspect", "load-test:1", "--format", "{{.Id}}")
        docker("buildx", "du", "--builder", "isolated", "--filter", "type=regular")
        docker("buildx", "prune", "--builder", "isolated", "-af", "--filter", "until=24h", "--reserved-space=1MB")
        (project / "docker-bake.hcl").write_text("""
target "base" {
  context = "."
  dockerfile-inline = "FROM scratch\\nCOPY data /test\\n"
}
target "app" {
  context = "."
  contexts = { base = "target:base" }
  dockerfile-inline = "FROM scratch\\nCOPY --from=base /test /result\\n"
  output = ["type=local,dest=./baked"]
}
""")
        docker("buildx", "bake", "--builder", "isolated", "app")
        assert (project / "baked/result").read_text() == "stale"
        recipe.write_text("FROM scratch\nCOPY data /cache-check\n")
        docker("buildx", "build", "--builder", "isolated", "--cache-to=type=local,dest=../cache,mode=max",
               "-o", "type=local,dest=../first", ".")
        selector = ["--builder", "isolated", "--filter", "description~=cache-check"]
        assert "/cache-check" in docker("buildx", "du", "--verbose", *selector)
        docker("buildx", "prune", "-af", *selector)
        assert "/cache-check" not in docker("buildx", "du", "--verbose", *selector)
        restored = docker("buildx", "build", "--builder", "isolated", "--progress=plain", "--cache-from=type=local,src=../cache",
                          "-o", "type=local,dest=../restored", ".")
        assert "CACHED" in restored and (root / "restored/cache-check").read_text() == "stale"
        docker("buildx", "rm", "isolated")
        print("Remote driver, merged output conflicts, --load, history, cache filters and Bake passed", flush=True)

        exercise_policy(docker, root)
        exercise_network(docker, root)
        if native_worker:
            exercise_native(docker, root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-worker", action="store_true", help="Also exercise the docker-container driver")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Handler) as http:
        http.root = Path(tmp).resolve()
        http.objects = {}
        http.reads = set()
        threading.Thread(target=http.serve_forever, daemon=True).start()
        try:
            exercise(http.root, http, options.native_worker)
        finally:
            http.shutdown()

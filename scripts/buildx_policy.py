"""Exercise Buildx's source policy metadata protocol with loopback fixtures."""

from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import tempfile
import threading
from urllib.parse import urlsplit


# Fixed, self-contained OpenSSH signature over the deterministic annotated
# tag below. The private key was discarded after signing this fixture.
TEST_PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILFkEQ6VB1qP50+gZKru4078oAPNGi3Se4QI/DGKCNtx"
TAG_SIGNATURE = b"""-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgsWQRDpUHWo/nT6Bkqu7j
TvygA80aLdJ7hAj8MYoI23EAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3Nz
aC1lZDI1NTE5AAAAQCjHB0Jc7nBWyKsLubtMFKBT3KWNFpe6uk9IvWKCJ9TvrK/o
3o7KBHKCcdHyJpsU8tIGvQc+P9vS09kxK11QkQY=
-----END SSH SIGNATURE-----
"""

INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
PAYLOAD = b"policy HTTP fixture\n"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def image_fixture():
    objects = {}

    def add(data, media_type, kind, **metadata):
        data = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        checksum = digest(data)
        objects[f"/v2/policy/{kind}/{checksum}"] = (data, media_type)
        return dict(mediaType=media_type, digest=checksum, size=len(data), **metadata)

    config = add(dict(architecture="arm64", os="linux", config={"Labels": {"fixture": "expected"}},
                      rootfs=dict(type="layers", diff_ids=[])), CONFIG, "blobs")
    image = add(dict(schemaVersion=2, mediaType=MANIFEST, config=config, layers=[]), MANIFEST, "manifests",
                platform=dict(os="linux", architecture="arm64"))
    attestation = add(dict(schemaVersion=2, mediaType=MANIFEST, config=config, layers=[], annotations={"org.opencontainers.image.title": "fixture attestation"}),
                      MANIFEST, "manifests",
                      platform=dict(os="unknown", architecture="unknown"),
                      annotations={"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": image["digest"]})
    index = add(dict(schemaVersion=2, mediaType=INDEX, manifests=[image, attestation]), INDEX, "manifests")
    objects["/v2/policy/manifests/latest"] = objects["/v2/policy/manifests/" + index["digest"]]
    objects["/v2/policy/referrers/" + attestation["digest"]] = (json.dumps(dict(schemaVersion=2, mediaType=INDEX, manifests=[])).encode(), INDEX)
    objects["/payload"] = (PAYLOAD, "application/octet-stream")
    return objects, attestation["digest"]


def git_fixture(root):
    work = root / "work"
    work.mkdir()
    env = dict(PATH="/usr/bin:/bin", HOME=str(root), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
               GIT_AUTHOR_DATE="2025-01-01T00:00:00Z", GIT_COMMITTER_DATE="2025-01-01T00:00:00Z")

    def git(*args, data=None):
        command = ["/usr/bin/git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                   "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args]
        return subprocess.check_output(command, cwd=work, env=env, input=data)

    git("init", "-q", "--object-format=sha1")
    (work / "Dockerfile").write_text("FROM scratch\nCOPY data /result\n")
    (work / "data").write_bytes(PAYLOAD)
    git("add", ".")
    git("commit", "-qm", "fixture commit")
    git("tag", "-a", "fixture-v1", "-m", "fixture tag")
    tag = git("cat-file", "tag", "fixture-v1")
    oid = git("hash-object", "-t", "tag", "-w", "--stdin", data=tag + TAG_SIGNATURE)
    git("update-ref", "refs/tags/fixture-v1", oid.decode().strip())
    git("clone", "--bare", "-q", ".", str(root / "repo.git"))
    git("--git-dir=" + str(root / "repo.git"), "update-server-info")


@contextmanager
def fixture_server(root):
    objects, attestation_digest = image_fixture()
    git_fixture(root)
    repo = (root / "repo.git").resolve()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            path = urlsplit(self.path).path
            if path in objects:
                data, kind = objects[path]
                self.server.reads.add(path)
            else:
                item = (root / path.lstrip("/")).resolve()
                if repo not in item.parents or not item.is_file():
                    self.send_response(404)
                    self.end_headers()
                    return
                data, kind = item.read_bytes(), "text/plain"
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.reads = set()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"127.0.0.1:{server.server_port}", objects, attestation_digest, server.reads
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def exercise(docker, root):
    """Use the integration harness's isolated Docker CLI, config and store."""
    root = Path(root)
    project = root / "project"
    recipe = project / "Dockerfile"
    original = recipe.read_bytes()
    try:
        with tempfile.TemporaryDirectory(prefix="policy-fixture-", dir=root) as fixture, \
                tempfile.TemporaryDirectory(prefix="policy-", dir=project) as policy_dir, \
                fixture_server(Path(fixture)) as (host, objects, attestation, reads):
            policy_dir = Path(policy_dir)

            def policy(name, condition):
                file = policy_dir / (name + ".rego")
                file.write_text('package docker\ndefault allow = false\n' + condition + '\ndecision := {"allow": allow}\n')
                return "filename=cwd://" + str(file.relative_to(project))

            def build(policy_arg, **kwargs):
                return docker("buildx", "build", "--platform", "linux/arm64", "--policy", policy_arg,
                              "--progress=plain", "--provenance=false", "--output=type=cacheonly", ".", **kwargs)

            reference = host + "/policy:latest"
            recipe.write_text("FROM " + reference + "\nCOPY data /result\n")
            allow = policy("image", 'allow if not input.image\nallow if input.image.labels.fixture == "expected"')
            build(allow)
            unsigned = policy("signature", 'allow if not input.image\nallow if count(input.image.signatures) > 0')
            build(unsigned, failure="not allowed by policy")
            assert "/v2/policy/referrers/" + attestation in reads
            evaluated = docker("buildx", "policy", "eval", "--print", "--fields", "image.signatures,image.labels", "docker-image://" + reference)
            assert json.loads(evaluated)["image"]["labels"]["fixture"] == "expected"

            # Corrupt an attestation object while preserving its length. The
            # registry descriptor still points at the good digest.
            attestation_path = "/v2/policy/manifests/" + attestation
            body, media = objects[attestation_path]
            objects[attestation_path] = (body[:-1] + b"!", media)
            build(unsigned, failure="invalid OCI attestation content digest or size")

            recipe.write_text("FROM scratch\nADD http://" + host + "/payload /data\n")
            http = policy("http", 'allow if not input.http\nallow if input.http.checksum == "' + digest(PAYLOAD) + '"')
            docker("buildx", "build", "--policy", http, "--provenance=false", "-o", "type=local,dest=../policy-http", ".")
            assert (root / "policy-http/data").read_bytes() == PAYLOAD

            (policy_dir / "fixture.pub").write_text(TEST_PUBLIC_KEY + "\n")
            git = policy("git", f"""allow if not input.git
allow if {{
    input.git.commit.message == "fixture commit"
    input.git.tag.message == "fixture tag"
    verify_git_signature(input.git.tag, "cwd://{policy_dir.name}/fixture.pub")
}}""")
            docker("buildx", "build", "--policy", git, "--provenance=false", "-o", "type=local,dest=../policy-git",
                   "http://" + host + "/repo.git#fixture-v1")
            assert (root / "policy-git/result").read_bytes() == PAYLOAD
    finally:
        recipe.write_bytes(original)
    print("Buildx source signature metadata passed", flush=True)

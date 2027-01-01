"""Exercise the exec proxy with loopback-only origin requests and a Buildx policy."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading


class ProxyOrigin(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.requests.append(self.path)
        content = b"proxy policy fixture\n"
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/denied")
            content = b""
        elif self.path == "/allowed":
            self.send_response(200)
        else:
            self.send_response(404)
            content = b""
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


def exercise(docker, root):
    project = root / "project"
    recipe = project / "Dockerfile"
    rego = project / "Dockerfile.rego"
    original = recipe.read_bytes()
    old_policy = rego.read_bytes() if rego.exists() else None
    inline = root / "network-proxy-policy.json"
    try:
        with ThreadingHTTPServer(("127.0.0.1", 0), ProxyOrigin) as origin:
            origin.requests = []
            worker = threading.Thread(target=origin.serve_forever, daemon=True)
            worker.start()
            try:
                url = f"http://127.0.0.1:{origin.server_port}"
                rego.write_text(f"""
package docker

default allow = true
default caps := {{}}
caps := {{"exec.proxy": true}} if input.env.capsRequest
allow := false if input.http.url == "{url}/denied"
allow := false if {{ input.http.host == "proxy-test.invalid"; input.http.path == "/denied" }}
decision := {{"allow": allow, "caps": caps}}
""")
                inline.write_text(json.dumps({"version": 1, "rules": [
                    {"action": "CONVERT", "selector": {"identifier": url + "/rewrite"},
                     "updates": {"identifier": url + "/allowed"}}
                ]}))
                recipe.write_text(f"""FROM busybox:latest@sha256:850f8d5ddea5167d5818f023fbbf809d9dcffc9d3c844e597e26b27b401ab7d5
RUN test -n "$HTTP_PROXY" && env NO_PROXY= no_proxy= wget -O- {url}/allowed | grep 'proxy policy fixture'
RUN env NO_PROXY= no_proxy= wget -O- {url}/rewrite | grep 'proxy policy fixture'
RUN ! env NO_PROXY= no_proxy= wget -S -O- {url}/denied > /tmp/deny 2>&1 && grep '403 Forbidden' /tmp/deny
RUN ! env NO_PROXY= no_proxy= wget -S -O- {url}/redirect > /tmp/redir 2>&1 && grep '403 Forbidden' /tmp/redir
RUN ! env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy wget -T 2 -O- http://10.89.255.254:{origin.server_port}/allowed
RUN ! wget -S -O- https://proxy-test.invalid/denied > /tmp/https 2>&1 && grep '403 Forbidden' /tmp/https
RUN --network=none test -z "$HTTP_PROXY" && ! ls /.dockless-proxy-ca-*.pem
""")
                result = docker("buildx", "build", "--progress=plain", "--provenance=false", "--output=type=cacheonly", ".",
                                changes={"EXPERIMENTAL_BUILDKIT_SOURCE_POLICY": str(inline)})
                assert "policy enabled network proxy" in result
                assert "DENY" in result and "403 Forbidden" in result
                assert origin.requests == ["/allowed", "/allowed", "/redirect"], origin.requests
                print("Buildx exec proxy, denied redirect and HTTPS, URL conversion, isolated network passed", flush=True)
            finally:
                origin.shutdown()
                worker.join()
    finally:
        recipe.write_bytes(original)
        if old_policy is None:
            rego.unlink(missing_ok=True)
        else:
            rego.write_bytes(old_policy)
        inline.unlink(missing_ok=True)

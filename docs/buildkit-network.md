# BuildKit exec network proxy

Buildx 0.39 policies can request network mediation with the `exec.proxy` capability. A policy can, for example,
select the capability and deny individual URLs in `Dockerfile.rego`:

```rego
package docker
default allow = true
default caps := {}
caps := {"exec.proxy": true} if input.env.capsRequest
allow := false if {
    input.http.host == "example.org"
    input.http.path == "/blocked"
}
decision := {"allow": allow, "caps": caps}
```

When `Control.Solve` enables `ProxyNetwork`, each network-enabled LLB execution runs inside its own closed
virtual network. The existing dockless egress helper allows one TCP destination, an ephemeral loopback
proxy started by the build worker, and its own synthetic DNS server. The helper's rules file is outside
all stage and mount paths. Direct IP connections, guest DNS requests to external resolvers, arbitrary
TCP tunnels and UDP egress cannot use that route. `RUN --network=none` keeps its own closed network
without the injected proxy. Host networking remains unsupported by the embedded worker.

The proxy injects upper- and lowercase proxy environment variables. A private, temporary CA and
per-host certificate terminate HTTPS CONNECT connections, allowing the BuildKit session or inline source
policy to authorize the actual HTTP request URL before forwarding it. Rewrites support URL-only GET
conversions; other conversions, unsupported policy metadata requests and failures to obtain a policy
decision are rejected. Redirects go back to the guest as HTTP responses and are independently checked
when followed. A relative redirect after a URL conversion is made absolute against the converted URL before
it is sent to the guest. The proxy uses the host's normal upstream TLS verification and adds no host trust settings.
The CA and its temporary trust bundle are scoped to one exec. The bundle is visible through environment
variables and read-only mounts over existing regular standard certificate bundle files. Applications with
private trust stores may need to respect those variables. HTTP/1.x is supported with bounded request bodies;
raw protocol tunnels and upgraded connections are unsupported. The proxy requests identity content encoding
and rejects non-identity response encodings with HTTP 502 because the host HTTP client may decode the body
without adjusting the encoding header. Query strings are included in policy decisions
but omitted from progress logs and attested material identifiers.

An exec requesting the proxy cannot run with a disabled engine sandbox or an already sandboxed launcher.
This mode uses new per-solve cache keys and executes network-enabled steps again so that a new policy has the
opportunity to evaluate the requests rather than reusing a previous result. Downstream cache keys incorporate
those steps' keys.

For max-mode SLSA v1 provenance, complete GET response bodies are hashed and recorded as materials.
Failed requests, non-GET methods, partial/transformed responses and responses with query-bearing URLs indicate
incomplete material capture. Captures belong to the gateway result and platform that produced them, including
results evaluated lazily. `complete-materials=true` rejects an incomplete proxy capture of the selected result
before export. The network metadata records mode `proxy` and available incomplete-material details.

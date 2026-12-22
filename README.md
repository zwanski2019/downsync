<!-- mcp-name: io.github.zwanski2019/downsync -->
# downsync

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![MCP server](https://img.shields.io/badge/MCP-server-8A2BE2.svg)](#mcp-server)
[![HTTP/3](https://img.shields.io/badge/HTTP%2F3-QUIC-orange.svg)](#how-it-works)

**A request smuggling scanner that asks the question nobody else asks: does your HTTP/3 path check what your HTTP/2 path checks?**

Edges like CDNs, load balancers and reverse proxies terminate HTTP/1.1, HTTP/2 and HTTP/3 with three separate codecs, then downgrade all of them to HTTP/1.1 for the back-end. HTTP/3 is the newest of the three and the least tested. downsync fires the same desync probes over all three protocols at the same origin and shows you, side by side, which path lets them through.

```
probe        h1              h2              h3
te-header                    rejected        DESYNC
crlf-value                   rejected        DESYNC
te-trailer                   rejected        DESYNC
  differential te-header: h2 rejected, h3 desync -> the h3 path skips a check the others make
```

It is scope-guarded (it will not send a packet to a host your scope file does not list), safe by default (no probe can leave bytes behind for the next user), and it ships an MCP server so your AI agent can run it under the same rules.

## What existing tools miss

| | downsync | [smugglex](https://github.com/hahwul/smugglex) | [http2smugl](https://github.com/neex/http2smugl) | [Burp HTTP Request Smuggler](https://github.com/PortSwigger/http-request-smuggler) |
|---|---|---|---|---|
| HTTP/1.1 CL.TE / TE.CL | yes (timing) | yes | no | yes |
| HTTP/2 downgrade (H2.CL, H2.TE, CRLF) | yes | yes | yes | yes |
| HTTP/3 downgrade (H3.CL, H3.TE, CRLF over QPACK) | **yes** | no | experimental, reuses the HTTP/2 probes | no |
| Same probe set across H1, H2 and H3, with a per-protocol differential | **yes** | no | no | no |
| Framing smuggled in the trailer section | **yes** | no | no | no |
| Refuses out-of-scope targets in code (plain file or [huntleash](https://github.com/zwanski2019/huntleash) policy) | **yes** | no | no | Burp target scope |
| MCP server for AI agents | **yes** | no | no | no |

downsync does not replace them. smugglex and Burp go deeper on HTTP/1.1 (CL.0, 0.CL, client-side desync, exploitation). downsync covers the cross-protocol part they don't.

## Install

You need Python 3.11+. With [uv](https://docs.astral.sh/uv/):

```bash
uvx --from git+https://github.com/zwanski2019/downsync downsync --help     # try it
uv tool install git+https://github.com/zwanski2019/downsync                 # install
# or
pipx install git+https://github.com/zwanski2019/downsync
```

## Try it on your own machine

`downsync demo` starts a local lab and scans it. Nothing leaves 127.0.0.1.

```bash
downsync demo                    # profile "edge": hardened HTTP/2, sloppy HTTP/3
downsync demo --profile classic  # textbook CL.TE on HTTP/1.1
downsync demo --profile secure   # every path validates: should find nothing
```

Real output of `downsync demo` (profile `edge`):

```
downsync 0.1.0  target https://127.0.0.1:8443/
scope: lab (127.0.0.1 only) (in scope via '127.0.0.1')
protocols: h1 ok (200 in 0.01s), h2 ok (200 in 0.01s), h3 ok (200 in 0.01s)

probe        h1              h2              h3
cl-mismatch                  rejected        DESYNC
cl-split                     rejected        DESYNC
te-header                    rejected        DESYNC
te-upper                     rejected        DESYNC
te-space                     rejected        DESYNC
crlf-value                   rejected        DESYNC
crlf-name                    rejected        DESYNC
crlf-path                    rejected        DESYNC
te-trailer                   rejected        DESYNC
cl-trailer                   clean           DESYNC
h1-cl-te     rejected
h1-te-cl     rejected

10 desync signal(s):
  [h3] cl-mismatch: valid 200 in 0.01s / invalid 504 in 4.01s (2/2 runs agree)
  [h3] cl-split: valid 200 in 0.01s / invalid 504 in 4.01s (2/2 runs agree)
  [h3] te-header: valid 200 in 0.01s / invalid 504 in 4.01s (2/2 runs agree)
  [h3] te-upper: valid 200 in 0.01s / invalid 504 in 4.01s (2/2 runs agree)
  [h3] te-space: valid 200 in 0.01s / invalid 504 in 4.01s (2/2 runs agree)
  [h3] crlf-value: valid 200 in 0.01s / invalid 504 in 4.01s (2/2 runs agree)
  [h3] crlf-name: valid 200 in 0.01s / invalid 504 in 4.01s (2/2 runs agree)
  [h3] crlf-path: valid 200 in 0.01s / invalid 504 in 4.01s (2/2 runs agree)
  [h3] te-trailer: valid 200 in 0.01s / invalid 504 in 4.02s (2/2 runs agree)
  [h3] cl-trailer: valid 200 in 0.01s / invalid 504 in 4.01s (2/2 runs agree)
  differential cl-mismatch: h2 rejected, h3 desync -> the h3 path skips a check the others make
  differential cl-split: h2 rejected, h3 desync -> the h3 path skips a check the others make
  differential te-header: h2 rejected, h3 desync -> the h3 path skips a check the others make
  differential te-upper: h2 rejected, h3 desync -> the h3 path skips a check the others make
  differential te-space: h2 rejected, h3 desync -> the h3 path skips a check the others make
  differential crlf-value: h2 rejected, h3 desync -> the h3 path skips a check the others make
  differential crlf-name: h2 rejected, h3 desync -> the h3 path skips a check the others make
  differential crlf-path: h2 rejected, h3 desync -> the h3 path skips a check the others make
  differential te-trailer: h2 rejected, h3 desync -> the h3 path skips a check the others make
  differential cl-trailer: h2 clean, h3 desync -> the h3 path skips a check the others make
```

The full run with JSON and the markdown evidence block is in [`docs/runs/`](docs/runs).

### Against real software: nginx 1.27

downsync should stay quiet in front of a proxy that does its job. Here it is against stock nginx 1.27 serving HTTP/1.1, HTTP/2 and HTTP/3 in front of the same lenient lab origin ([how to reproduce](lab/nginx/README.md)):

```
downsync 0.1.0  target https://127.0.0.1:9443/
scope: lab-scope.txt (in scope via '127.0.0.1')
protocols: h1 ok (200 in 0.01s), h2 ok (200 in 0.01s), h3 ok (200 in 0.01s)

probe        h1              h2              h3
cl-mismatch                  rejected        rejected
cl-split                     rejected        rejected
te-header                    clean           clean
te-upper                     rejected        rejected
te-space                     rejected        rejected
crlf-value                   rejected        rejected
crlf-name                    rejected        rejected
crlf-path                    rejected        rejected
te-trailer                   rejected        clean
cl-trailer                   rejected        clean
h1-cl-te     rejected
h1-te-cl     rejected

no desync signals.
  differential te-trailer: h2 rejected, h3 clean
  differential cl-trailer: h2 rejected, h3 clean
```

No desync on any protocol. The two differentials are real: nginx's HTTP/2 path drops the whole connection when a request carries trailers, while its HTTP/3 path accepts and discards them. Harmless here, but it shows the two codecs disagree, and that is where to dig.

## Usage

Make a scope file first. downsync never scans without one.

```bash
cat > scope.txt <<'EOF'
*.target.example
!admin.target.example
EOF

downsync check https://www.target.example/ --scope scope.txt
downsync scan  https://www.target.example/api --scope scope.txt
downsync scan  https://www.target.example/ --scope scope.txt --protocols h2,h3 --probes te-header,crlf-value
downsync scan  https://www.target.example/ --scope scope.txt --json out.json --evidence evidence.md
downsync probes -v
```

- **Scope**: `--scope FILE`, or `$DOWNSYNC_SCOPE`, or the huntleash policy for the folder if huntleash is installed. A plain scope file takes hosts, `*.wildcards`, IPs and CIDRs, with `!` to exclude. Hosts that resolve to private, loopback or link-local addresses are refused unless you list that range yourself. huntleash rate limits are honoured.
- **Pick a POST-able path**: probes are POSTs to the URL's path. An endpoint that answers POST quickly gives the cleanest timing.
- **`--connect IP`**: send to a specific edge IP while keeping the URL's host for SNI and `:authority`, to test one node.
- **Exit codes**: `0` nothing found, `3` desync signal, `2` usage or scope error.

## How it works

Every probe is a pair of requests that differ in one place only:

- the **valid twin** is well framed for every parser,
- the **invalid twin** only stalls a back-end that honours the smuggled framing (a chunked body with no last chunk, or a body shorter than its declared length).

If the valid twin comes back fast and the invalid twin stalls (a timeout, a 504 from the front-end, or another 5xx well after the valid answer), and that holds on every repeat (`--confirm`, default 2), the verdict is `desync`. A server that refuses the construct gets `rejected`; one that accepts it but re-frames it gets `clean`.

Invalid twins never carry spare bytes, so a hit makes the back-end wait instead of reading a second request. Nobody else's request gets poisoned. The one exception is `h1-te-cl`, which needs a trailing byte: it only runs once `h1-cl-te` has come back clear, which is the case where that byte is harmless.

Then downsync lines the verdicts up per probe across protocols. When one protocol rejects what another lets through, that is a **differential**: the weaker codec is where your report is.

### Probes

| id | protocols | what it sends |
|---|---|---|
| `cl-mismatch` | h2, h3 | content-length larger than the DATA (H2.CL / H3.CL) |
| `cl-split` | h2, h3 | the same lie spread over three DATA frames |
| `te-header` | h2, h3 | `transfer-encoding: chunked`, banned in HTTP/2 and HTTP/3 (H2.TE / H3.TE) |
| `te-upper` | h2, h3 | `Transfer-Encoding` with uppercase letters, malformed on the binary side |
| `te-space` | h2, h3 | `transfer-encoding ` with a trailing space in the name |
| `crlf-value` | h2, h3 | CRLF in a header value injects `transfer-encoding` |
| `crlf-name` | h2, h3 | CRLF in a header name |
| `crlf-path` | h2, h3 | CRLF in `:path` adds a header to the request line |
| `te-trailer` | h2, h3 | `transfer-encoding` sent as a trailer, for front-ends that fold trailers into the header block |
| `cl-trailer` | h2, h3 | `content-length` sent as a trailer |
| `h1-cl-te` | h1 | classic CL.TE, timing variant |
| `h1-te-cl` | h1 | classic TE.CL, timing variant (gated, see above) |

## MCP server

Three tools: `check_scope`, `list_probes`, `scan_target`. Every scan goes through the same scope guard, and an out-of-scope answer is final.

```bash
claude mcp add downsync -e DOWNSYNC_SCOPE=$PWD/scope.txt -- uvx --from git+https://github.com/zwanski2019/downsync downsync mcp
```

For Claude Desktop, Cursor, Windsurf or Gemini CLI:

```json
{
  "mcpServers": {
    "downsync": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/zwanski2019/downsync", "downsync", "mcp"],
      "env": { "DOWNSYNC_SCOPE": "/path/to/scope.txt" }
    }
  }
}
```

As a Claude Code plugin (MCP server + skill):

```
/plugin marketplace add zwanski2019/downsync
/plugin install downsync@downsync
```

## The lab

`downsync lab` runs an edge that speaks HTTP/1.1 and HTTP/2 over TLS on a TCP port and HTTP/3 on the same UDP port, and downgrades everything to a lenient HTTP/1.1 origin. Each protocol path is either safe (RFC 9113 / 9114 checks, re-framing) or sloppy (copies fields into HTTP/1.1 as they came).

| profile | h1 | h2 | h3 |
|---|---|---|---|
| `edge` (default) | safe | safe | sloppy |
| `classic` | trusts Content-Length (CL.TE) | safe | safe |
| `teCL` (use `--prefer cl`) | trusts chunked (TE.CL) | safe | safe |
| `secure` | safe | safe | safe |
| `leaky` | CL.TE | sloppy | sloppy |

```bash
downsync lab --profile leaky --port 8443
python -m downsync.lab.origin --port 18080   # just the origin, to put a real proxy in front
```

## Limits, honestly

- A `desync` verdict is a timing signal, not proof of impact. Confirm by hand with your own requests before you report, and follow the program's rules on desync testing.
- Front-ends that buffer the whole body and re-frame it will read `clean` even if their back-end is lenient. That is correct: they are not exploitable through these probes.
- HTTP/3 needs UDP 443 to be reachable from where you run it. Some corporate networks block it, and then `h3` shows as unavailable.
- TLS certificates are not verified by default (most targets are scanned through IPs, staging hosts or edge nodes). Use `--verify-tls` if you want it.

## Credits

James Kettle's desync research at PortSwigger, and the valid/invalid twin idea from neex's http2smugl. Built on [h2](https://github.com/python-hyper/h2) and [aioquic](https://github.com/aiortc/aioquic).

Part of a small set of hunting tools: [huntleash](https://github.com/zwanski2019/huntleash) (scope firewall for AI agents), [forkgap](https://github.com/zwanski2019/forkgap) (forks missing a CVE fix), [patchsiblings](https://github.com/zwanski2019/patchsiblings) (variant analysis from a repo's own fixes).

## License

MIT. Use it on targets you are allowed to test.

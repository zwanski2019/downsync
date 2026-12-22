# downsync: how it works

The README is the quick start. This is the detail.

## Scope files

downsync never sends a packet to a host your scope does not list. Scope comes from `-s FILE`, `$DOWNSYNC_SCOPE`, or the huntleash policy for the folder when [huntleash](https://github.com/zwanski2019/huntleash) is installed (its rate limits are honoured too).

```
*.target.example          # subdomains, not the apex
target.example            # the apex, on its own line
198.51.100.0/24           # a CIDR
!admin.target.example     # "!" excludes and wins
```

Hosts that resolve to private, loopback or link-local addresses are refused unless you list that range yourself. Out-of-scope URLs in a list are skipped with a `[SKIP]` line; the rest still run.

## Verdicts

| tag | meaning |
|---|---|
| `[VULN]` | at least one probe made the back-end hang on one protocol, on every repeat |
| `[SAFE]` | every protocol blocked or re-framed every probe |
| `[CHECK]` | some probe was inconclusive (slow baseline or repeats disagreed); rerun with `-t 15` |
| `[SKIP]` | out of scope, bad URL, or no protocol answered |

In the grid: `VULN` = desync signal, `blocked` = refused (RST, close or 400), `ok` = accepted but re-framed, `?` = inconclusive, `-` = not run.

Exit codes: `0` nothing found, `3` at least one `[VULN]`, `2` usage or scope error.

## All flags

```
downsync [URL ...] [-l FILE] [-s SCOPE] [options]
  -l, --list FILE       one URL per line (# comments ok); stdin works too
  -s, --scope FILE      scope file or huntleash policy
  -p, --protocols LIST  h1,h2,h3 (default all)
      --probes LIST     only these probe ids (downsync probes -v)
  -t, --timeout SEC     stall timeout (default 8)
      --confirm N       repeats a hit must survive (default 2)
      --delay SEC       pause between requests (default 0.5)
  -o, --json FILE       JSON results
      --md FILE         markdown evidence block for your report
      --connect IP      hit one edge IP, keep the URL's host for SNI/:authority
  -v, --verbose         grid for every target (default: only for one target)
      --silent          verdict lines only
      --no-color        plain output (NO_COLOR is honoured too)
```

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

## Compared with other tools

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

### Against real software: nginx 1.27

See [`lab/nginx/README.md`](../lab/nginx/README.md) to reproduce. Result: `[SAFE]` on HTTP/1.1, HTTP/2 and HTTP/3. One real per-protocol difference shows in the grid: nginx's HTTP/2 path closes the connection when a request carries trailers (`blocked`), its HTTP/3 path accepts and drops them (`ok`). Full output: [`runs/nginx-1.27.txt`](runs/nginx-1.27.txt).

## Limits, honestly

- A `desync` verdict is a timing signal, not proof of impact. Confirm by hand with your own requests before you report, and follow the program's rules on desync testing.
- Front-ends that buffer the whole body and re-frame it will read `clean` even if their back-end is lenient. That is correct: they are not exploitable through these probes.
- HTTP/3 needs UDP 443 to be reachable from where you run it. Some corporate networks block it, and then `h3` shows as unavailable.
- TLS certificates are not verified by default (most targets are scanned through IPs, staging hosts or edge nodes). Use `--verify-tls` if you want it.

## Credits

James Kettle's desync research at PortSwigger, and the valid/invalid twin idea from neex's http2smugl. Built on [h2](https://github.com/python-hyper/h2) and [aioquic](https://github.com/aiortc/aioquic).

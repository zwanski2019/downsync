<!-- mcp-name: io.github.zwanski2019/downsync -->
<h1 align="center">downsync</h1>

<p align="center"><b>Find HTTP request smuggling over HTTP/1.1, HTTP/2 <i>and HTTP/3</i>, and see which protocol lets it through.</b></p>

<p align="center">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
<a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.11%2B-blue.svg"></a>
<img src="https://img.shields.io/badge/HTTP%2F3-QUIC-orange.svg">
<a href="#ai-agents-mcp"><img src="https://img.shields.io/badge/MCP-server-8A2BE2.svg"></a>
<a href="https://github.com/zwanski2019/downsync/stargazers"><img src="https://img.shields.io/github/stars/zwanski2019/downsync?style=social"></a>
</p>

<p align="center"><img src="docs/demo.png" alt="downsync finding HTTP/3-only desync that HTTP/2 blocks" width="820"></p>

CDNs and load balancers run a separate parser for each protocol. HTTP/3 is the newest one and the least tested. downsync sends the **same** smuggling probes over all three protocols to the same site and points at the one that lets them through.

## Install

```bash
pipx install git+https://github.com/zwanski2019/downsync
```

or `uv tool install git+https://github.com/zwanski2019/downsync`, or try it without installing: `uvx --from git+https://github.com/zwanski2019/downsync downsync demo`

## Use

```bash
# 1. see it work on a local lab (nothing leaves 127.0.0.1)
downsync demo

# 2. scan a target in your scope
echo "*.target.com" > scope.txt
downsync https://www.target.com -s scope.txt

# 3. scan a list, save JSON and a report-ready evidence block
cat urls.txt | downsync -s scope.txt -o results.json --md evidence.md
```

One line per target:

```
[VULN] https://cdn.target.com/   h3: te-header, crlf-value  (h2 blocks them)
[SAFE] https://www.target.com/   h1/h2/h3 checked, nothing got through
[SKIP] https://other.com/        other.com is out of scope
```

## Why another smuggling tool

| | downsync | smugglex | http2smugl | Burp HTTP Request Smuggler |
|---|:-:|:-:|:-:|:-:|
| HTTP/1.1 CL.TE / TE.CL | ✅ | ✅ | ❌ | ✅ |
| HTTP/2 downgrade | ✅ | ✅ | ✅ | ✅ |
| **HTTP/3 downgrade** | ✅ | ❌ | experimental | ❌ |
| **Same probes on H1/H2/H3, side by side** | ✅ | ❌ | ❌ | ❌ |
| **Scope guard built in** | ✅ | ❌ | ❌ | Burp scope |
| **MCP server for AI agents** | ✅ | ❌ | ❌ | ❌ |

smugglex and Burp go deeper on HTTP/1.1 (CL.0, client-side desync, exploitation). downsync covers the cross-protocol gap. Use them together.

**Safe by default:** timing-only probes that never leave bytes for the next user, and no packet goes to a host your scope file doesn't list.

## AI agents (MCP)

```bash
claude mcp add downsync -e DOWNSYNC_SCOPE=$PWD/scope.txt -- uvx --from git+https://github.com/zwanski2019/downsync downsync mcp
```

Tools: `check_scope`, `list_probes`, `scan_target`. Same scope guard. Also a Claude Code plugin: `/plugin marketplace add zwanski2019/downsync`.

## More

- [How it works](docs/how-it-works.md): probes, verdicts, all flags, the lab, limits
- [Real runs](docs/runs): local lab and stock nginx 1.27 (HTTP/1.1 + 2 + 3)
- `downsync probes -v` lists every probe and why it matters

Part of a small hunting toolkit: [huntleash](https://github.com/zwanski2019/huntleash) · [forkgap](https://github.com/zwanski2019/forkgap) · [patchsiblings](https://github.com/zwanski2019/patchsiblings) · [sidedoors](https://github.com/zwanski2019/sidedoors)

## Legal

For targets you are authorized to test (bug bounty scope, your own systems, written permission). A `[VULN]` is a timing signal: confirm impact by hand on your own requests before you report. MIT licensed.

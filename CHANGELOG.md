# Changelog

## 0.2.0 (2026-12-22)

Easier to pick up.

- Just pass the URL: `downsync https://target -s scope.txt`. Lists with `-l FILE` or a pipe.
- One coloured verdict line per target: `[VULN]`, `[SAFE]`, `[CHECK]`, `[SKIP]`. Grid of probes x protocols under it.
- Short flags (`-s -p -t -o -l -v`), `--md` evidence, `--silent`, `--no-color`, `NO_COLOR` / `FORCE_COLOR`.
- An out-of-scope URL in a list is skipped, the rest still run.
- Shorter README with a demo image; the detail moved to `docs/how-it-works.md`.
- 5 new CLI tests (24 total).

## 0.1.0 (2026-12-22)

First release.

- Same probe set over HTTP/1.1, HTTP/2 and HTTP/3 (QUIC) with a per-protocol differential report.
- 12 probes: H2/H3 content-length lies (single and split DATA), transfer-encoding (plain, uppercase,
  spaced name), CRLF injection in value, name and `:path`, framing smuggled in trailers, and classic
  HTTP/1.1 CL.TE / TE.CL timing.
- Hang-only invalid twins: no probe leaves bytes behind for another user. TE.CL is gated behind a clear CL.TE.
- Scope guard: plain scope file, `$DOWNSYNC_SCOPE` or a huntleash policy. Private ranges refused unless listed.
- MCP server (`check_scope`, `list_probes`, `scan_target`), Claude Code plugin and hunting skill.
- `downsync lab` / `downsync demo`: local edge with HTTP/1.1 + HTTP/2 + HTTP/3 and five profiles.
- JSON report and markdown evidence block.

"""downsync command line.

downsync https://target.example -s scope.txt          scan one URL
downsync -l urls.txt -s scope.txt                      scan a list
cat urls.txt | downsync -s scope.txt                   scan from a pipe
downsync demo                                          try it on a local lab
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from . import __version__
from .engine import PROTOCOLS, Config, Report, Target, scan
from .probes import BY_ID, PROBES
from .report import markdown
from .scope import Scope, ScopeError
from .ui import Painter, banner, details, grid, tag, verdict_line

COMMANDS = {"scan", "demo", "lab", "probes", "check", "mcp"}

EXAMPLES = """examples:
  downsync https://www.target.com -s scope.txt          scan one URL (HTTP/1.1 + 2 + 3)
  cat urls.txt | downsync -s scope.txt -o out.json       scan a list, save JSON
  downsync https://api.target.com/v1 -s scope.txt -p h3  HTTP/3 only
  downsync demo                                          see it work on a local lab

scope file: one host, *.wildcard or CIDR per line, !host to exclude.
other commands: demo, lab, probes, check, mcp   (downsync <command> -h)
only scan targets you are allowed to test."""


def _csv(value: str | None) -> list[str] | None:
    return [v.strip() for v in value.split(",") if v.strip()] if value else None


def _validate(a: argparse.Namespace) -> tuple[list[str], list[str] | None]:
    protos = _csv(a.protocols) or list(PROTOCOLS)
    bad = [x for x in protos if x not in PROTOCOLS]
    if bad:
        raise SystemExit(f"downsync: unknown protocol(s): {', '.join(bad)} (use h1,h2,h3)")
    probes = _csv(a.probes)
    unknown = [x for x in probes or [] if x not in BY_ID]
    if unknown:
        raise SystemExit(f"downsync: unknown probe(s): {', '.join(unknown)} (see `downsync probes`)")
    return protos, probes


def _scan_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("-p", "--protocols", default="h1,h2,h3", metavar="LIST", help="h1,h2,h3 (default: all three)")
    p.add_argument("--probes", metavar="LIST", help="only these probe ids (see `downsync probes`)")
    p.add_argument("-t", "--timeout", type=float, default=8.0, metavar="SEC", help="stall timeout (default 8)")
    p.add_argument("--confirm", type=int, default=2, metavar="N", help="repeats a hit must survive (default 2)")
    p.add_argument("--delay", type=float, default=0.5, metavar="SEC", help="pause between requests (default 0.5)")
    p.add_argument("-o", "--json", metavar="FILE", help="write results as JSON")
    p.add_argument("--md", "--evidence", dest="evidence", metavar="FILE", help="write a markdown evidence block")
    p.add_argument("-v", "--verbose", action="store_true", help="show the per-probe grid for every target")
    p.add_argument("--silent", action="store_true", help="only print verdict lines")
    p.add_argument("--no-color", action="store_true", help="plain output")
    p.add_argument("--verify-tls", action="store_true", help="verify certificates (off by default)")


class _Progress:
    """One self-erasing status line on stderr, only when stderr is a terminal."""

    def __init__(self, enabled: bool):
        self.on = enabled and sys.stderr.isatty()

    def __call__(self, text: str) -> None:
        if self.on:
            sys.stderr.write("\r\033[2K" + text[:100])
            sys.stderr.flush()

    def clear(self) -> None:
        if self.on:
            sys.stderr.write("\r\033[2K")
            sys.stderr.flush()


def _targets(a: argparse.Namespace) -> list[str]:
    lines = list(a.urls or [])
    if a.list:
        lines += Path(a.list).read_text().splitlines()
    if not lines and not sys.stdin.isatty():
        lines += sys.stdin.read().splitlines()
    urls = []
    for line in lines:
        line = line.split("#", 1)[0].strip() if line.lstrip().startswith("#") else line.strip()
        if line:
            urls.append(line.split()[0])
    return urls


def _print_target(p: Painter, rep: Report, show_grid: bool) -> None:
    print(verdict_line(p, rep), flush=True)
    if show_grid and any(v.startswith("ok") for v in rep.protocols.values()):
        print(grid(p, rep))
        extra = details(p, rep)
        if extra:
            print(extra)
        print()


def _write(reports: list[Report], a: argparse.Namespace, many: bool = False) -> None:
    if a.json:
        data = [r.to_dict() for r in reports]
        Path(a.json).write_text(json.dumps(data if many else (data[0] if data else {}), indent=2))
    if a.evidence:
        Path(a.evidence).write_text("\n\n".join(markdown(r) for r in reports if r.findings()) or "No findings.\n")


def cmd_scan(a: argparse.Namespace) -> int:
    protos, probes = _validate(a)
    p = Painter(False if a.no_color else None)
    try:
        scope = Scope.discover(a.scope)
    except ScopeError as exc:
        print(f"downsync: {exc}", file=sys.stderr)
        return 2
    targets = _targets(a)
    if not targets:
        print(
            "downsync: no target. Try: downsync https://target.example -s scope.txt  (or `downsync -h`)",
            file=sys.stderr,
        )
        return 2
    if not a.silent:
        print(banner(p), file=sys.stderr)
    prog = _Progress(not a.silent)
    show_grid = a.verbose or (len(targets) == 1 and not a.silent)
    reports, found = [], False
    for url in targets:

        def progress(r, url=url):
            prog(f"  {url}  {r.protocol} {r.probe}: {r.verdict}")

        try:
            cfg = Config(
                timeout=a.timeout, confirm=a.confirm, delay=a.delay, verify_tls=a.verify_tls, connect_host=a.connect
            )
            rep = asyncio.run(scan(url, scope, cfg, probes, protos, progress))
        except ScopeError as exc:
            prog.clear()
            print(f"{tag(p, 'skip')} {url}  " + p(str(exc), "grey"))
            continue
        except ValueError as exc:
            prog.clear()
            print(f"{tag(p, 'skip')} {url}  " + p(str(exc), "grey"))
            continue
        prog.clear()
        _print_target(p, rep, show_grid)
        reports.append(rep)
        found = found or bool(rep.findings())
    _write(reports, a, many=len(targets) > 1)
    return 3 if found else 0


def cmd_check(a: argparse.Namespace) -> int:
    try:
        v = Scope.discover(a.scope).check(Target.parse(a.url).url)
    except (ScopeError, ValueError) as exc:
        print(f"downsync: {exc}", file=sys.stderr)
        return 2
    print(f"{'in scope' if v.allowed else 'OUT OF SCOPE'}: {v.host} ({v.reason})")
    return 0 if v.allowed else 1


def cmd_probes(a: argparse.Namespace) -> int:
    for pr in PROBES:
        flag = "  [gated]" if pr.risky else ""
        print(f"{pr.id:<12} {'/'.join(pr.protocols):<6} {pr.title}{flag}")
        if a.verbose:
            print(f"{'':19}{pr.why}\n")
    return 0


def cmd_lab(a: argparse.Namespace) -> int:
    from .lab.edge import PROFILES, start

    async def run() -> None:
        _, close = await start(a.profile, a.host, a.port, a.backend_port, a.prefer)
        print(f"downsync lab '{a.profile}' on https://{a.host}:{a.port}/ (TCP: HTTP/1.1 + HTTP/2, UDP: HTTP/3)")
        print(f"  modes: {PROFILES[a.profile]}   back-end: {a.host}:{a.backend_port} trusts {a.prefer.upper()}")
        print(f"  scan it:  echo {a.host} > lab.txt && downsync https://{a.host}:{a.port}/ -s lab.txt")
        try:
            await asyncio.Event().wait()
        finally:
            await close()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        print(f"downsync lab: {exc} (pick other ports with --port / --backend-port)", file=sys.stderr)
        return 2
    return 0


def cmd_demo(a: argparse.Namespace) -> int:
    """Start the lab and scan it in one go. Only ever touches 127.0.0.1."""
    from .lab.edge import start

    protos, probes = _validate(a)
    p = Painter(False if a.no_color else None)
    prog = _Progress(not a.silent)
    if not a.silent:
        print(banner(p), file=sys.stderr)
        print(p(f"  lab profile '{a.profile}' on 127.0.0.1:{a.port}, takes a minute or two", "grey"), file=sys.stderr)

    async def run():
        _, close = await start(a.profile, "127.0.0.1", a.port, a.backend_port, a.prefer)
        try:
            cfg = Config(timeout=a.timeout, confirm=a.confirm, delay=0.05)
            return await scan(
                f"https://127.0.0.1:{a.port}/",
                Scope.from_text("127.0.0.1", "lab (127.0.0.1 only)"),
                cfg,
                probes,
                protos,
                lambda r: prog(f"  {r.protocol} {r.probe}: {r.verdict}"),
            )
        finally:
            await close()

    try:
        rep = asyncio.run(run())
    except OSError as exc:
        print(f"downsync demo: {exc} (pick other ports with --port / --backend-port)", file=sys.stderr)
        return 2
    prog.clear()
    _print_target(p, rep, not a.silent)
    _write([rep], a)
    return 3 if rep.findings() else 0


def cmd_mcp(_: argparse.Namespace) -> int:
    from .mcp_server import main as mcp_main

    mcp_main()
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="downsync",
        usage="downsync [URL ...] [-l FILE] [-s SCOPE] [options]\n       downsync {demo,lab,probes,check,mcp} ...",
        description="Find HTTP request smuggling over HTTP/1.1, HTTP/2 and HTTP/3, and see which one lets it through.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--version", action="version", version=f"downsync {__version__}")
    sub = ap.add_subparsers(dest="cmd", title="commands", metavar="<command>")

    s = sub.add_parser(
        "scan",
        help="scan URLs (default: just pass the URL)",
        epilog=EXAMPLES,
        usage="downsync [URL ...] [-l FILE] [-s SCOPE] [options]",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    s.add_argument("urls", nargs="*", metavar="URL")
    s.add_argument("-l", "--list", metavar="FILE", help="file with one URL per line")
    s.add_argument(
        "-s", "--scope", metavar="FILE", help="scope file or huntleash policy (required unless DOWNSYNC_SCOPE is set)"
    )
    s.add_argument("--connect", metavar="IP", help="send to this IP, keep the URL's host for SNI and :authority")
    _scan_flags(s)
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("demo", help="start a local lab and scan it (127.0.0.1 only)")
    lab = sub.add_parser("lab", help="run the local lab for your own testing")
    for lp in (d, lab):
        lp.add_argument("--profile", default="edge", choices=["edge", "classic", "teCL", "secure", "leaky"])
        lp.add_argument("--port", type=int, default=8443)
        lp.add_argument("--backend-port", type=int, default=18080)
        lp.add_argument("--prefer", default="te", choices=["te", "cl"], help="which header the back-end trusts")
    lab.add_argument("--host", default="127.0.0.1")
    lab.set_defaults(func=cmd_lab)
    _scan_flags(d)
    d.set_defaults(func=cmd_demo, timeout=6.0, confirm=1)

    pr = sub.add_parser("probes", help="list the probes")
    pr.add_argument("-v", "--verbose", action="store_true")
    pr.set_defaults(func=cmd_probes)

    c = sub.add_parser("check", help="is a URL in scope?")
    c.add_argument("url")
    c.add_argument("-s", "--scope", metavar="FILE")
    c.set_defaults(func=cmd_check)

    m = sub.add_parser("mcp", help="run the MCP server (stdio) for AI agents")
    m.set_defaults(func=cmd_mcp)
    return ap


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv and sys.stdin.isatty():
        build_parser().print_help()
        return 0
    if not argv or (argv[0] not in COMMANDS and argv[0] not in ("-h", "--help", "--version")):
        argv = ["scan", *argv]
    a = build_parser().parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())

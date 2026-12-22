"""downsync command line."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from . import __version__
from .engine import PROTOCOLS, Config, Target, scan
from .probes import BY_ID, PROBES
from .report import markdown, text
from .scope import Scope, ScopeError


def _csv(value: str | None) -> list[str] | None:
    return [v.strip() for v in value.split(",") if v.strip()] if value else None


def _scan_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--protocols", default="h1,h2,h3", help="comma list of h1,h2,h3 (default all)")
    p.add_argument("--probes", help="comma list of probe ids (default all, see `downsync probes`)")
    p.add_argument("--timeout", type=float, default=8.0, help="seconds before a request counts as stalled")
    p.add_argument("--confirm", type=int, default=2, help="extra repeats a signal must survive (default 2)")
    p.add_argument("--delay", type=float, default=0.5, help="seconds between requests (raised by scope rate limits)")
    p.add_argument("--json", metavar="FILE", help="write the full report as JSON")
    p.add_argument("--evidence", metavar="FILE", help="write a markdown evidence block for your report")
    p.add_argument(
        "--verify-tls", action="store_true", help="verify certificates (off by default, as in most scanners)"
    )


def _config(a: argparse.Namespace) -> Config:
    return Config(
        timeout=a.timeout,
        confirm=a.confirm,
        delay=a.delay,
        verify_tls=a.verify_tls,
        connect_host=getattr(a, "connect", None),
    )


def _validate(a: argparse.Namespace) -> tuple[list[str], list[str] | None]:
    protos = _csv(a.protocols) or list(PROTOCOLS)
    bad = [p for p in protos if p not in PROTOCOLS]
    if bad:
        raise SystemExit(f"downsync: unknown protocol(s): {', '.join(bad)}")
    probes = _csv(a.probes)
    unknown = [p for p in probes or [] if p not in BY_ID]
    if unknown:
        raise SystemExit(f"downsync: unknown probe(s): {', '.join(unknown)} (see `downsync probes`)")
    return protos, probes


def _progress(r) -> None:
    print(f"  {r.protocol}  {r.probe:<12} {r.verdict}", file=sys.stderr, flush=True)


def _finish(rep, a: argparse.Namespace) -> int:
    print(text(rep))
    if a.json:
        Path(a.json).write_text(json.dumps(rep.to_dict(), indent=2))
    if a.evidence:
        Path(a.evidence).write_text(markdown(rep))
    return 3 if rep.findings() else 0


def cmd_scan(a: argparse.Namespace) -> int:
    protos, probes = _validate(a)
    try:
        scope = Scope.discover(a.scope)
        rep = asyncio.run(scan(a.url, scope, _config(a), probes, protos, None if a.quiet else _progress))
    except (ScopeError, ValueError) as exc:
        print(f"downsync: {exc}", file=sys.stderr)
        return 2
    return _finish(rep, a)


def cmd_check(a: argparse.Namespace) -> int:
    try:
        v = Scope.discover(a.scope).check(Target.parse(a.url).url)
    except (ScopeError, ValueError) as exc:
        print(f"downsync: {exc}", file=sys.stderr)
        return 2
    print(f"{'in scope' if v.allowed else 'OUT OF SCOPE'}: {v.host} ({v.reason})")
    return 0 if v.allowed else 1


def cmd_probes(a: argparse.Namespace) -> int:
    for p in PROBES:
        flag = "  [gated]" if p.risky else ""
        print(f"{p.id:<12} {'/'.join(p.protocols):<6} {p.title}{flag}")
        if a.verbose:
            print(f"{'':19}{p.why}\n")
    return 0


def cmd_lab(a: argparse.Namespace) -> int:
    from .lab.edge import PROFILES, start

    async def run() -> None:
        lab, close = await start(a.profile, a.host, a.port, a.backend_port, a.prefer)
        print(f"downsync lab '{a.profile}' on https://{a.host}:{a.port}/ (TCP: HTTP/1.1 + HTTP/2, UDP: HTTP/3)")
        print(f"  modes: {PROFILES[a.profile]}   back-end: {a.host}:{a.backend_port} prefers {a.prefer.upper()}")
        print(
            f"  scan it:  echo {a.host} > lab-scope.txt && downsync scan https://{a.host}:{a.port}/ --scope lab-scope.txt"
        )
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
                None if a.quiet else _progress,
            )
        finally:
            await close()

    try:
        rep = asyncio.run(run())
    except OSError as exc:
        print(f"downsync demo: {exc} (pick other ports with --port / --backend-port)", file=sys.stderr)
        return 2
    return _finish(rep, a)


def cmd_mcp(_: argparse.Namespace) -> int:
    from .mcp_server import main as mcp_main

    mcp_main()
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="downsync",
        description="Protocol-differential request smuggling scanner: runs the same desync probes over "
        "HTTP/1.1, HTTP/2 and HTTP/3 and shows which path lets them through.",
    )
    ap.add_argument("--version", action="version", version=f"downsync {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan one in-scope URL")
    s.add_argument("url")
    s.add_argument("--scope", help="scope file (host, *.wildcard, CIDR per line; !excludes) or huntleash policy")
    s.add_argument(
        "--connect", metavar="HOST", help="connect to this IP/host, keep the URL's host for SNI and :authority"
    )
    s.add_argument("-q", "--quiet", action="store_true")
    _scan_args(s)
    s.set_defaults(func=cmd_scan)

    c = sub.add_parser("check", help="is this URL in scope?")
    c.add_argument("url")
    c.add_argument("--scope")
    c.set_defaults(func=cmd_check)

    p = sub.add_parser("probes", help="list probes")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_probes)

    for name, fn, hlp in (
        ("lab", cmd_lab, "run the local desync lab"),
        ("demo", cmd_demo, "start the lab and scan it (127.0.0.1 only)"),
    ):
        lp = sub.add_parser(name, help=hlp)
        lp.add_argument("--profile", default="edge", choices=["edge", "classic", "teCL", "secure", "leaky"])
        lp.add_argument("--port", type=int, default=8443)
        lp.add_argument("--backend-port", type=int, default=18080)
        lp.add_argument("--prefer", default="te", choices=["te", "cl"], help="which header the back-end trusts")
        if name == "lab":
            lp.add_argument("--host", default="127.0.0.1")
        else:
            lp.add_argument("-q", "--quiet", action="store_true")
            _scan_args(lp)
            lp.set_defaults(timeout=6.0, confirm=1)
        lp.set_defaults(func=fn)

    m = sub.add_parser("mcp", help="run the MCP server (stdio)")
    m.set_defaults(func=cmd_mcp)
    return ap


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())

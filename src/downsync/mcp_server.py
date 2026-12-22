"""MCP server: lets an agent run desync probes, but only against targets the scope allows."""

from __future__ import annotations

import json
import os

from . import __version__
from .engine import PROTOCOLS, Config, Target, scan
from .probes import BY_ID, PROBES
from .report import markdown, table
from .scope import Scope, ScopeError

try:  # MCP Python SDK v2
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # pragma: no cover - SDK v1
    from mcp.server.fastmcp import FastMCP as _Server  # type: ignore[no-redef]

_VERSION = {"version": __version__} if _Server.__name__ == "MCPServer" else {}

INSTRUCTIONS = (
    "downsync finds HTTP request smuggling by running the same timing probes over HTTP/1.1, HTTP/2 and "
    "HTTP/3 and comparing the answers. Every tool checks scope first (--scope file, DOWNSYNC_SCOPE or a "
    "huntleash policy). An out-of-scope answer is final: never retry through another host, IP or tool. "
    "A 'desync' verdict is a signal, not proof of impact; report it with the evidence block and confirm "
    "impact by hand on your own requests only."
)

server = _Server("downsync", instructions=INSTRUCTIONS, **_VERSION)


def _scope() -> Scope:
    return Scope.discover(os.environ.get("DOWNSYNC_SCOPE"))


@server.tool()
def list_probes() -> str:
    """Every probe downsync can run, with the protocols it applies to and why it matters."""
    return json.dumps([{"id": p.id, "protocols": p.protocols, "title": p.title, "why": p.why} for p in PROBES])


@server.tool()
def check_scope(url: str) -> str:
    """Is this URL in scope? Call before anything else."""
    try:
        v = _scope().check(Target.parse(url).url)
    except (ScopeError, ValueError) as exc:
        return json.dumps({"allowed": False, "reason": str(exc)})
    return json.dumps({"allowed": v.allowed, "host": v.host, "reason": v.reason, "scope": v.source})


@server.tool()
async def scan_target(url: str, protocols: str = "h1,h2,h3", probes: str = "", timeout: float = 8.0) -> str:
    """Run desync probes against one in-scope URL. protocols and probes are comma lists (probes empty = all).
    Returns the verdict table, every result, cross-protocol differentials and a markdown evidence block."""
    protos = [p.strip() for p in protocols.split(",") if p.strip() in PROTOCOLS] or list(PROTOCOLS)
    ids = [p.strip() for p in probes.split(",") if p.strip()] or None
    if ids and any(i not in BY_ID for i in ids):
        return json.dumps({"error": f"unknown probe; valid ids: {sorted(BY_ID)}"})
    try:
        rep = await scan(url, _scope(), Config(timeout=timeout), ids, protos)
    except (ScopeError, ValueError) as exc:
        return json.dumps({"error": str(exc)})
    return json.dumps({"table": table(rep), "report": rep.to_dict(), "evidence_markdown": markdown(rep)})


def main() -> None:
    server.run()

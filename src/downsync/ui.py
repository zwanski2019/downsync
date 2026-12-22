"""Terminal output: colours that switch themselves off when they should, and one verdict line per target."""

from __future__ import annotations

import os
import sys

from . import __version__
from .engine import Report
from .probes import BY_ID

_CODES = {
    "red": "31",
    "green": "32",
    "yellow": "33",
    "blue": "34",
    "magenta": "35",
    "cyan": "36",
    "grey": "90",
    "bold": "1",
}


class Painter:
    def __init__(self, enabled: bool | None = None, stream=None):
        stream = stream or sys.stdout
        if enabled is None:
            if os.environ.get("FORCE_COLOR"):
                enabled = True
            else:
                enabled = stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
        self.on = enabled

    def __call__(self, text: str, *styles: str) -> str:
        if not self.on or not styles:
            return text
        return "".join(f"\033[{_CODES[s]}m" for s in styles) + text + "\033[0m"


BANNER = "downsync v{v}  request smuggling over HTTP/1.1, HTTP/2 and HTTP/3"

TAGS = {
    "vuln": ("VULN", "red"),
    "safe": ("SAFE", "green"),
    "check": ("CHECK", "yellow"),
    "skip": ("SKIP", "grey"),
}


def banner(p: Painter) -> str:
    return p(BANNER.format(v=__version__), "bold")


def tag(p: Painter, kind: str) -> str:
    label, colour = TAGS[kind]
    return p(f"[{label}]", "bold", colour)


def _short(ids: list[str], keep: int = 3) -> str:
    return ", ".join(ids) if len(ids) <= keep + 1 else ", ".join(ids[:keep]) + f" +{len(ids) - keep} more"


def verdict_line(p: Painter, rep: Report) -> str:
    """One line a hunter can grep: [VULN] url  h3: te-header, crlf-value  (h2 blocks them)."""
    hits = rep.findings()
    live = [k for k, v in rep.protocols.items() if v.startswith("ok")]
    if hits:
        by_proto: dict[str, list[str]] = {}
        for r in hits:
            by_proto.setdefault(r.protocol, []).append(r.probe)
        parts = [f"{p(proto, 'bold')}: {_short(ids)}" for proto, ids in by_proto.items()]
        blockers = sorted(
            {
                proto
                for d in rep.differentials
                for proto, v in d["verdicts"].items()
                if v in ("rejected", "clean") and proto not in by_proto
            }
        )
        extra = p(f"  ({'/'.join(blockers)} blocks them)", "grey") if blockers else ""
        return f"{tag(p, 'vuln')} {rep.target}  " + "  ".join(parts) + extra
    if not live:
        return f"{tag(p, 'skip')} {rep.target}  " + p("no protocol answered", "grey")
    unsure = [r for r in rep.results if r.verdict == "inconclusive"]
    if unsure:
        return f"{tag(p, 'check')} {rep.target}  " + p(
            f"{len(unsure)} probe(s) inconclusive, rerun with -t 15", "yellow"
        )
    return f"{tag(p, 'safe')} {rep.target}  " + p(f"{'/'.join(live)} checked, nothing got through", "grey")


_CELL = {
    "desync": ("VULN", "red", "bold"),
    "rejected": ("blocked", "green"),
    "clean": ("ok", "grey"),
    "inconclusive": ("?", "yellow"),
    "skipped": ("-", "grey"),
}


def grid(p: Painter, rep: Report) -> str:
    probes = list(dict.fromkeys(r.probe for r in rep.results))
    cells = {(r.probe, r.protocol): r.verdict for r in rep.results}
    protos = [x for x in ("h1", "h2", "h3") if x in rep.protocols]
    w = max(len(x) for x in probes) + 2 if probes else 8
    out = ["  " + p("probe".ljust(w), "grey") + "".join(p(x.ljust(10), "grey") for x in protos)]
    for probe in probes:
        row = "  " + probe.ljust(w)
        for proto in protos:
            v = cells.get((probe, proto))
            if v is None:
                row += " " * 10
            else:
                text, *style = _CELL[v]
                row += p(text.ljust(10), *style)
        out.append(row.rstrip())
    return "\n".join(out)


def details(p: Painter, rep: Report) -> str:
    lines = []
    for r in rep.findings():
        a = r.attempts[0]
        lines.append(
            f"  {p('>', 'red')} {r.protocol} {p(r.probe.ljust(12), 'bold')} {BY_ID[r.probe].title}  "
            + p(f"normal {a.valid}, smuggled {a.invalid}, {len(r.attempts)}/{len(r.attempts)} runs", "grey")
        )
    return "\n".join(lines)

"""Plain-text and markdown rendering of a scan report."""

from __future__ import annotations

from .engine import PROTOCOLS, Report
from .probes import BY_ID

MARK = {"desync": "DESYNC", "rejected": "rejected", "clean": "clean", "inconclusive": "inconclusive?", "skipped": "-"}


def table(rep: Report) -> str:
    probes = list(dict.fromkeys(r.probe for r in rep.results))
    cells = {(r.probe, r.protocol): MARK[r.verdict] for r in rep.results}
    protos = [p for p in PROTOCOLS if p in rep.protocols]
    w = max([len(p) for p in probes] + [5]) + 2
    lines = ["probe".ljust(w) + "".join(p.ljust(16) for p in protos)]
    for p in probes:
        lines.append(p.ljust(w) + "".join(cells.get((p, proto), "").ljust(16) for proto in protos))
    return "\n".join(line.rstrip() for line in lines)


def text(rep: Report) -> str:
    out = [
        f"{rep.tool}  target {rep.target}",
        f"scope: {rep.scope}",
        "protocols: " + ", ".join(f"{k} {v}" for k, v in rep.protocols.items()),
        "",
        table(rep),
        "",
    ]
    hits = rep.findings()
    if hits:
        out.append(f"{len(hits)} desync signal(s):")
        for r in hits:
            a = r.attempts[0]
            out.append(
                f"  [{r.protocol}] {r.probe}: valid {a.valid} / invalid {a.invalid} "
                f"({len(r.attempts)}/{len(r.attempts)} runs agree)"
            )
    else:
        out.append("no desync signals.")
    for d in rep.differentials:
        v = ", ".join(f"{k} {val}" for k, val in sorted(d["verdicts"].items()))
        weak = f" -> the {'/'.join(d['weaker'])} path skips a check the others make" if d["weaker"] else ""
        out.append(f"  differential {d['probe']}: {v}{weak}")
    return "\n".join(out)


def markdown(rep: Report) -> str:
    """Evidence block for a report: what was sent, what came back, how often."""
    md = [
        f"## downsync evidence for {rep.target}",
        "",
        f"Scanned {rep.started} with {rep.tool}.",
        "",
        "```",
        table(rep),
        "```",
        "",
    ]
    for r in rep.findings():
        p = BY_ID[r.probe]
        md += [
            f"### {r.protocol.upper()} {r.probe}: {p.title}",
            "",
            p.why,
            "",
            "| run | well-framed request | invalid twin |",
            "|---|---|---|",
        ]
        md += [f"| {i + 1} | {a.valid} | {a.invalid} |" for i, a in enumerate(r.attempts)]
        md += ["", f"Reproduce: `downsync scan {rep.target} --protocols {r.protocol} --probes {r.probe}`", ""]
    return "\n".join(md)

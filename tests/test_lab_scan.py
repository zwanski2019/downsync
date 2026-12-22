"""End-to-end: start the lab on free ports, scan it, check the verdicts."""

import asyncio

from conftest import free_port

from downsync.engine import Config, scan
from downsync.lab.edge import start
from downsync.scope import Scope

FAST = Config(timeout=3.0, slow_margin=0.5, confirm=1, delay=0.0)
LAB = Scope.from_text("127.0.0.1")


def run(profile, probes, protocols, prefer="te"):
    async def go():
        port, bport = free_port(), free_port()
        lab, close = await start(profile, port=port, backend_port=bport, prefer=prefer)
        lab.upstream_timeout = 1.0
        try:
            rep = await scan(f"https://127.0.0.1:{port}/", LAB, Config(**vars(FAST)), probes, protocols)
        finally:
            await close()
        return rep, {(r.probe, r.protocol): r.verdict for r in rep.results}

    return asyncio.run(go())


def test_edge_profile_flags_http3_only_and_reports_the_differential():
    rep, v = run("edge", ["te-header", "cl-mismatch", "crlf-value"], ["h2", "h3"])
    for probe in ("te-header", "cl-mismatch", "crlf-value"):
        assert v[(probe, "h2")] == "rejected"
        assert v[(probe, "h3")] == "desync"
    assert {d["probe"] for d in rep.differentials} == {"te-header", "cl-mismatch", "crlf-value"}
    assert all(d["weaker"] == ["h3"] for d in rep.differentials)


def test_secure_profile_stays_quiet():
    rep, v = run("secure", None, ["h1", "h2", "h3"])
    assert not rep.findings()
    assert set(v.values()) <= {"rejected", "clean"}


def test_classic_cl_te_found_and_te_cl_gated():
    _, v = run("classic", None, ["h1"])
    assert v[("h1-cl-te", "h1")] == "desync"
    assert v[("h1-te-cl", "h1")] == "skipped"


def test_te_cl_found_when_back_end_trusts_content_length():
    _, v = run("teCL", None, ["h1"], prefer="cl")
    assert v[("h1-cl-te", "h1")] == "rejected"
    assert v[("h1-te-cl", "h1")] == "desync"


def test_trailer_smuggling_on_leaky_http2():
    _, v = run("leaky", ["te-trailer", "cl-trailer"], ["h2"])
    assert v[("te-trailer", "h2")] == "desync"
    assert v[("cl-trailer", "h2")] == "desync"

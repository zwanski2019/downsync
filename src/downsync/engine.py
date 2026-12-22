"""Run probe pairs over each protocol and turn timings into verdicts.

Verdicts per (probe, protocol):
  desync        valid request answered, invalid twin stalls (timeout, 504, or a late 5xx), every repeat agrees
  rejected      the server refuses the construct (RST, connection close or 400)
  clean         accepted but normalised: the invalid twin is answered as fast as the valid one
  inconclusive  the valid request itself was slow, or repeats disagreed
  skipped       not run (protocol not served, or a safety gate)
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import asdict, dataclass, field
from urllib.parse import urlsplit

from . import __version__
from .probes import Probe, select
from .scope import Scope, ScopeError
from .transport.common import Outcome, Request
from .transport.h1 import send_h1
from .transport.h2 import send_h2
from .transport.h3 import send_h3

PROTOCOLS = ("h1", "h2", "h3")
REJECT_STATUSES = {400, 431}


@dataclass
class Config:
    timeout: float = 8.0
    slow_margin: float = 3.0
    confirm: int = 2
    delay: float = 0.5
    verify_tls: bool = False
    connect_host: str | None = None  # send to this IP/host while keeping SNI/:authority from the URL


@dataclass
class Target:
    url: str
    host: str
    port: int
    tls: bool
    authority: bytes
    path: bytes

    @classmethod
    def parse(cls, url: str) -> Target:
        if "://" not in url:
            url = "https://" + url
        u = urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError(f"not an http(s) URL: {url}")
        tls = u.scheme == "https"
        port = u.port or (443 if tls else 80)
        default = (tls and port == 443) or (not tls and port == 80)
        authority = u.hostname if default else f"{u.hostname}:{port}"
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        return cls(url, u.hostname, port, tls, authority.encode(), path.encode())


@dataclass
class Attempt:
    valid: str
    invalid: str


@dataclass
class Result:
    probe: str
    protocol: str
    verdict: str
    note: str = ""
    attempts: list[Attempt] = field(default_factory=list)


@dataclass
class Report:
    target: str
    scope: str
    tool: str = f"downsync {__version__}"
    started: str = ""
    protocols: dict[str, str] = field(default_factory=dict)
    results: list[Result] = field(default_factory=list)
    differentials: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    def findings(self) -> list[Result]:
        return [r for r in self.results if r.verdict == "desync"]


def _rebase(req: Request, base: bytes) -> Request:
    if req.path.startswith(b"/") and base != b"/":
        rest = req.path[1:]
        if rest.startswith(b"?") and b"?" in base:
            rest = b"&" + rest[1:]
        req.path = base + rest
    return req


def _rebase_raw(raw: bytes, base: bytes) -> bytes:
    return raw.replace(b"POST / HTTP/1.1", b"POST " + base + b" HTTP/1.1", 1)


class Scanner:
    def __init__(self, target: Target, cfg: Config):
        self.t = target
        self.cfg = cfg
        self._last = 0.0

    async def _pace(self) -> None:
        wait = self._last + self.cfg.delay - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        self._last = time.monotonic()

    async def send(self, protocol: str, built) -> Outcome:
        await self._pace()
        host = self.cfg.connect_host or self.t.host
        kw = {"timeout": self.cfg.timeout, "verify": self.cfg.verify_tls, "sni": self.t.host}
        if protocol == "h1":
            raw = built if isinstance(built, bytes) else None
            assert raw is not None
            return await send_h1(host, self.t.port, _rebase_raw(raw, self.t.path), tls=self.t.tls, **kw)
        req = _rebase(built, self.t.path)
        if protocol == "h2":
            return await send_h2(host, self.t.port, req, **kw)
        return await send_h3(host, self.t.port, req, **kw)

    async def preflight(self, protocol: str) -> str:
        if protocol in ("h2", "h3") and not self.t.tls:
            return "skipped (needs https)"
        if protocol == "h1":
            raw = b"GET " + self.t.path + b" HTTP/1.1\r\nHost: " + self.t.authority + b"\r\nConnection: close\r\n\r\n"
            out = await self.send("h1", raw)
        else:
            req = Request(method=b"GET", authority=self.t.authority, path=self.t.path)
            out = await self.send(protocol, req)
        return f"ok ({out.short()})" if out.kind == "response" else f"unavailable ({out.short()})"

    def _slow(self, valid: Outcome, invalid: Outcome) -> bool:
        if invalid.kind == "timeout":
            return True
        if invalid.kind == "response" and invalid.status and invalid.status >= 500:
            if invalid.status == 504 and valid.status != 504:  # the front-end gave up waiting on the back-end
                return True
            return invalid.elapsed > valid.elapsed + self.cfg.slow_margin
        return False

    @staticmethod
    def _rejected(o: Outcome) -> bool:
        return o.kind in ("reset", "error") or (o.kind == "response" and o.status in REJECT_STATUSES)

    async def run_probe(self, probe: Probe, protocol: str) -> Result:
        res = Result(probe.id, protocol, "clean")
        build_valid = probe.build(self.t.authority, False)
        valid = await self.send(protocol, build_valid)
        if valid.kind == "timeout":
            res.attempts.append(Attempt(valid.short(), "not sent"))
            res.verdict, res.note = "inconclusive", "the well-formed twin timed out too"
            return res
        invalid = await self.send(protocol, probe.build(self.t.authority, True))
        res.attempts.append(Attempt(valid.short(), invalid.short()))
        if self._rejected(valid):
            res.verdict = "rejected" if not self._slow(valid, invalid) else "inconclusive"
            res.note = f"refused even when well framed: {valid.short()}"
            return res
        if self._slow(valid, invalid):
            for _ in range(self.cfg.confirm):
                v = await self.send(protocol, probe.build(self.t.authority, False))
                i = await self.send(protocol, probe.build(self.t.authority, True))
                res.attempts.append(Attempt(v.short(), i.short()))
                if v.kind == "timeout" or self._rejected(v) or not self._slow(v, i):
                    res.verdict, res.note = "inconclusive", "repeats disagreed"
                    return res
            res.verdict = "desync"
            res.note = f"well-framed answered in {valid.elapsed:.2f}s, invalid twin stalled every time"
            return res
        if self._rejected(invalid):
            res.verdict, res.note = "rejected", f"framing checked: {invalid.short()}"
        else:
            res.note = "invalid twin answered as fast as the valid one"
        return res

    async def scan(self, probe_ids: list[str] | None, protocols: list[str], progress=None) -> Report:
        rep = Report(self.t.url, "", started=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        live = []
        for proto in protocols:
            state = await self.preflight(proto)
            rep.protocols[proto] = state
            if state.startswith("ok"):
                live.append(proto)
        cl_te_hit = False
        for probe in select(probe_ids, protocols):
            for proto in probe.protocols:
                if proto not in protocols:
                    continue
                if proto not in live:
                    rep.results.append(Result(probe.id, proto, "skipped", rep.protocols[proto]))
                    continue
                if probe.risky and cl_te_hit:
                    rep.results.append(
                        Result(
                            probe.id, proto, "skipped", "h1-cl-te hit: TE.CL probe would leave a byte on the back-end"
                        )
                    )
                    continue
                r = await self.run_probe(probe, proto)
                if probe.id == "h1-cl-te" and r.verdict in ("desync", "inconclusive"):
                    cl_te_hit = True
                rep.results.append(r)
                if progress:
                    progress(r)
        rep.differentials = differentials(rep.results)
        return rep


def differentials(results: list[Result]) -> list[dict]:
    """Same probe, different verdicts on different protocols: one codec checks what another skips."""
    by_probe: dict[str, dict[str, str]] = {}
    for r in results:
        if r.verdict in ("skipped", "inconclusive"):
            continue
        by_probe.setdefault(r.probe, {})[r.protocol] = r.verdict
    out = []
    for probe, verdicts in by_probe.items():
        if len(set(verdicts.values())) > 1:
            weak = sorted(p for p, v in verdicts.items() if v == "desync")
            out.append({"probe": probe, "verdicts": verdicts, "weaker": weak})
    return out


def check_scope(scope: Scope, target: Target) -> str:
    v = scope.check(target.url)
    if not v.allowed:
        raise ScopeError(f"{target.host} is out of scope ({v.reason}; scope: {v.source or 'inline'})")
    return f"{v.source or 'inline'} ({v.reason})"


async def scan(
    url: str,
    scope: Scope,
    cfg: Config,
    probes: list[str] | None = None,
    protocols: list[str] | None = None,
    progress=None,
) -> Report:
    target = Target.parse(url)
    why = check_scope(scope, target)
    v = scope.check(target.url)
    if v.rate_limit_rps:
        cfg.delay = max(cfg.delay, 1.0 / v.rate_limit_rps)
    loop = asyncio.get_running_loop()
    default = loop.get_exception_handler()

    def quiet(lp, ctx):  # aioquic leaves a ConnectionError future behind when UDP is refused
        if isinstance(ctx.get("exception"), ConnectionError):
            return
        if default:
            default(lp, ctx)
        else:
            lp.default_exception_handler(ctx)

    loop.set_exception_handler(quiet)
    rep = await Scanner(target, cfg).scan(probes, list(protocols or PROTOCOLS), progress)
    rep.scope = why
    return rep

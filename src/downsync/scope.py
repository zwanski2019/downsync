"""Scope guard. downsync refuses to send a single packet to a host that is not in scope.

Scope comes from, in order: --scope FILE, $DOWNSYNC_SCOPE, then a huntleash policy
($HUNTLEASH_POLICY or the one huntleash finds for this folder) when huntleash is installed.

A plain scope file has one entry per line: a host (example.com), a wildcard (*.example.com),
an IP or a CIDR. A leading "!" excludes. Everything else is out of scope. Private, loopback and
link-local addresses are out of scope unless you list them yourself.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import socket
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


class ScopeError(Exception):
    pass


@dataclass
class Verdict:
    allowed: bool
    host: str
    reason: str
    source: str = ""
    rate_limit_rps: float | None = None


@dataclass
class Scope:
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    source: str = ""
    _huntleash: object | None = None

    # ---- loading -------------------------------------------------------------------------
    @classmethod
    def from_text(cls, text: str, source: str = "") -> Scope:
        inc, exc = [], []
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip().lower()
            if not line:
                continue
            (exc if line.startswith("!") else inc).append(line.lstrip("!").strip())
        return cls(inc, exc, source)

    @classmethod
    def load(cls, path: str | os.PathLike) -> Scope:
        p = Path(path)
        if not p.is_file():
            raise ScopeError(f"scope file not found: {p}")
        if p.suffix in (".toml", ".json"):
            return cls._from_huntleash(p)
        return cls.from_text(p.read_text(), str(p))

    @classmethod
    def _from_huntleash(cls, p: Path) -> Scope:
        try:
            from huntleash.policy import Policy  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ScopeError(f"{p} is a huntleash policy; install huntleash to use it") from exc
        return cls(source=f"huntleash:{p}", _huntleash=Policy.load(p))

    @classmethod
    def discover(cls, explicit: str | None = None) -> Scope:
        if explicit:
            return cls.load(explicit)
        env = os.environ.get("DOWNSYNC_SCOPE")
        if env:
            return cls.load(env)
        try:
            from huntleash.policy import find_policy_path  # type: ignore[import-not-found]
        except ImportError:
            find_policy_path = None
        if find_policy_path is not None:
            found = find_policy_path(os.environ.get("HUNTLEASH_CWD"))
            if found:
                return cls._from_huntleash(Path(found))
        raise ScopeError(
            "no scope loaded. Pass --scope FILE (one host, *.wildcard or CIDR per line), set "
            "DOWNSYNC_SCOPE, or import a program with huntleash. downsync never scans without one."
        )

    # ---- matching ------------------------------------------------------------------------
    @staticmethod
    def _match(host: str, ips: list[str], pattern: str) -> bool:
        if "/" in pattern or _is_ip(pattern):
            try:
                net = ipaddress.ip_network(pattern, strict=False)
            except ValueError:
                return False
            return any(ipaddress.ip_address(i) in net for i in ips)
        if pattern.startswith("*."):
            return fnmatch.fnmatch(host, pattern)
        return host == pattern

    def check(self, target: str, resolve: bool = True) -> Verdict:
        host = _host_of(target)
        if not host:
            return Verdict(False, target, "could not parse a host", self.source)
        if self._huntleash is not None:
            d = self._huntleash.decide(target)  # type: ignore[attr-defined]
            return Verdict(
                d.verdict == "allow",
                host,
                f"huntleash: {d.verdict}: {d.reason}",
                self.source,
                getattr(d, "rate_limit_rps", None),
            )
        ips = [host] if _is_ip(host) else (_resolve(host) if resolve else [])
        for pat in self.exclude:
            if self._match(host, ips, pat):
                return Verdict(False, host, f"excluded by '!{pat}'", self.source)
        hit = next((pat for pat in self.include if self._match(host, ips, pat)), None)
        if hit is None:
            return Verdict(False, host, "not listed in scope", self.source)
        # A hostname that resolves into private space is only fine if that space is listed too.
        listed_by_ip = "/" in hit or _is_ip(hit) or hit == "localhost"
        for ip in ips:
            addr = ipaddress.ip_address(ip)
            if (addr.is_private or addr.is_loopback or addr.is_link_local) and not listed_by_ip:
                if not any(self._match(host, [ip], p) for p in self.include if "/" in p or _is_ip(p)):
                    return Verdict(False, host, f"resolves to internal address {ip}; list it to allow", self.source)
        return Verdict(True, host, f"in scope via '{hit}'", self.source)


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _host_of(target: str) -> str:
    t = target.strip()
    if "://" not in t:
        t = "https://" + t
    try:
        return (urlsplit(t).hostname or "").lower()
    except ValueError:
        return ""


def _resolve(host: str) -> list[str]:
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
    except OSError:
        return []

from __future__ import annotations

import ssl
from dataclasses import dataclass, field

Header = tuple[bytes, bytes]


@dataclass
class Request:
    """One HTTP/2 or HTTP/3 request, kept as raw bytes so malformed fields survive."""

    method: bytes = b"POST"
    path: bytes = b"/"
    authority: bytes = b""
    scheme: bytes = b"https"
    headers: list[Header] = field(default_factory=list)
    data: list[bytes] = field(default_factory=list)  # one DATA frame per item
    trailers: list[Header] | None = None

    def pseudo(self) -> list[Header]:
        return [
            (b":method", self.method),
            (b":scheme", self.scheme),
            (b":authority", self.authority),
            (b":path", self.path),
        ]


@dataclass
class Outcome:
    """What came back. kind is response, timeout, reset or error."""

    kind: str
    elapsed: float
    status: int | None = None
    detail: str = ""

    def short(self) -> str:
        if self.kind == "response":
            return f"{self.status} in {self.elapsed:.2f}s"
        return f"{self.kind} after {self.elapsed:.2f}s" + (f" ({self.detail})" if self.detail else "")


def client_tls(alpn: list[str], verify: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(alpn)
    return ctx

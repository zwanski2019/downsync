"""Probe catalogue.

Every probe is a pair of requests that differ in one thing only (the body, or the declared length).
The "valid" request is well framed for every parser. The "invalid" request only stalls a server that
honours the smuggled framing, and it never leaves spare bytes behind, so a hit cannot poison the
next user's request. A slow invalid next to a fast valid is the desync signal.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .transport.common import Request

TE_VALID = [b"0\r\n\r\n"]  # complete chunked body: last-chunk + empty trailer
TE_STALL = [b"1\r\nA\r\n"]  # one chunk, then nothing: a chunked parser waits for more
MARK = b"x-downsync"


@dataclass(frozen=True)
class Probe:
    id: str
    family: str
    protocols: tuple[str, ...]
    title: str
    why: str
    build: Callable[[bytes, bool], object]  # (authority, invalid) -> Request | bytes (raw HTTP/1.1)
    risky: bool = False  # may leave a byte on a CL.TE system, only runs after h1-cl-te is clear


def _req(authority: bytes, headers=(), data=(), trailers=None, path: bytes = b"/") -> Request:
    return Request(
        authority=authority,
        path=path,
        headers=[(MARK, b"1"), *headers],
        data=list(data),
        trailers=list(trailers) if trailers is not None else None,
    )


def _te_pair(headers=(), path: bytes = b"/", trailers=None):
    def build(auth: bytes, invalid: bool) -> Request:
        return _req(auth, headers, TE_STALL if invalid else TE_VALID, trailers, path)

    return build


def _cl_mismatch(auth: bytes, invalid: bool) -> Request:
    # 1 byte of body; the invalid twin declares 6. A front-end that forwards the client's
    # content-length without checking it against the DATA frames leaves the back-end waiting.
    return _req(auth, [(b"content-length", b"6" if invalid else b"1")], [b"x"])


def _cl_split(auth: bytes, invalid: bool) -> Request:
    # Same lie, body spread over three DATA frames (some stacks only check the first frame).
    return _req(auth, [(b"content-length", b"9" if invalid else b"3")], [b"a", b"b", b"c"])


def _cl_trailer(auth: bytes, invalid: bool) -> Request:
    return _req(auth, [], [b"x"], trailers=[(b"content-length", b"6" if invalid else b"1")])


def _h1_cl_te(auth: bytes, invalid: bool) -> bytes:
    host = auth
    if invalid:
        body, cl = b"1\r\nA\r\nX", b"4"  # CL front-end forwards "1\r\nA"; TE back-end waits for the next chunk
    else:
        body, cl = b"1\r\nA\r\n0\r\n\r\n", b"11"
    return (
        b"POST / HTTP/1.1\r\nHost: " + host + b"\r\n" + MARK + b": 1\r\nContent-Type: text/plain\r\n"
        b"Transfer-Encoding: chunked\r\nContent-Length: " + cl + b"\r\nConnection: close\r\n\r\n" + body
    )


def _h1_te_cl(auth: bytes, invalid: bool) -> bytes:
    if invalid:
        body, cl = b"0\r\n\r\nX", b"6"  # TE front-end forwards "0\r\n\r\n"; CL back-end waits for byte 6
    else:
        body, cl = b"0\r\n\r\n", b"5"
    return (
        b"POST / HTTP/1.1\r\nHost: " + auth + b"\r\n" + MARK + b": 1\r\nContent-Type: text/plain\r\n"
        b"Transfer-Encoding: chunked\r\nContent-Length: " + cl + b"\r\nConnection: close\r\n\r\n" + body
    )


DOWNGRADE = ("h2", "h3")

PROBES: list[Probe] = [
    Probe(
        "cl-mismatch",
        "cl",
        DOWNGRADE,
        "content-length larger than the body",
        "RFC 9113 8.1.1 / RFC 9114 4.1.2 make this malformed. A front-end that copies the client's "
        "content-length into the HTTP/1.1 request (H2.CL / H3.CL) lets you set where the back-end "
        "thinks the request ends.",
        _cl_mismatch,
    ),
    Probe(
        "cl-split",
        "cl",
        DOWNGRADE,
        "content-length lie across several DATA frames",
        "Same as cl-mismatch, with the body split over three frames, for stacks that only check the first DATA frame.",
        _cl_split,
    ),
    Probe(
        "te-header",
        "te",
        DOWNGRADE,
        "transfer-encoding: chunked header",
        "Connection-specific fields are banned in HTTP/2 and HTTP/3. A front-end that forwards it "
        "(H2.TE / H3.TE) hands body framing to you.",
        _te_pair([(b"transfer-encoding", b"chunked")]),
    ),
    Probe(
        "te-upper",
        "te",
        DOWNGRADE,
        "Transfer-Encoding with uppercase letters",
        "Uppercase field names are malformed in HTTP/2 and HTTP/3. Filters that match lowercase "
        '"transfer-encoding" miss it, lenient HTTP/1.1 back-ends still honour it.',
        _te_pair([(b"Transfer-Encoding", b"chunked")]),
    ),
    Probe(
        "te-space",
        "te",
        DOWNGRADE,
        "transfer-encoding with a space before the colon",
        'The name becomes "transfer-encoding " on the binary side. Many HTTP/1.1 parsers trim it.',
        _te_pair([(b"transfer-encoding ", b"chunked")]),
    ),
    Probe(
        "crlf-value",
        "crlf",
        DOWNGRADE,
        "CRLF in a header value injects transfer-encoding",
        "If the front-end writes the value into HTTP/1.1 without rejecting CR/LF, the back-end sees "
        "a second header line.",
        _te_pair([(b"x-ds-inject", b"a\r\ntransfer-encoding: chunked")]),
    ),
    Probe(
        "crlf-name",
        "crlf",
        DOWNGRADE,
        "CRLF in a header name injects transfer-encoding",
        "Same as crlf-value, smuggled through the field name instead.",
        _te_pair([(b"x-ds-inject: a\r\ntransfer-encoding", b"chunked")]),
    ),
    Probe(
        "crlf-path",
        "crlf",
        DOWNGRADE,
        "CRLF in :path injects a header into the request line",
        'The front-end builds "POST <path> HTTP/1.1" from :path. A newline there adds headers before the real ones.',
        _te_pair(path=b"/?ds HTTP/1.1\r\ntransfer-encoding: chunked\r\nx-ds-inject: a"),
    ),
    Probe(
        "te-trailer",
        "trailer",
        DOWNGRADE,
        "transfer-encoding sent as a trailer",
        "Buffering front-ends that fold trailers into the forwarded header block move framing "
        "control into the trailer section, which most filters never look at.",
        _te_pair(trailers=[(b"transfer-encoding", b"chunked")]),
    ),
    Probe(
        "cl-trailer",
        "trailer",
        DOWNGRADE,
        "content-length sent as a trailer",
        "Same as te-trailer with content-length.",
        _cl_trailer,
    ),
    Probe(
        "h1-cl-te",
        "classic",
        ("h1",),
        "CL.TE: front-end uses Content-Length, back-end chunked",
        "Classic HTTP/1.1 desync, timing variant (no bytes left behind).",
        _h1_cl_te,
    ),
    Probe(
        "h1-te-cl",
        "classic",
        ("h1",),
        "TE.CL: front-end chunked, back-end Content-Length",
        "Classic HTTP/1.1 desync, timing variant. Only runs when h1-cl-te is clear, because on a "
        "CL.TE system its extra byte would land on the back-end connection.",
        _h1_te_cl,
        risky=True,
    ),
]

BY_ID = {p.id: p for p in PROBES}


def select(ids: list[str] | None, protocols: list[str]) -> list[Probe]:
    chosen = PROBES if not ids else [BY_ID[i] for i in ids]
    return [p for p in chosen if any(proto in protocols for proto in p.protocols)]

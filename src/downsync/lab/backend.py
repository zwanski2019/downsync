"""Lenient HTTP/1.1 origin, the way many app servers are: trims and lowercases header names,
prefers Transfer-Encoding over Content-Length (or the reverse with prefer="cl"), and waits
patiently for a body that never comes."""

from __future__ import annotations

import asyncio

LOG: list[dict] = []


HEX = b"0123456789abcdefABCDEF"


async def read_size_line(reader: asyncio.StreamReader) -> tuple[int, bytes] | None:
    """Read a chunk-size line the way real parsers do: byte by byte, failing on the first bad byte
    instead of waiting for a newline that may never come."""
    raw, digits, in_ext = b"", b"", False
    while True:
        c = await reader.read(1)
        if not c:
            return None
        raw += c
        if c == b"\n":
            break
        if in_ext or c == b"\r":
            continue
        if c == b";":
            in_ext = True
        elif c in HEX:
            digits += c
        else:
            return None
    return (int(digits, 16), raw) if digits else None


async def _read_chunked(reader: asyncio.StreamReader) -> bytes | None:
    body = b""
    while True:
        got = await read_size_line(reader)
        if got is None:
            return None
        size = got[0]
        if size == 0:
            while True:  # trailer section
                t = await reader.readline()
                if t in (b"\r\n", b"\n", b""):
                    return body
        body += await reader.readexactly(size)
        await reader.readline()


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, prefer: str = "te") -> None:
    try:
        while True:
            start = await reader.readline()
            if not start:
                return
            if start in (b"\r\n", b"\n"):
                continue
            headers: dict[bytes, bytes] = {}
            while True:
                line = await reader.readline()
                if line in (b"\r\n", b"\n", b""):
                    break
                if b":" in line:
                    k, v = line.split(b":", 1)
                    headers.setdefault(k.strip().lower(), v.strip())
            te = b"chunked" in headers.get(b"transfer-encoding", b"").lower()
            cl = headers.get(b"content-length")
            if te and (prefer == "te" or cl is None):
                body = await _read_chunked(reader)
            elif cl is not None:
                body = await reader.readexactly(int(cl))
            else:
                body = b""
            if body is None:
                writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            LOG.append(
                {
                    "start": start.strip().decode("latin-1"),
                    "headers": {k.decode("latin-1"): v.decode("latin-1") for k, v in headers.items()},
                    "body": body.decode("latin-1"),
                }
            )
            msg = b"origin saw " + start.strip() + b"\n"
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                + str(len(msg)).encode()
                + b"\r\n\r\n"
                + msg
            )
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError, ValueError):
        pass
    finally:
        writer.close()


async def serve(host: str = "127.0.0.1", port: int = 18080, prefer: str = "te") -> asyncio.base_events.Server:
    return await asyncio.start_server(lambda r, w: handle(r, w, prefer), host, port)

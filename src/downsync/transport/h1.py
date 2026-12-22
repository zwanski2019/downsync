"""HTTP/1.1 over a fresh TCP (or TLS) connection, request bytes sent verbatim."""

from __future__ import annotations

import asyncio
import time

from .common import Outcome, client_tls


async def send_h1(
    host: str, port: int, raw: bytes, *, tls: bool, timeout: float, verify: bool = False, sni: str | None = None
) -> Outcome:
    start = time.monotonic()
    writer = None
    try:
        ctx = client_tls(["http/1.1"], verify) if tls else None
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=(sni or host) if tls else None), timeout
        )
        writer.write(raw)
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout - (time.monotonic() - start))
        elapsed = time.monotonic() - start
        if not line:
            return Outcome("reset", elapsed, detail="connection closed without a response")
        parts = line.split(b" ", 2)
        try:
            status = int(parts[1])
        except (IndexError, ValueError):
            return Outcome("error", elapsed, detail=f"bad status line {line[:60]!r}")
        return Outcome("response", elapsed, status=status)
    except TimeoutError:
        return Outcome("timeout", time.monotonic() - start)
    except (ConnectionError, OSError) as exc:
        return Outcome(
            "reset" if isinstance(exc, ConnectionError) else "error",
            time.monotonic() - start,
            detail=type(exc).__name__,
        )
    finally:
        if writer is not None:
            writer.close()

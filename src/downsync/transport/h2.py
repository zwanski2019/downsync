"""HTTP/2 client with every outbound check switched off, so malformed headers reach the wire."""

from __future__ import annotations

import asyncio
import time

import h2.config
import h2.connection
import h2.events
import h2.exceptions

from .common import Outcome, Request, client_tls


def _connection() -> h2.connection.H2Connection:
    cfg = h2.config.H2Configuration(
        client_side=True,
        header_encoding=None,
        validate_outbound_headers=False,
        normalize_outbound_headers=False,
        validate_inbound_headers=False,
        split_outbound_cookies=False,
    )
    return h2.connection.H2Connection(config=cfg)


async def send_h2(
    host: str, port: int, req: Request, *, timeout: float, verify: bool = False, sni: str | None = None
) -> Outcome:
    start = time.monotonic()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=client_tls(["h2"], verify), server_hostname=sni or host), timeout
        )
        sslobj = writer.get_extra_info("ssl_object")
        if sslobj is not None and sslobj.selected_alpn_protocol() != "h2":
            return Outcome("error", time.monotonic() - start, detail="server did not negotiate h2")
        conn = _connection()
        conn.initiate_connection()
        sid = conn.get_next_available_stream_id()
        end_on_headers = not req.data and not req.trailers
        conn.send_headers(sid, req.pseudo() + req.headers, end_stream=end_on_headers)
        for i, chunk in enumerate(req.data):
            last = i == len(req.data) - 1 and not req.trailers
            conn.send_data(sid, chunk, end_stream=last)
        if req.trailers:
            conn.send_headers(sid, req.trailers, end_stream=True)
        writer.write(conn.data_to_send())
        await writer.drain()

        while True:
            left = timeout - (time.monotonic() - start)
            if left <= 0:
                return Outcome("timeout", time.monotonic() - start)
            data = await asyncio.wait_for(reader.read(65535), left)
            if not data:
                return Outcome("reset", time.monotonic() - start, detail="connection closed")
            try:
                events = conn.receive_data(data)
            except h2.exceptions.ProtocolError as exc:
                return Outcome("error", time.monotonic() - start, detail=f"h2: {exc}")
            for ev in events:
                if isinstance(ev, h2.events.ResponseReceived) and ev.stream_id == sid:
                    status = dict(ev.headers).get(b":status", b"0")
                    return Outcome("response", time.monotonic() - start, status=int(status))
                if isinstance(ev, h2.events.StreamReset) and ev.stream_id == sid:
                    return Outcome("reset", time.monotonic() - start, detail=f"RST_STREAM {ev.error_code!s}")
                if isinstance(ev, h2.events.ConnectionTerminated):
                    return Outcome("reset", time.monotonic() - start, detail=f"GOAWAY {ev.error_code!s}")
            out = conn.data_to_send()
            if out:
                writer.write(out)
                await writer.drain()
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

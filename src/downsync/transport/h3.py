"""HTTP/3 over QUIC (aioquic). Headers go out through QPACK untouched, so CRLF, uppercase and
connection-specific fields reach the server exactly as built."""

from __future__ import annotations

import asyncio
import logging
import ssl
import time

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, QuicEvent, StreamReset

from .common import Outcome, Request

logging.getLogger("quic").setLevel(logging.WARNING)


class _Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = H3Connection(self._quic)
        self.result: asyncio.Future = asyncio.get_running_loop().create_future()
        self.sid: int | None = None

    def quic_event_received(self, event: QuicEvent) -> None:
        if self.result.done():
            return
        if isinstance(event, StreamReset) and event.stream_id == self.sid:
            self.result.set_result(("reset", None, f"RESET_STREAM {event.error_code:#x}"))
            return
        if isinstance(event, ConnectionTerminated):
            self.result.set_result(("reset", None, f"CONNECTION_CLOSE {event.error_code:#x} {event.reason_phrase}"))
            return
        try:
            h3_events = self.h3.handle_event(event)
        except Exception as exc:  # noqa: BLE001 - a broken server reply is still an outcome
            self.result.set_result(("error", None, f"h3: {exc}"))
            return
        for ev in h3_events:
            if isinstance(ev, HeadersReceived) and ev.stream_id == self.sid:
                status = dict(ev.headers).get(b":status", b"0")
                self.result.set_result(("response", int(status), ""))
                return

    def send(self, req: Request) -> None:
        sid = self._quic.get_next_available_stream_id()
        self.sid = sid
        end_on_headers = not req.data and not req.trailers
        self.h3.send_headers(sid, req.pseudo() + req.headers, end_stream=end_on_headers)
        for i, chunk in enumerate(req.data):
            self.h3.send_data(sid, chunk, end_stream=(i == len(req.data) - 1 and not req.trailers))
        if req.trailers:
            self.h3.send_headers(sid, req.trailers, end_stream=True)
        self.transmit()


async def send_h3(
    host: str, port: int, req: Request, *, timeout: float, verify: bool = False, sni: str | None = None
) -> Outcome:
    start = time.monotonic()
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=sni or host, idle_timeout=timeout + 5)
    if not verify:
        cfg.verify_mode = ssl.CERT_NONE
    try:
        async with asyncio.timeout(timeout):
            async with connect(host, port, configuration=cfg, create_protocol=_Client, wait_connected=True) as client:
                client.send(req)
                kind, status, detail = await client.result
                return Outcome(kind, time.monotonic() - start, status=status, detail=detail)
    except TimeoutError:
        return Outcome("timeout", time.monotonic() - start)
    except (ConnectionError, OSError) as exc:
        return Outcome("error", time.monotonic() - start, detail=type(exc).__name__)

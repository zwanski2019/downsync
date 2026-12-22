"""The lab edge: HTTP/1.1 + HTTP/2 over TLS on a TCP port, HTTP/3 over QUIC on the same UDP port.

modes:
  h1: "safe" (rejects CL+TE, re-frames) | "cl" (trusts Content-Length, forwards raw: CL.TE)
      | "te" (de-chunks for itself but forwards the raw chunked body and both headers: TE.CL)
  h2, h3: "safe" (RFC 9113/9114 checks, re-frames) | "vuln" (copies fields into HTTP/1.1 as they came,
      keeps the client's content-length, folds trailers into the header block)
"""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import re
import ssl
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import aioquic.h3.connection as h3conn
import h2.config
import h2.connection
import h2.events
import h2.exceptions
import h2.stream
from aioquic.asyncio import serve as quic_serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated

from . import backend

# The lab does its own validation per mode, so the libraries' built-in checks are switched off here.
h3conn.validate_request_headers = lambda *a, **k: None  # type: ignore[assignment]
h3conn.validate_trailers = lambda *a, **k: None  # type: ignore[assignment]
h2.stream.H2Stream._initialize_content_length = lambda self, headers: None  # type: ignore[method-assign]

PROFILES = {
    "edge": {"h1": "safe", "h2": "safe", "h3": "vuln"},  # hardened HTTP/2, new HTTP/3 codec skips checks
    "classic": {"h1": "cl", "h2": "safe", "h3": "safe"},  # textbook CL.TE
    "teCL": {"h1": "te", "h2": "safe", "h3": "safe"},  # textbook TE.CL (pair with --prefer cl)
    "secure": {"h1": "safe", "h2": "safe", "h3": "safe"},
    "leaky": {"h1": "cl", "h2": "vuln", "h3": "vuln"},
}

TOKEN = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9a-z]+$")
CONN_SPECIFIC = {b"connection", b"transfer-encoding", b"keep-alive", b"proxy-connection", b"upgrade"}


class Reject(Exception):
    pass


@dataclass
class Lab:
    modes: dict[str, str]
    backend_host: str = "127.0.0.1"
    backend_port: int = 18080
    upstream_timeout: float = 4.0
    seen: list[dict] = field(default_factory=list)

    # ---- HTTP/2 + HTTP/3 downgrade -----------------------------------------------------------
    def downgrade(
        self,
        proto: str,
        pseudo: dict[bytes, bytes],
        headers: list[tuple[bytes, bytes]],
        body: bytes,
        trailers: list[tuple[bytes, bytes]],
    ) -> bytes:
        method = pseudo.get(b":method", b"GET")
        path = pseudo.get(b":path", b"/")
        auth = pseudo.get(b":authority", b"")
        if self.modes[proto] == "safe":
            for v in (method, path, auth):
                if any(c in v for c in b"\r\n\x00 "):
                    raise Reject("bad pseudo-header")
            declared = None
            for name, value in headers + trailers:
                if not TOKEN.match(name):
                    raise Reject(f"bad field name {name!r}")
                if any(c in value for c in b"\r\n\x00"):
                    raise Reject("CR/LF/NUL in value")
                if name in CONN_SPECIFIC or (name == b"te" and value != b"trailers"):
                    raise Reject(f"connection-specific field {name!r}")
            for name, value in headers:
                if name == b"content-length":
                    declared = int(value)
            if declared is not None and declared != len(body):
                raise Reject("content-length does not match DATA")
            fields = [(n, v) for n, v in headers if n not in (b"content-length", b"host")]
            fields.append((b"content-length", str(len(body)).encode()))
        else:  # vuln: copy what came in, fold trailers in, only add a length if the client gave none
            fields = [(n, v) for n, v in headers + trailers if n != b"host"]
            if not any(n.strip().lower() == b"content-length" for n, _ in fields):
                fields.append((b"content-length", str(len(body)).encode()))
        out = method + b" " + path + b" HTTP/1.1\r\nhost: " + auth + b"\r\n"
        out += b"".join(n + b": " + v + b"\r\n" for n, v in fields)
        return out + b"\r\n" + body

    async def upstream(self, raw: bytes) -> tuple[int, bytes]:
        self.seen.append({"raw": raw.decode("latin-1")})
        try:
            r, w = await asyncio.open_connection(self.backend_host, self.backend_port)
        except OSError:
            return 502, b"backend down\n"
        try:
            w.write(raw)
            await w.drain()
            line = await asyncio.wait_for(r.readline(), self.upstream_timeout)
            status = int(line.split(b" ", 2)[1]) if line else 502
            hdrs = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), self.upstream_timeout)
            m = re.search(rb"(?i)content-length:\s*(\d+)", hdrs)
            body = await asyncio.wait_for(r.readexactly(int(m.group(1))), self.upstream_timeout) if m else b""
            return status, body
        except TimeoutError:
            return 504, b"upstream timed out\n"
        except (asyncio.IncompleteReadError, ConnectionError, ValueError, IndexError):
            return 502, b"bad upstream response\n"
        finally:
            w.close()

    # ---- HTTP/1.1 front door -----------------------------------------------------------------
    async def h1(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
            lines = head.split(b"\r\n")
            hdrs = {}
            for line in lines[1:]:
                if b":" in line:
                    k, v = line.split(b":", 1)
                    hdrs[k.strip().lower()] = v.strip()
            te = b"chunked" in hdrs.get(b"transfer-encoding", b"").lower()
            cl = hdrs.get(b"content-length")
            mode = self.modes["h1"]
            if mode == "safe":
                if te and cl is not None:
                    raise Reject("CL and TE together")
                body = (
                    await asyncio.wait_for(backend._read_chunked(reader), 10)
                    if te
                    else await asyncio.wait_for(reader.readexactly(int(cl or 0)), 10)
                )
                if body is None:
                    raise Reject("bad chunked body")
                keep = [
                    ln
                    for ln in lines[1:]
                    if ln and not ln.lower().startswith((b"content-length", b"transfer-encoding"))
                ]
                raw = lines[0] + b"\r\n" + b"".join(ln + b"\r\n" for ln in keep)
                raw += b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
            elif mode == "cl":
                body = await asyncio.wait_for(reader.readexactly(int(cl or 0)), 10)
                raw = head + body
            else:  # te: front-end reads chunked, forwards the chunked bytes and both headers unchanged
                if not te:
                    body = await asyncio.wait_for(reader.readexactly(int(cl or 0)), 10)
                    raw = head + body
                else:
                    chunks = b""
                    while True:
                        got = await asyncio.wait_for(backend.read_size_line(reader), 10)
                        if got is None:
                            raise Reject("bad chunk size")
                        size, line = got
                        chunks += line
                        if size == 0:
                            chunks += await asyncio.wait_for(reader.readline(), 10)
                            break
                        chunks += await asyncio.wait_for(reader.readexactly(size + 2), 10)
                    raw = head + chunks
            status, body = await self.upstream(raw)
        except Reject:
            status, body = 400, b"rejected by edge\n"
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, ValueError, ConnectionError):
            status, body = 400, b"bad request\n"
        try:
            writer.write(
                b"HTTP/1.1 %d X\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (status, len(body)) + body
            )
            await writer.drain()
        except ConnectionError:
            pass
        writer.close()

    # ---- HTTP/2 -------------------------------------------------------------------------------
    async def h2(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        cfg = h2.config.H2Configuration(
            client_side=False,
            header_encoding=None,
            validate_inbound_headers=False,
            normalize_inbound_headers=False,
            validate_outbound_headers=False,
        )
        conn = h2.connection.H2Connection(config=cfg)
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        streams: dict[int, dict] = {}
        tasks = set()

        async def finish(sid: int) -> None:
            s = streams.pop(sid)
            try:
                raw = self.downgrade("h2", s["pseudo"], s["headers"], s["body"], s["trailers"])
            except Reject:
                conn.reset_stream(sid, error_code=1)  # PROTOCOL_ERROR
                writer.write(conn.data_to_send())
                return
            status, body = await self.upstream(raw)
            try:
                conn.send_headers(
                    sid, [(b":status", str(status).encode()), (b"content-length", str(len(body)).encode())]
                )
                conn.send_data(sid, body, end_stream=True)
                writer.write(conn.data_to_send())
            except Exception:  # noqa: BLE001 - client may have gone
                pass

        try:
            while True:
                data = await reader.read(65535)
                if not data:
                    break
                for ev in conn.receive_data(data):
                    if isinstance(ev, h2.events.RequestReceived):
                        pseudo = {k: v for k, v in ev.headers if k.startswith(b":")}
                        hdrs = [(k, v) for k, v in ev.headers if not k.startswith(b":")]
                        streams[ev.stream_id] = {"pseudo": pseudo, "headers": hdrs, "body": b"", "trailers": []}
                    elif isinstance(ev, h2.events.DataReceived):
                        streams[ev.stream_id]["body"] += ev.data
                        conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    elif isinstance(ev, h2.events.TrailersReceived):
                        streams[ev.stream_id]["trailers"] = list(ev.headers)
                    if isinstance(ev, h2.events.StreamEnded):
                        sid = ev.stream_id
                        if sid in streams:
                            t = asyncio.create_task(finish(sid))
                            tasks.add(t)
                            t.add_done_callback(tasks.discard)
                writer.write(conn.data_to_send())
                await writer.drain()
        except (ConnectionError, h2.exceptions.ProtocolError):
            pass
        for t in list(tasks):
            await asyncio.gather(t, return_exceptions=True)
        writer.close()

    async def tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        sslobj = writer.get_extra_info("ssl_object")
        alpn = sslobj.selected_alpn_protocol() if sslobj else None
        await (self.h2 if alpn == "h2" else self.h1)(reader, writer)


class _H3(QuicConnectionProtocol):
    lab: Lab

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.h3: H3Connection | None = None
        self.streams: dict[int, dict] = {}

    def quic_event_received(self, event) -> None:
        if isinstance(event, ProtocolNegotiated) and event.alpn_protocol in H3_ALPN:
            self.h3 = H3Connection(self._quic)
        if self.h3 is None:
            return
        for ev in self.h3.handle_event(event):
            sid = ev.stream_id
            if isinstance(ev, HeadersReceived):
                if sid not in self.streams:
                    pseudo = {k: v for k, v in ev.headers if k.startswith(b":")}
                    hdrs = [(k, v) for k, v in ev.headers if not k.startswith(b":")]
                    self.streams[sid] = {"pseudo": pseudo, "headers": hdrs, "body": b"", "trailers": []}
                else:
                    self.streams[sid]["trailers"] = list(ev.headers)
            elif isinstance(ev, DataReceived) and sid in self.streams:
                self.streams[sid]["body"] += ev.data
            if getattr(ev, "stream_ended", False) and sid in self.streams:
                asyncio.ensure_future(self.finish(sid))

    async def finish(self, sid: int) -> None:
        s = self.streams.pop(sid)
        try:
            raw = self.lab.downgrade("h3", s["pseudo"], s["headers"], s["body"], s["trailers"])
        except Reject:
            self._quic.reset_stream(sid, 0x10E)  # H3_MESSAGE_ERROR
            self.transmit()
            return
        status, body = await self.lab.upstream(raw)
        try:
            self.h3.send_headers(
                sid, [(b":status", str(status).encode()), (b"content-length", str(len(body)).encode())]
            )
            self.h3.send_data(sid, body, end_stream=True)
            self.transmit()
        except Exception:  # noqa: BLE001
            pass


def make_cert(directory: Path, names: tuple[str, ...] = ("localhost",)) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "downsync lab")])
    now = datetime.datetime.now(datetime.UTC)
    san = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .sign(key, hashes.SHA256())
    )
    cp, kp = directory / "lab.crt", directory / "lab.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return cp, kp


async def start(
    profile: str = "edge",
    host: str = "127.0.0.1",
    port: int = 8443,
    backend_port: int = 18080,
    prefer: str = "te",
    modes: dict[str, str] | None = None,
    certdir: Path | None = None,
):
    """Start back-end + edge. Returns (lab, closers)."""
    lab = Lab(dict(modes or PROFILES[profile]), backend_host=host, backend_port=backend_port)
    certdir = certdir or Path(tempfile.mkdtemp(prefix="downsync-lab-"))
    cert, key = make_cert(certdir)
    origin = await backend.serve(host, backend_port, prefer)
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    tcp = await asyncio.start_server(lab.tcp, host, port, ssl=ctx)
    qcfg = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    qcfg.load_cert_chain(cert, key)
    proto = type("_LabH3", (_H3,), {"lab": lab})
    quic = await quic_serve(host, port, configuration=qcfg, create_protocol=proto)

    async def close() -> None:
        quic.close()
        tcp.close()
        origin.close()
        await tcp.wait_closed()
        await origin.wait_closed()

    return lab, close

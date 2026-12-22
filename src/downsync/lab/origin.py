"""Run only the lab back-end, to put a real proxy (nginx, HAProxy, Envoy...) in front of it.

    python -m downsync.lab.origin [--port 18080] [--prefer te|cl] [--certs DIR]
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from . import backend
from .edge import make_cert


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m downsync.lab.origin")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--prefer", default="te", choices=["te", "cl"], help="which header the origin trusts first")
    ap.add_argument("--certs", help="also write a self-signed lab.crt / lab.key here for the proxy")
    a = ap.parse_args()
    if a.certs:
        Path(a.certs).mkdir(parents=True, exist_ok=True)
        make_cert(Path(a.certs))

    async def run() -> None:
        srv = await backend.serve(a.host, a.port, a.prefer)
        print(f"lab origin on {a.host}:{a.port}, trusts {a.prefer.upper()} first", flush=True)
        await srv.serve_forever()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

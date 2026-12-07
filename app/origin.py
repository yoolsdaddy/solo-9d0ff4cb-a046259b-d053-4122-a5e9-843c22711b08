"""HTTPS origin server speaking HTTP/1.1.

Two jobs:

1. ``GET  /alt-svc``  - bootstrap request; responds over HTTP/1.1 with an
   ``Alt-Svc`` header advertising the in-container HTTP/3 endpoint
   (``h3=":4433"; ma=...``). The ``ma`` value comes from the active drill
   configuration so the "expired advertisement" scenario can be exercised.
2. ``POST /upload``    - the fallback path. When the tablet cannot use the
   advertised HTTP/3 entry it uploads the diagnostics package here over
   HTTP/1.1. The body is streamed through a SHA-256 hasher and every received
   request is counted in the shared store.

The server is a normal uvicorn/Starlette app, but since the control-plane
uvicorn already owns the main thread, it runs inside a dedicated daemon
thread with its own event loop (signal handlers are only installed in the
main thread, so the two servers do not fight over them).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import socket
import threading
from pathlib import Path
from typing import Optional

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .state import DrillStore, now_iso

CERT_DIR = Path(__file__).parent / "certs"
CERT_FILE = CERT_DIR / "cert.pem"
KEY_FILE = CERT_DIR / "key.pem"

ORIGIN_HOST = "127.0.0.1"
ORIGIN_PORT = 8443
H3_ADVERTISED_PORT = 4433


def build_alt_svc_header(ma_seconds: int) -> str:
    return f'h3=":{H3_ADVERTISED_PORT}"; ma={ma_seconds}'


async def alt_svc_endpoint(request: Request) -> Response:
    store: DrillStore = request.app.state.store
    ma = int(store.get_active_flag("altsvc_ma_seconds"))
    header = build_alt_svc_header(ma)
    return JSONResponse(
        {
            "origin_protocol": "http/1.1",
            "alt_svc": header,
            "ma_seconds": ma,
            "server_time": now_iso(),
        },
        headers={"Alt-Svc": header},
    )


async def upload_endpoint(request: Request) -> Response:
    store: DrillStore = request.app.state.store
    expected = request.headers.get("x-expected-sha256")
    package_id = request.headers.get("x-package-id", "unknown")
    hasher = hashlib.sha256()
    received = 0
    async for chunk in request.stream():
        hasher.update(chunk)
        received += len(chunk)
    digest = hasher.hexdigest()
    ok = expected is not None and digest == expected
    status_code = 200 if ok else 400
    body = json.dumps(
        {
            "protocol": "http/1.1",
            "package_id": package_id,
            "received_bytes": received,
            "sha256": digest,
            "checksum_ok": ok,
        }
    ).encode()
    store.record_server_request(
        protocol="http1",
        package_id=package_id,
        payload_bytes=received,
        upload_complete=True,
        expected_sha256=expected,
        actual_sha256=digest,
        checksum_ok=ok,
        response_status=status_code,
        receipt_sent=True,
    )
    return Response(
        body,
        status_code=status_code,
        media_type="application/json",
        headers={"Alt-Svc": build_alt_svc_header(
            int(store.get_active_flag("altsvc_ma_seconds"))
        )},
    )


async def root_endpoint(request: Request) -> Response:
    return JSONResponse(
        {
            "service": "https-origin-http1.1",
            "alt_svc_endpoint": f"https://{ORIGIN_HOST}:{ORIGIN_PORT}/alt-svc",
            "upload_endpoint": f"https://{ORIGIN_HOST}:{ORIGIN_PORT}/upload",
        }
    )


def create_origin_app(store: DrillStore) -> Starlette:
    app = Starlette(
        routes=[
            Route("/", root_endpoint, methods=["GET"]),
            Route("/alt-svc", alt_svc_endpoint, methods=["GET"]),
            Route("/upload", upload_endpoint, methods=["POST"]),
        ]
    )
    app.state.store = store
    return app


class OriginServer:
    """Runs the HTTPS HTTP/1.1 origin in a background thread."""

    def __init__(
        self,
        store: DrillStore,
        host: str = "0.0.0.0",
        port: int = ORIGIN_PORT,
    ) -> None:
        # Bind all interfaces so the published Docker port is reachable from
        # the host; the in-container drill client still targets 127.0.0.1.
        self._store = store
        self._host = host
        self._port = port
        self._server: Optional[uvicorn.Server] = None
        self._thread: Optional[threading.Thread] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def start(self) -> None:
        config = uvicorn.Config(
            create_origin_app(self._store),
            host=self._host,
            port=self._port,
            ssl_certfile=str(CERT_FILE),
            ssl_keyfile=str(KEY_FILE),
            log_level="warning",
            # No access logs; the drill status API is the observation surface.
            access_log=False,
        )
        self._server = uvicorn.Server(config)

        def _run() -> None:
            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)
            self._loop.run_until_complete(self._server.serve())

        self._thread = threading.Thread(
            target=_run, name="https-origin", daemon=True
        )
        self._thread.start()
        # Wait until the listening socket accepts connections (this uvicorn
        # version exposes no public startup event).
        deadline = threading.Event()
        for _ in range(100):
            try:
                with socket.create_connection(
                    ("127.0.0.1", self._port), timeout=0.2
                ):
                    return
            except OSError:
                if deadline.wait(0.1):
                    break
        raise RuntimeError("HTTPS origin server did not start in time")

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5)

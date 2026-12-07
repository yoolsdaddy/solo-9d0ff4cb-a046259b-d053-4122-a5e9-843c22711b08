"""HTTP/3 upload server built on aioquic.

For every upload request it:

* streams the body through a SHA-256 hasher and compares it against the
  ``x-expected-sha256`` header;
* counts the request against the package id carried in ``x-package-id`` and
  records how many bytes were received;
* normally answers with a JSON receipt (HTTP 200/400);
* in the ``h3_no_receipt`` drill mode it accepts and records the whole
  upload but **never sends a response**, simulating "all bytes collected,
  no receipt". The connection is kept open until the drill finishes so the
  client really has to time out waiting rather than getting a transport
  error.
"""

from __future__ import annotations

import hashlib
import json

from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.events import QuicEvent

from .state import DrillStore

UPLOAD_PATH = "/upload"


class UploadH3Protocol(QuicConnectionProtocol):
    def __init__(self, *args, store: DrillStore, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._store = store
        self._http = H3Connection(self._quic)
        self._streams: dict[int, dict] = {}

    def quic_event_received(self, event: QuicEvent) -> None:
        for http_event in self._http.handle_event(event):
            if isinstance(http_event, HeadersReceived):
                self._handle_headers(http_event)
            elif isinstance(http_event, DataReceived):
                self._handle_data(http_event)

    def _handle_headers(self, event: HeadersReceived) -> None:
        headers = {k.decode(): v.decode() for k, v in event.headers}
        self._streams[event.stream_id] = {
            "hasher": hashlib.sha256(),
            "expected": headers.get("x-expected-sha256"),
            "package_id": headers.get("x-package-id", "unknown"),
            "payload_bytes": 0,
        }

    def _handle_data(self, event: DataReceived) -> None:
        ctx = self._streams.get(event.stream_id)
        if ctx is None:
            # Data on a stream we never saw headers for: ignore.
            return
        if event.data:
            ctx["hasher"].update(event.data)
            ctx["payload_bytes"] += len(event.data)

        if event.stream_ended:
            digest = ctx["hasher"].hexdigest()
            ok = ctx["expected"] is not None and digest == ctx["expected"]
            no_receipt = bool(self._store.get_active_flag("h3_no_receipt"))

            # Reception evidence is recorded either way: the package really
            # did arrive in full, even if no receipt is sent back.
            self._store.record_server_request(
                protocol="h3",
                package_id=ctx["package_id"],
                payload_bytes=ctx["payload_bytes"],
                upload_complete=True,
                expected_sha256=ctx["expected"],
                actual_sha256=digest,
                checksum_ok=ok,
                response_status=None if no_receipt else (200 if ok else 400),
                receipt_sent=not no_receipt,
            )

            if no_receipt:
                # Simulate a server that ingests the file but never answers.
                # Keep the stream open; the client's receipt wait expires.
                return
            self._send_receipt(event.stream_id, ok, digest, ctx["payload_bytes"])

    def _send_receipt(
        self, stream_id: int, ok: bool, digest: str, payload_bytes: int
    ) -> None:
        status = b"200" if ok else b"400"
        body = json.dumps(
            {
                "protocol": "h3",
                "received_bytes": payload_bytes,
                "sha256": digest,
                "checksum_ok": ok,
            }
        ).encode()
        self._http.send_headers(
            stream_id=stream_id,
            headers=[
                (b":status", status),
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        )
        self._http.send_data(stream_id=stream_id, data=body, end_stream=True)
        self.transmit()

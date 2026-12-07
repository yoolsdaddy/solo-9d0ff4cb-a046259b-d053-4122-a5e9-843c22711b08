"""Dual-protocol diagnostics-package upload drill.

The drill models the inspection tablet's full decision chain:

1. Bootstrap against the HTTPS origin over HTTP/1.1 and read its
   ``Alt-Svc`` header; cache the advertised same-host HTTP/3 endpoint and
   its ``ma`` validity window.
2. Before uploading, check the cache: HTTP/3 is only eligible while the
   advertisement is still valid and points at the same host.
3. If eligible, attempt the QUIC handshake within a fixed time budget.
   A handshake that does not complete in time (e.g. UDP blackhole) means
   falling back to the origin's HTTP/1.1 upload path.
4. Once an HTTP/3 upload *request* has been sent, a missing receipt is
   reported as "unconfirmed"; the package is never re-sent over another
   protocol (no double submission).
5. Both paths land the real file and the server verifies SHA-256.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.events import ConnectionTerminated, QuicEvent

from . import http1_client
from .altsvc import AltSvcCache
from .h3_client import BlackholeClientProtocol, open_h3_connection
from .origin import H3_ADVERTISED_PORT, ORIGIN_HOST, ORIGIN_PORT
from .state import DrillStore, now_iso

UPLOAD_PATH = "/upload"
ALTSVC_PATH = "/alt-svc"


@dataclass
class DrillParams:
    file_size: int = 256 * 1024
    handshake_timeout_seconds: float = 3.0
    receipt_timeout_seconds: float = 4.0
    altsvc_ma_seconds: int = 3600
    force_altsvc_expired: bool = False
    udp_blackhole: bool = False
    h3_no_receipt: bool = False
    chunk_interval_seconds: float = 0.01
    scenario: str = "normal"
    # Test-only: announce a wrong x-expected-sha256 so the server must answer
    # 400 on whichever protocol carries the upload.
    tamper_checksum: bool = False


def _ms(start: float, end: float) -> int:
    return int(round((end - start) * 1000))


class DrillRunner:
    def __init__(
        self, store: DrillStore, params: DrillParams, drill_id: str | None = None
    ) -> None:
        self._store = store
        self._params = params
        self._drill_id = drill_id or uuid.uuid4().hex[:12]
        self._package_id = "pkg-" + uuid.uuid4().hex[:16]
        self._cache = AltSvcCache()
        # H3 response state
        self._protocol: BlackholeClientProtocol | None = None
        self._http: H3Connection | None = None
        self._stream_id: int | None = None
        self._response_status: int | None = None
        self._response_body = bytearray()
        self._response_done = asyncio.Event()
        self._terminated: ConnectionTerminated | None = None

    # -- public entry point ---------------------------------------------------

    async def run(self) -> dict:
        p = self._params
        self._store.init_drill(
            drill_id=self._drill_id,
            package_id=self._package_id,
            scenario=p.scenario,
            file_size=p.file_size,
            handshake_timeout_seconds=p.handshake_timeout_seconds,
            receipt_timeout_seconds=p.receipt_timeout_seconds,
            altsvc_ma_seconds=p.altsvc_ma_seconds,
            force_altsvc_expired=p.force_altsvc_expired,
            udp_blackhole=p.udp_blackhole,
            h3_no_receipt=p.h3_no_receipt,
            chunk_interval_seconds=p.chunk_interval_seconds,
        )
        try:
            payload = os.urandom(p.file_size)
            expected_digest = hashlib.sha256(payload).hexdigest()
            announced_digest = (
                "00" * 32 if p.tamper_checksum else expected_digest
            )

            await self._discover_alt_svc()
            if p.force_altsvc_expired and self._cache.get() is not None:
                # Simulate a tablet whose cached advertisement has aged past
                # its ma window by the time it uploads.
                entry = self._cache.get()
                assert entry is not None
                entry.expires_at = datetime.now(timezone.utc)
                self._store.update_altsvc(
                    expires_at=entry.expires_at.isoformat(timespec="milliseconds"),
                )
            usable, reason = self._cache.is_usable(ORIGIN_HOST)
            entry = self._cache.get()
            valid_at_upload = bool(entry is not None and usable)
            self._store.update_altsvc(valid_at_upload_time=valid_at_upload)

            if not usable:
                await self._fallback_http1(payload, announced_digest, reason)
                self._finish_from_receipt("http1")
                return self._store.snapshot()

            assert entry is not None
            h3_host = entry.service.host
            h3_port = entry.service.port
            self._store.update_decision(
                attempted_protocol="h3",
                detail=(
                    f"Alt-Svc valid; attempting HTTP/3 at {h3_host}:{h3_port} "
                    f"(handshake budget {p.handshake_timeout_seconds}s)"
                ),
            )

            try:
                await self._connect_h3(h3_host, h3_port)
            except Exception as exc:  # noqa: BLE001 - any failure => fallback
                self._store.update_handshake(
                    succeeded=False,
                    detail=f"{type(exc).__name__}: {exc}",
                )
                self._store.update_decision(
                    used_protocol="http1",
                    fallback_reason=(
                        f"QUIC handshake not completed in time / entry "
                        f"unreachable: {type(exc).__name__}"
                    ),
                    detail=(
                        "falling back to the origin HTTP/1.1 upload path; "
                        "no HTTP/3 request was ever sent"
                    ),
                )
                await self._fallback_http1(payload, announced_digest, None)
                self._finish_from_receipt("http1")
                return self._store.snapshot()

            # Handshake OK -> the HTTP/3 request is committed.
            self._store.update_decision(
                used_protocol="h3",
                detail="QUIC handshake completed; sending the HTTP/3 upload request",
            )
            await self._upload_h3(payload, announced_digest)
            await self._await_h3_receipt()
            self._finalize_h3()
        except Exception as exc:  # noqa: BLE001 - surface any failure in status
            self._store.finish("error", error=f"{type(exc).__name__}: {exc}")
            raise
        finally:
            if self._protocol is not None:
                try:
                    self._protocol.close()
                    await asyncio.wait_for(
                        self._protocol.wait_closed(), timeout=2.0
                    )
                except Exception:
                    pass
        return self._store.snapshot()

    # -- step 1: Alt-Svc discovery over HTTP/1.1 ------------------------------

    async def _discover_alt_svc(self) -> None:
        resp = await http1_client.async_get(
            ORIGIN_HOST, ORIGIN_PORT, ALTSVC_PATH
        )
        raw = resp.header("alt-svc")
        self._store.update_altsvc(raw_header=raw)
        if not raw:
            self._store.update_decision(
                detail="origin returned no Alt-Svc header on the bootstrap request"
            )
            return
        entry = self._cache.store(raw, ORIGIN_HOST)
        if entry is None:
            return
        svc = entry.service
        same_host = svc.host == ORIGIN_HOST
        self._store.update_altsvc(
            alpn=svc.alpn,
            host=svc.host,
            port=svc.port,
            ma_seconds=svc.ma_seconds,
            fetched_at=entry.fetched_at.isoformat(timespec="milliseconds"),
            expires_at=entry.expires_at.isoformat(timespec="milliseconds"),
            same_host_as_origin=same_host,
        )

    # -- step 2: QUIC handshake with a hard time budget -----------------------

    async def _connect_h3(self, host: str, port: int) -> None:
        p = self._params
        started = time.monotonic()
        self._store.update_handshake(
            started_at=now_iso(),
            deadline_seconds=p.handshake_timeout_seconds,
            succeeded=None,
        )
        self._protocol, quic = await open_h3_connection(
            host=host,
            port=port,
            handshake_timeout=p.handshake_timeout_seconds,
            blackhole=p.udp_blackhole,
            quic_event_handler=self._quic_event,
        )
        completed = time.monotonic()
        self._http = H3Connection(quic)
        self._store.update_handshake(
            completed_at=now_iso(),
            succeeded=True,
            elapsed_ms=_ms(started, completed),
            detail="QUIC + TLS handshake completed, ALPN negotiated h3",
        )

    # -- step 3a: HTTP/3 upload + receipt wait -------------------------------

    async def _upload_h3(self, payload: bytes, expected_digest: str) -> None:
        assert self._protocol is not None and self._http is not None
        p = self._params
        self._stream_id = self._protocol.quic_connection.get_next_available_stream_id()
        self._http.send_headers(
            stream_id=self._stream_id,
            headers=[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", f"{ORIGIN_HOST}:{H3_ADVERTISED_PORT}".encode()),
                (b":path", UPLOAD_PATH.encode()),
                (b"content-type", b"application/octet-stream"),
                (b"content-length", str(len(payload)).encode()),
                (b"x-package-id", self._package_id.encode()),
                (b"x-expected-sha256", expected_digest.encode()),
            ],
        )
        self._protocol.transmit()

        sent = 0
        total = len(payload)
        while sent < total:
            chunk = payload[sent : sent + 8192]
            self._http.send_data(
                stream_id=self._stream_id,
                data=chunk,
                end_stream=(sent + len(chunk) >= total),
            )
            self._protocol.transmit()
            self._store.add_client_sent(len(chunk))
            sent += len(chunk)
            if p.chunk_interval_seconds:
                await asyncio.sleep(p.chunk_interval_seconds)
        self._store.update_client(upload_finished_sending=True)

    async def _await_h3_receipt(self) -> None:
        p = self._params
        started = time.monotonic()
        self._store.update_receipt(
            awaited=True,
            received=None,
            timeout_seconds=p.receipt_timeout_seconds,
        )
        try:
            await asyncio.wait_for(
                self._response_done.wait(), timeout=p.receipt_timeout_seconds
            )
        except asyncio.TimeoutError:
            elapsed = _ms(started, time.monotonic())
            why = (
                "the QUIC connection was closed without an HTTP response"
                if self._terminated is not None
                else "no receipt arrived before the timeout"
            )
            self._store.update_receipt(
                received=False,
                elapsed_ms=elapsed,
            )
            # Hard rule: an HTTP/3 request without a receipt is "unconfirmed"
            # and must NOT be re-sent over HTTP/1.1.
            self._store.update_decision(
                used_protocol="h3",
                fallback_reason=None,
                detail=(
                    f"HTTP/3 upload request sent and all bytes delivered, but "
                    f"{why}; reported unconfirmed, no protocol-switch resend"
                ),
            )
            self._store.finish("unconfirmed")
            return
        elapsed = _ms(started, time.monotonic())
        self._store.update_receipt(
            received=True,
            status=self._response_status,
            elapsed_ms=elapsed,
        )

    def _finalize_h3(self) -> None:
        # Only finalize when the receipt wait did not already finish the drill.
        snap = self._store.snapshot()
        if snap["phase"] != "running":
            return
        srv = snap["servers"]["h3"]
        self._store.finish(
            "completed" if srv.get("checksum_ok") else "checksum_failed"
        )

    # -- step 3b: HTTP/1.1 fallback upload ------------------------------------

    async def _fallback_http1(
        self, payload: bytes, expected_digest: str, cache_reason: str | None
    ) -> None:
        headers = {
            "Content-Type": "application/octet-stream",
            "Content-Length": str(len(payload)),
            "x-package-id": self._package_id,
            "x-expected-sha256": expected_digest,
        }
        self._store.update_decision(
            attempted_protocol=(
                self._store.snapshot()["decision"]["attempted_protocol"] or "http1"
            ),
            used_protocol="http1",
        )
        if cache_reason is not None:
            self._store.update_decision(
                fallback_reason=cache_reason,
                detail="using the origin HTTP/1.1 upload path directly",
            )
        self._store.add_client_sent(len(payload))
        resp = await http1_client.async_post(
            ORIGIN_HOST,
            ORIGIN_PORT,
            UPLOAD_PATH,
            body=payload,
            headers=headers,
        )
        self._store.update_client(upload_finished_sending=True)
        self._store.update_receipt(
            awaited=True,
            received=True,
            status=resp.status,
        )

    def _finish_from_receipt(self, protocol: str) -> None:
        snap = self._store.snapshot()
        if snap["phase"] != "running":
            return
        block = snap["servers"][protocol]
        self._store.finish(
            "completed" if block.get("checksum_ok") else "checksum_failed"
        )

    # -- QUIC/H3 event handling ----------------------------------------------

    def _quic_event(self, event: QuicEvent) -> None:
        if isinstance(event, ConnectionTerminated):
            self._terminated = event
            self._response_done.set()
            return
        if self._http is None:
            return
        for http_event in self._http.handle_event(event):
            if isinstance(http_event, HeadersReceived):
                for key, value in http_event.headers:
                    if key == b":status":
                        self._response_status = int(value.decode())
            elif isinstance(http_event, DataReceived):
                self._response_body.extend(http_event.data)
                if http_event.stream_ended:
                    self._response_done.set()

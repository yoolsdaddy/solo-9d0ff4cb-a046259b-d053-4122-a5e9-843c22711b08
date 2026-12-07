"""In-memory state for the Alt-Svc dual-protocol (HTTP/1.1 vs HTTP/3) drill.

A single asyncio event loop hosts the FastAPI control plane, the HTTPS origin
(HTTP/1.1) and the HTTP/3 upload server, so plain attribute updates behind a
lock are sufficient.

The store keeps both the client-side decision trail (Alt-Svc advertisement,
cache validity, QUIC handshake, chosen protocol, receipt) and the
server-side reception evidence (per-package request counts, received bytes,
SHA-256 results) for each protocol.
"""

from __future__ import annotations

import copy
import threading
from datetime import datetime, timezone
from typing import Any, Optional


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


# Drill scenarios selectable from the control plane / Swagger UI.
SCENARIO_NORMAL = "normal"
SCENARIO_UDP_BLACKHOLE = "udp_blackhole"
SCENARIO_H3_NO_RECEIPT = "h3_no_receipt"
SCENARIO_ALTSVC_EXPIRED = "altsvc_expired"

SCENARIOS = (
    SCENARIO_NORMAL,
    SCENARIO_UDP_BLACKHOLE,
    SCENARIO_H3_NO_RECEIPT,
    SCENARIO_ALTSVC_EXPIRED,
)


def _empty_server_block() -> dict[str, Any]:
    return {
        # Number of upload *requests* the server actually received for the
        # current package on this protocol.
        "request_count": 0,
        "package_ids": [],
        "bytes_received": 0,
        "upload_complete": False,
        "expected_sha256": None,
        "actual_sha256": None,
        "checksum_ok": None,
        "response_status": None,
        # Only meaningful for HTTP/3: whether the server sent a receipt back.
        "receipt_sent": None,
        "last_request_at": None,
    }


class DrillStore:
    """Holds the state of the most recent (or running) dual-protocol drill."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # Parameters the servers read while a drill is running.
        self._active_flags: dict[str, Any] = {
            # When true the HTTP/3 server accepts the whole upload but never
            # sends the HTTP response ("collect but no receipt").
            "h3_no_receipt": False,
            # Alt-Svc max-age (seconds) the origin advertises on the next
            # bootstrap response.
            "altsvc_ma_seconds": 3600,
        }
        self.reset()

    def reset(self) -> None:
        with self._lock:
            # Restore the server-side fault-injection defaults as well, so a
            # reset fully returns the system to its normal behaviour.
            self._active_flags = {
                "h3_no_receipt": False,
                "altsvc_ma_seconds": 3600,
            }
            self._state: dict[str, Any] = {
                "drill_id": None,
                "package_id": None,
                "phase": "idle",  # idle|running|completed|unconfirmed|checksum_failed|error
                "scenario": None,
                "started_at": None,
                "finished_at": None,
                # request parameters
                "file_size": 0,
                "handshake_timeout_seconds": 0.0,
                "receipt_timeout_seconds": 0.0,
                "altsvc_ma_seconds": 0,
                "force_altsvc_expired": False,
                "udp_blackhole": False,
                "h3_no_receipt": False,
                "chunk_interval_seconds": 0.0,
                # Alt-Svc discovery + cache
                "altsvc": {
                    "raw_header": None,
                    "alpn": None,
                    "host": None,
                    "port": None,
                    "ma_seconds": None,
                    "fetched_at": None,
                    "expires_at": None,
                    "valid_at_upload_time": None,
                    "same_host_as_origin": None,
                },
                # protocol selection trail
                "decision": {
                    "attempted_protocol": None,  # "h3" | "http1"
                    "used_protocol": None,       # "h3" | "http1"
                    "fallback_reason": None,
                    "detail": None,
                },
                # client-side upload trail
                "client": {
                    "bytes_sent": 0,
                    "upload_finished_sending": False,
                    "handshake": {
                        "started_at": None,
                        "completed_at": None,
                        "succeeded": None,
                        "elapsed_ms": None,
                        "deadline_seconds": None,
                        "detail": None,
                    },
                    "receipt": {
                        "awaited": False,
                        "received": None,
                        "status": None,
                        "elapsed_ms": None,
                        "timeout_seconds": None,
                    },
                    "resend_attempted": False,
                },
                # server-side reception evidence, per protocol
                "servers": {
                    "http1": _empty_server_block(),
                    "h3": _empty_server_block(),
                },
                "error": None,
            }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._state)

    # -- active drill flags (read by the servers) -----------------------------

    def set_active_flag(self, key: str, value: Any) -> None:
        with self._lock:
            self._active_flags[key] = value

    def get_active_flag(self, key: str) -> Any:
        with self._lock:
            return self._active_flags[key]

    # -- convenience mutators -------------------------------------------------

    def init_drill(
        self,
        drill_id: str,
        package_id: str,
        scenario: str,
        file_size: int,
        handshake_timeout_seconds: float,
        receipt_timeout_seconds: float,
        altsvc_ma_seconds: int,
        force_altsvc_expired: bool,
        udp_blackhole: bool,
        h3_no_receipt: bool,
        chunk_interval_seconds: float,
    ) -> None:
        self.reset()
        with self._lock:
            s = self._state
            s["drill_id"] = drill_id
            s["package_id"] = package_id
            s["phase"] = "running"
            s["scenario"] = scenario
            s["started_at"] = now_iso()
            s["file_size"] = file_size
            s["handshake_timeout_seconds"] = handshake_timeout_seconds
            s["receipt_timeout_seconds"] = receipt_timeout_seconds
            s["altsvc_ma_seconds"] = altsvc_ma_seconds
            s["force_altsvc_expired"] = force_altsvc_expired
            s["udp_blackhole"] = udp_blackhole
            s["h3_no_receipt"] = h3_no_receipt
            s["chunk_interval_seconds"] = chunk_interval_seconds
            self._active_flags["h3_no_receipt"] = h3_no_receipt
            self._active_flags["altsvc_ma_seconds"] = altsvc_ma_seconds

    def update(self, **kwargs: Any) -> None:
        with self._lock:
            for key, value in kwargs.items():
                self._state[key] = value

    def update_altsvc(self, **kwargs: Any) -> None:
        with self._lock:
            self._state["altsvc"].update(kwargs)

    def update_decision(self, **kwargs: Any) -> None:
        with self._lock:
            self._state["decision"].update(kwargs)

    def update_client(self, **kwargs: Any) -> None:
        with self._lock:
            self._state["client"].update(kwargs)

    def update_handshake(self, **kwargs: Any) -> None:
        with self._lock:
            self._state["client"]["handshake"].update(kwargs)

    def update_receipt(self, **kwargs: Any) -> None:
        with self._lock:
            self._state["client"]["receipt"].update(kwargs)

    def add_client_sent(self, n: int) -> None:
        with self._lock:
            self._state["client"]["bytes_sent"] += n

    def record_server_request(
        self,
        protocol: str,
        package_id: str,
        payload_bytes: int,
        upload_complete: bool,
        expected_sha256: Optional[str],
        actual_sha256: Optional[str],
        checksum_ok: Optional[bool],
        response_status: Optional[int],
        receipt_sent: Optional[bool],
    ) -> None:
        """Record one fully received upload request on a server protocol."""
        with self._lock:
            block = self._state["servers"][protocol]
            block["request_count"] += 1
            if package_id not in block["package_ids"]:
                block["package_ids"].append(package_id)
            block["bytes_received"] = max(block["bytes_received"], payload_bytes)
            block["upload_complete"] = upload_complete
            block["expected_sha256"] = expected_sha256
            block["actual_sha256"] = actual_sha256
            block["checksum_ok"] = checksum_ok
            block["response_status"] = response_status
            block["receipt_sent"] = receipt_sent
            block["last_request_at"] = now_iso()

    def finish(self, phase: str, error: Optional[str] = None) -> None:
        with self._lock:
            self._state["phase"] = phase
            self._state["finished_at"] = now_iso()
            if error is not None:
                self._state["error"] = error


# A single process-wide store.
store = DrillStore()

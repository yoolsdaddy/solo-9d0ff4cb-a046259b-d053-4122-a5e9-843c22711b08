"""Exercise the checksum-failure branch on the HTTP/1.1 fallback path.

Combines the UDP-blackhole scenario (so the upload is carried by the origin's
HTTP/1.1 server) with a tampered ``x-expected-sha256`` digest. The origin must
still receive the whole file intact, record ``checksum_ok=false`` and answer
HTTP 400; the drill finishes in the ``checksum_failed`` phase.

Only the FastAPI control plane is used, like in ``e2e_verify.py``.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000"


def call(method: str, path: str, payload=None) -> tuple[int, dict]:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        BASE + path,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method=method,
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def main() -> int:
    call("POST", "/drill/reset", {})
    code, body = call(
        "POST",
        "/drill/start",
        {
            "scenario": "udp_blackhole",
            "file_size": 32768,
            "handshake_timeout_seconds": 1.0,
            "tamper_checksum": True,
        },
    )
    assert code == 202, (code, body)
    drill_id = body["drill_id"]

    deadline = time.time() + 30
    status = {}
    while time.time() < deadline:
        status = call("GET", "/drill/status")[1]
        if status.get("drill_id") == drill_id and status["phase"] in (
            "completed",
            "unconfirmed",
            "checksum_failed",
            "error",
        ):
            break
        time.sleep(0.2)

    print("phase            :", status["phase"])
    print("used protocol    :", status["decision"]["used_protocol"])
    h1 = status["servers"]["http1"]
    print("http1 bytes      :", h1["bytes_received"])
    print("http1 checksum_ok:", h1["checksum_ok"])
    print("http1 status     :", h1["response_status"])
    print("receipt status   :", status["client"]["receipt"]["status"])

    assert status["phase"] == "checksum_failed"
    assert status["decision"]["used_protocol"] == "http1"
    assert h1["bytes_received"] == 32768, "whole file still received"
    assert h1["checksum_ok"] is False
    assert h1["response_status"] == 400
    assert status["client"]["receipt"]["status"] == 400
    print("HTTP/1.1 checksum-failure branch OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())

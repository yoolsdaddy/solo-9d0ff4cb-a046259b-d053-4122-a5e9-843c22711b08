"""End-to-end verification of the Alt-Svc dual-protocol drill.

Drives the system exclusively through the FastAPI control plane (the way an
operator would use the Swagger UI at /docs) and asserts the required
behaviour:

1. normal upload        - Alt-Svc cached, QUIC handshake within the budget,
                          upload over HTTP/3, receipt + SHA-256 OK;
2. handshake fallback   - UDP blackhole: the handshake cannot complete in
                          time, so the tablet uploads over the origin's
                          HTTP/1.1; no HTTP/3 request was ever sent;
3. missing receipt      - HTTP/3 server collects the whole file but never
                          answers: the result is "unconfirmed" and the
                          package is NOT re-sent over the other protocol;
4. expired advertisement- cached Alt-Svc past its ma: direct HTTP/1.1;
5. checksum failure     - tampered digest: the used server answers 400.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000"

TERMINAL_PHASES = ("completed", "unconfirmed", "checksum_failed", "error")


def call(method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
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


def call_retry(
    method: str,
    path: str,
    payload: dict | None = None,
    retries: int = 30,
    interval: float = 0.5,
) -> tuple[int, dict]:
    """Retry while the previous drill is still tearing down (HTTP 409)."""
    last = (0, {})
    for _ in range(retries):
        last = call(method, path, payload)
        if last[0] != 409:
            return last
        time.sleep(interval)
    return last


def wait_until_done(drill_id: str, timeout: float = 40.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        _, status = call("GET", "/drill/status")
        if status.get("drill_id") == drill_id and status["phase"] in TERMINAL_PHASES:
            return status
        time.sleep(0.2)
    raise AssertionError("drill did not finish in time")


def check(condition: bool, message: str) -> None:
    print(("  PASS " if condition else "  FAIL ") + message)
    if not condition:
        check.failures += 1  # type: ignore[attr-defined]


check.failures = 0  # type: ignore[attr-defined]


def start_scenario(**config) -> dict:
    call_retry("POST", "/drill/reset", {})
    code, body = call_retry("POST", "/drill/start", config)
    assert code == 202, f"drill not accepted: {code} {body}"
    return wait_until_done(body["drill_id"])


def assert_hex_sha256(s: dict, block: dict) -> None:
    digest = block["actual_sha256"]
    check(
        isinstance(digest, str)
        and len(digest) == 64
        and all(c in "0123456789abcdef" for c in digest),
        "digest is a 64-char hex SHA-256",
    )
    check(
        block["actual_sha256"] == block["expected_sha256"] and block["checksum_ok"],
        "server-side SHA-256 matches the announced digest",
    )
    check(
        block["bytes_received"] == s["file_size"],
        f"server received all {s['file_size']} bytes",
    )


# ---------------------------------------------------------------------------


def scenario_normal() -> None:
    print("--- scenario 1: normal upload over HTTP/3 ---")
    s = start_scenario(
        scenario="normal",
        file_size=131072,
        handshake_timeout_seconds=3.0,
        receipt_timeout_seconds=4.0,
    )
    check(s["phase"] == "completed", f"phase=completed (got {s['phase']})")

    a = s["altsvc"]
    check(a["raw_header"] is not None, "Alt-Svc header read from the HTTP/1.1 origin")
    check(a["alpn"] == "h3", "advertised ALPN is h3")
    check(a["same_host_as_origin"] is True, "advertised endpoint is same-host")
    check(a["port"] == 4433, "advertised port cached (4433)")
    check(a["valid_at_upload_time"] is True, "advertisement still valid at upload time")

    d = s["decision"]
    check(d["attempted_protocol"] == "h3" and d["used_protocol"] == "h3",
          "actual protocol used: HTTP/3")
    hs = s["client"]["handshake"]
    check(hs["succeeded"] is True, "QUIC handshake succeeded within the budget")
    check(
        hs["elapsed_ms"] is not None and hs["elapsed_ms"] <= 3000,
        f"handshake elapsed {hs['elapsed_ms']}ms <= 3000ms budget",
    )

    h3, h1 = s["servers"]["h3"], s["servers"]["http1"]
    check(h3["request_count"] == 1, "H3 package request count = 1")
    check(h1["request_count"] == 0, "HTTP/1.1 package request count = 0")
    check(h3["upload_complete"] and h3["receipt_sent"] is True,
          "H3 server completed the upload and sent a receipt")
    assert_hex_sha256(s, h3)
    r = s["client"]["receipt"]
    check(r["received"] is True and r["status"] == 200,
          "client got the HTTP/3 receipt (200)")
    check(s["client"]["resend_attempted"] is False, "no resend performed")


def scenario_blackhole() -> None:
    print("--- scenario 2: UDP blackhole -> HTTP/1.1 handshake fallback ---")
    s = start_scenario(
        scenario="udp_blackhole",
        file_size=131072,
        handshake_timeout_seconds=1.5,
        receipt_timeout_seconds=4.0,
    )
    check(s["phase"] == "completed", f"phase=completed (got {s['phase']})")
    check(s["altsvc"]["valid_at_upload_time"] is True,
          "advertisement valid, so HTTP/3 was eligible")

    d = s["decision"]
    check(d["attempted_protocol"] == "h3", "HTTP/3 was attempted first")
    check(d["used_protocol"] == "http1", "actual protocol used: HTTP/1.1")
    check(d["fallback_reason"] is not None and "handshake" in d["fallback_reason"],
          f"fallback reason recorded: {d['fallback_reason']}")

    hs = s["client"]["handshake"]
    check(hs["succeeded"] is False, "QUIC handshake did not succeed")

    h3, h1 = s["servers"]["h3"], s["servers"]["http1"]
    check(h3["request_count"] == 0 and h3["bytes_received"] == 0,
          "no HTTP/3 upload request ever reached the H3 server")
    check(h1["request_count"] == 1, "HTTP/1.1 package request count = 1")
    check(h1["receipt_sent"] is True and h1["response_status"] == 200,
          "origin answered the HTTP/1.1 upload with 200")
    assert_hex_sha256(s, h1)
    check(s["client"]["receipt"]["received"] is True, "HTTP/1.1 receipt received")
    check(s["client"]["resend_attempted"] is False, "no resend performed")


def scenario_no_receipt() -> None:
    print("--- scenario 3: HTTP/3 collects all bytes but sends no receipt ---")
    s = start_scenario(
        scenario="h3_no_receipt",
        file_size=131072,
        handshake_timeout_seconds=3.0,
        receipt_timeout_seconds=2.0,
    )
    check(s["phase"] == "unconfirmed", f"phase=unconfirmed (got {s['phase']})")

    d = s["decision"]
    check(d["attempted_protocol"] == "h3" and d["used_protocol"] == "h3",
          "the upload request really went over HTTP/3")
    check(s["client"]["handshake"]["succeeded"] is True, "handshake had succeeded")
    check(s["client"]["upload_finished_sending"] is True,
          "client finished sending all file bytes")

    h3, h1 = s["servers"]["h3"], s["servers"]["http1"]
    check(h3["request_count"] == 1, "H3 server received the package once (count = 1)")
    check(h3["bytes_received"] == s["file_size"], "all bytes really arrived")
    check(h3["upload_complete"] is True, "server marks upload complete")
    check(h3["checksum_ok"] is True, "server-side SHA-256 still verifies")
    check(h3["receipt_sent"] is False and h3["response_status"] is None,
          "server sent no receipt")
    check(h1["request_count"] == 0,
          "no fallback re-send: HTTP/1.1 request count stays 0")

    r = s["client"]["receipt"]
    check(r["awaited"] is True and r["received"] is False,
          "client waited for a receipt and got none")
    check(
        r["elapsed_ms"] is not None and abs(r["elapsed_ms"] - 2000) <= 400,
        f"receipt wait hit the {r['timeout_seconds']}s deadline ({r['elapsed_ms']}ms)",
    )
    check(s["client"]["resend_attempted"] is False,
          "package was NOT re-sent over another protocol")


def scenario_expired() -> None:
    print("--- scenario 4: expired Alt-Svc -> direct HTTP/1.1 ---")
    s = start_scenario(
        scenario="altsvc_expired",
        file_size=65536,
        altsvc_ma_seconds=2,
    )
    check(s["phase"] == "completed", f"phase=completed (got {s['phase']})")
    check(s["altsvc"]["valid_at_upload_time"] is False,
          "cached advertisement reported expired at upload time")
    check(s["decision"]["used_protocol"] == "http1",
          "actual protocol used: HTTP/1.1")
    check(s["client"]["handshake"]["succeeded"] is None,
          "no QUIC handshake was even attempted")
    check(s["servers"]["h3"]["request_count"] == 0, "H3 request count = 0")
    check(s["servers"]["http1"]["request_count"] == 1, "HTTP/1.1 request count = 1")
    assert_hex_sha256(s, s["servers"]["http1"])


def scenario_checksum_failure() -> None:
    print("--- scenario 5: tampered SHA-256 -> server 400 on the used path ---")
    s = start_scenario(
        scenario="normal",
        file_size=32768,
        tamper_checksum=True,
    )
    check(s["phase"] == "checksum_failed",
          f"phase=checksum_failed (got {s['phase']})")
    h3 = s["servers"]["h3"]
    check(h3["request_count"] == 1, "H3 request count = 1")
    check(h3["checksum_ok"] is False, "checksum recorded as failed")
    check(h3["response_status"] == 400 and h3["receipt_sent"] is True,
          "server still answered, with HTTP 400")
    check(s["client"]["receipt"]["status"] == 400, "client received the 400 receipt")


def main() -> int:
    scenario_normal()
    scenario_blackhole()
    scenario_no_receipt()
    scenario_expired()
    scenario_checksum_failure()

    print()
    if check.failures:  # type: ignore[attr-defined]
        print(f"RESULT: {check.failures} check(s) FAILED")  # type: ignore[attr-defined]
        return 1
    print("RESULT: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

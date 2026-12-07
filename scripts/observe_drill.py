"""Live observation aid for a dual-protocol drill run.

Starts one drill through the control plane and polls ``/drill/status`` while
it runs, printing the decision trail as it evolves: Alt-Svc discovery,
handshake, chosen protocol, receipt and per-protocol server counters.

Usage::

    python scripts/observe_drill.py [normal|udp_blackhole|h3_no_receipt|altsvc_expired]

Manual verification aid, not part of the service.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000"
TERMINAL = ("completed", "unconfirmed", "checksum_failed", "error")


def post(path: str, payload: dict) -> dict:
    req = urllib.request.Request(
        BASE + path,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read())


def post_retry(path: str, payload: dict, retries: int = 30) -> dict:
    for _ in range(retries):
        try:
            return post(path, payload)
        except urllib.error.HTTPError as exc:
            if exc.code != 409:
                raise
            time.sleep(0.5)
    raise RuntimeError(f"endpoint {path} kept returning 409")


def get(path: str) -> dict:
    with urllib.request.urlopen(BASE + path) as resp:
        return json.loads(resp.read())


def render(snap: dict) -> None:
    a = snap["altsvc"]
    d = snap["decision"]
    c = snap["client"]
    h3, h1 = snap["servers"]["h3"], snap["servers"]["http1"]
    print(
        f"[{snap['phase']:>16}] alt-svc={a['alpn']} {a['host']}:{a['port']} "
        f"ma={a['ma_seconds']} valid={a['valid_at_upload_time']} | "
        f"tried={d['attempted_protocol']} used={d['used_protocol']} | "
        f"hs={c['handshake']['succeeded']} "
        f"receipt={c['receipt']['received']} | "
        f"h3(req={h3['request_count']},bytes={h3['bytes_received']},"
        f"ok={h3['checksum_ok']},receipt={h3['receipt_sent']}) "
        f"http1(req={h1['request_count']},bytes={h1['bytes_received']},"
        f"ok={h1['checksum_ok']})"
    )


def main() -> None:
    scenario = sys.argv[1] if len(sys.argv) > 1 else "normal"
    post_retry("/drill/reset", {})
    body = post_retry(
        "/drill/start",
        {
            "scenario": scenario,
            "file_size": 131072,
            "handshake_timeout_seconds": 2.0,
            "receipt_timeout_seconds": 3.0,
        },
    )
    drill_id = body["drill_id"]
    print(f"drill {drill_id} scenario={scenario}")
    last = None
    for _ in range(120):
        snap = get("/drill/status")
        rendered = json.dumps(snap, sort_keys=True)
        if rendered != last:
            render(snap)
            last = rendered
        if snap.get("drill_id") == drill_id and snap["phase"] in TERMINAL:
            break
        time.sleep(0.25)

    snap = get("/drill/status")
    print()
    print("=== final result ===")
    print("phase           :", snap["phase"])
    print("scenario        :", snap["scenario"])
    print("package id      :", snap["package_id"])
    print("used protocol   :", snap["decision"]["used_protocol"])
    print("fallback reason :", snap["decision"]["fallback_reason"])
    print("handshake       :", snap["client"]["handshake"])
    print("receipt         :", snap["client"]["receipt"])
    print("h3 server       :", snap["servers"]["h3"])
    print("http1 server    :", snap["servers"]["http1"])
    print("resend attempted:", snap["client"]["resend_attempted"])


if __name__ == "__main__":
    main()

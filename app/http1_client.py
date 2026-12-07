"""Blocking HTTP/1.1 client calls for the HTTPS origin.

The origin is plain HTTPS spoken by the standard library ``http.client``;
calls are synchronous so they are executed through ``asyncio.to_thread`` to
keep the drill runner asynchronous. Certificate verification is disabled
because the drill uses an in-container self-signed certificate.
"""

from __future__ import annotations

import http.client
import ssl
from dataclasses import dataclass
from typing import Optional


def _unverified_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


_SSL_CONTEXT = _unverified_context()


@dataclass
class Http1Response:
    status: int
    headers: dict[str, str]
    body: bytes

    def header(self, name: str) -> Optional[str]:
        lowered = name.lower()
        for key, value in self.headers.items():
            if key.lower() == lowered:
                return value
        return None


def _request(
    host: str,
    port: int,
    method: str,
    path: str,
    body: Optional[bytes] = None,
    headers: Optional[dict[str, str]] = None,
    timeout: float = 20.0,
) -> Http1Response:
    conn = http.client.HTTPSConnection(
        host, port, timeout=timeout, context=_SSL_CONTEXT
    )
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        return Http1Response(
            status=resp.status,
            headers={k: v for k, v in resp.getheaders()},
            body=data,
        )
    finally:
        conn.close()


async def async_get(
    host: str, port: int, path: str, timeout: float = 10.0
) -> Http1Response:
    import asyncio

    def _do() -> Http1Response:
        return _request(host, port, "GET", path, timeout=timeout)

    return await asyncio.to_thread(_do)


async def async_post(
    host: str,
    port: int,
    path: str,
    body: bytes,
    headers: dict[str, str],
    timeout: float = 20.0,
) -> Http1Response:
    def _do() -> Http1Response:
        return _request(host, port, "POST", path, body=body, headers=headers, timeout=timeout)

    import asyncio

    return await asyncio.to_thread(_do)

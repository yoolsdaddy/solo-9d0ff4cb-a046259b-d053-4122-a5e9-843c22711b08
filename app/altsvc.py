"""Alt-Svc (RFC 7838) parsing and client-side advertisement cache.

The tablet first talks to the HTTPS origin over HTTP/1.1, reads the
``Alt-Svc`` response header and caches the advertised alternative service:
the same host with the advertised port (``h3=":4433"``) together with the
``ma`` validity window.  Before every upload the cache entry is checked:
HTTP/3 is only eligible while the advertisement is still valid and points at
the same host as the origin.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")


@dataclass
class AltService:
    alpn: str
    host: str
    port: int
    ma_seconds: int
    raw: str


@dataclass
class CachedAltSvc:
    service: AltService
    fetched_at: datetime
    expires_at: datetime

    def is_valid(self, now: Optional[datetime] = None) -> bool:
        now = now or datetime.now(timezone.utc)
        return now < self.expires_at

    def age_seconds(self, now: Optional[datetime] = None) -> float:
        now = now or datetime.now(timezone.utc)
        return (now - self.fetched_at).total_seconds()


def _parse_alt_authority(authority: str, origin_host: str) -> tuple[str, int]:
    """Parse an alt-authority like ``:4433`` or ``127.0.0.1:4433``.

    A leading colon means "the same host as the origin", per RFC 7838.
    """
    authority = authority.strip()
    if authority.startswith(":"):
        return origin_host, int(authority[1:])
    if ":" in authority:
        host, _, port = authority.rpartition(":")
        return host, int(port)
    # A bare host keeps the origin's port; not used in this drill but kept
    # for parsing completeness.
    return authority, 0


def parse_alt_svc(header_value: str, origin_host: str) -> Optional[AltService]:
    """Parse an Alt-Svc header value, preferring an HTTP/3 (``h3``) entry.

    Examples understood::

        h3=":4433"; ma=86400
        h3="127.0.0.1:4433"; ma=3600, h3-29=":4433"
    """
    candidates: list[AltService] = []
    for entry in header_value.split(","):
        entry = entry.strip()
        if not entry:
            continue
        tokens = _TOKEN_RE.findall(entry)
        # The first token is the ALPN id, followed by key=value parameters.
        if not tokens:
            continue
        alpn = tokens[0].lower()
        quoted = re.search(r'"([^"]*)"', entry)
        if quoted is None:
            continue
        host, port = _parse_alt_authority(quoted.group(1), origin_host)
        ma = 86400  # RFC 7838 default max-age
        ma_match = re.search(r"(?:^|;)\s*ma\s*=\s*(\d+)", entry)
        if ma_match:
            ma = int(ma_match.group(1))
        candidates.append(
            AltService(alpn=alpn, host=host, port=port, ma_seconds=ma, raw=entry)
        )
    # Prefer a finalised h3 ALPN, then any h3* draft, then the first entry.
    candidates.sort(key=lambda c: (c.alpn != "h3", not c.alpn.startswith("h3")))
    return candidates[0] if candidates else None


class AltSvcCache:
    """In-memory Alt-Svc advertisement cache for one origin."""

    def __init__(self) -> None:
        self._entry: Optional[CachedAltSvc] = None

    def store(
        self,
        header_value: str,
        origin_host: str,
        fetched_at: Optional[datetime] = None,
    ) -> Optional[CachedAltSvc]:
        service = parse_alt_svc(header_value, origin_host)
        if service is None:
            return None
        fetched_at = fetched_at or datetime.now(timezone.utc)
        self._entry = CachedAltSvc(
            service=service,
            fetched_at=fetched_at,
            expires_at=fetched_at + timedelta(seconds=service.ma_seconds),
        )
        return self._entry

    def get(self) -> Optional[CachedAltSvc]:
        return self._entry

    def clear(self) -> None:
        self._entry = None

    def is_usable(self, origin_host: str) -> tuple[bool, Optional[str]]:
        """Return (usable, reason). Usable requires a valid, same-host h3 ad."""
        entry = self._entry
        if entry is None:
            return False, "no Alt-Svc advertisement cached"
        if not entry.is_valid():
            return False, (
                f"Alt-Svc advertisement expired at {entry.expires_at.isoformat()}"
            )
        if entry.service.host != origin_host:
            return False, (
                f"Alt-Svc host {entry.service.host!r} differs from origin "
                f"host {origin_host!r}; refusing to use it"
            )
        if entry.service.alpn != "h3" and not entry.service.alpn.startswith("h3"):
            return False, f"advertised ALPN {entry.service.alpn!r} is not HTTP/3"
        return True, None

"""Client-side HTTP/3 transport for the dual-protocol drill.

A thin wrapper around one aioquic ``QuicConnection`` on a single UDP socket
with two drill-specific controls:

* ``blackhole`` - when enabled every outbound datagram is silently dropped
  (and no inbound datagram can ever arrive, because the server never gets a
  packet to answer). This simulates "the tablet cannot reach the HTTP/3
  entry over UDP", which must make the QUIC handshake fail within the
  configured time budget;
* the connection attempt is bounded by ``wait_connected(timeout)`` so an
  unreachable entry cannot stall the drill forever.
"""

from __future__ import annotations

import asyncio
import socket

from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection, NetworkAddress
from aioquic.quic.events import HandshakeCompleted, QuicEvent


class BlackholeClientProtocol(QuicConnectionProtocol):
    """QuicConnectionProtocol whose datagrams can be switched into a blackhole."""

    def __init__(self, *args, quic_event_handler=None, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._blackhole = False
        self._dropped_datagrams = 0
        self._dropped_bytes = 0
        self._external_event_handler = quic_event_handler
        self._handshake_done = asyncio.Event()
        self._connected = False

    def set_blackhole(self, on: bool) -> None:
        self._blackhole = on

    @property
    def dropped_bytes(self) -> int:
        return self._dropped_bytes

    @property
    def dropped_datagrams(self) -> int:
        return self._dropped_datagrams

    @property
    def quic_connection(self) -> QuicConnection:
        return self._quic

    def datagram_received(self, data: bytes, addr: NetworkAddress) -> None:
        # In blackhole mode nothing we send reaches the peer, so no inbound
        # traffic is expected anyway; guard it explicitly for symmetry.
        if self._blackhole:
            return
        super().datagram_received(data, addr)

    def transmit(self) -> None:
        if self._blackhole:
            for data, _addr in self._quic.datagrams_to_send(now=self._loop.time()):
                self._dropped_datagrams += 1
                self._dropped_bytes += len(data)
            # Still maintain the retransmission timer so the handshake keeps
            # retrying (and keeps being dropped) until the deadline.
            timer_at = self._quic.get_timer()
            if self._timer is not None and self._timer_at != timer_at:
                self._timer.cancel()
                self._timer = None
            if self._timer is None and timer_at is not None:
                self._timer = self._loop.call_at(timer_at, self._handle_timer)
            self._timer_at = timer_at
            return
        super().transmit()

    def quic_event_received(self, event: QuicEvent) -> None:
        if isinstance(event, HandshakeCompleted):
            self._connected = True
            self._handshake_done.set()
        if self._external_event_handler is not None:
            self._external_event_handler(event)

    async def wait_handshake_completed(self, timeout: float) -> bool:
        """Wait up to ``timeout`` seconds for the TLS/QUIC handshake."""
        try:
            await asyncio.wait_for(self._handshake_done.wait(), timeout=timeout)
            return self._connected
        except asyncio.TimeoutError:
            return False


def build_client_quic_configuration() -> QuicConfiguration:
    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=["h3"],
        max_datagram_frame_size=65536,
    )
    # Local drill with a self-signed certificate.
    configuration.verify_mode = False
    return configuration


async def open_h3_connection(
    host: str,
    port: int,
    handshake_timeout: float,
    blackhole: bool,
    quic_event_handler,
) -> tuple[BlackholeClientProtocol, QuicConnection]:
    """Open a QUIC connection, bounding the handshake by ``handshake_timeout``.

    Raises ``asyncio.TimeoutError`` (or a connection error) when the entry is
    unreachable. The caller treats any failure as "fall back to HTTP/1.1".
    """
    configuration = build_client_quic_configuration()
    connection = QuicConnection(configuration=configuration)

    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: BlackholeClientProtocol(
            connection, quic_event_handler=quic_event_handler
        ),
        family=socket.AF_INET,
        local_addr=("127.0.0.1", 0),
    )
    protocol.set_blackhole(blackhole)
    protocol.connect((host, port))
    # Kick the initial ClientHello out (into the blackhole if enabled).
    protocol.transmit()

    ok = await protocol.wait_handshake_completed(handshake_timeout)
    if not ok:
        try:
            protocol.close()
            transport.close()
        finally:
            raise asyncio.TimeoutError(
                f"QUIC handshake with {host}:{port} did not complete within "
                f"{handshake_timeout}s"
            )
    return protocol, connection

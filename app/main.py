"""FastAPI control plane for the Alt-Svc dual-protocol upload drill.

One process hosts three pieces:

* a FastAPI app (TCP 8000) with the drill control + status endpoints and the
  interactive Swagger UI at ``/docs``;
* an HTTPS origin (TCP 8443, HTTP/1.1) that advertises ``Alt-Svc`` and
  receives fallback uploads (see :mod:`app.origin`);
* an aioquic HTTP/3 upload server (UDP 4433) that receives HTTP/3 uploads,
  verifies SHA-256 and can simulate "collected but no receipt".
"""

from __future__ import annotations

import asyncio
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from aioquic.asyncio import serve
from aioquic.quic.configuration import QuicConfiguration
from fastapi import BackgroundTasks, FastAPI, HTTPException
from pydantic import BaseModel, Field

from .drill import DrillParams, DrillRunner
from .h3_server import UploadH3Protocol
from .origin import H3_ADVERTISED_PORT, ORIGIN_HOST, ORIGIN_PORT, OriginServer
from .state import (
    SCENARIO_ALTSVC_EXPIRED,
    SCENARIO_H3_NO_RECEIPT,
    SCENARIO_NORMAL,
    SCENARIO_UDP_BLACKHOLE,
    SCENARIOS,
    store,
)

CERT_DIR = Path(__file__).parent / "certs"
CERT_FILE = CERT_DIR / "cert.pem"
KEY_FILE = CERT_DIR / "key.pem"
H3_SERVER_PORT = H3_ADVERTISED_PORT


def ensure_self_signed_cert() -> None:
    """Generate a self-signed certificate (DNS + IP SAN) if missing."""
    if CERT_FILE.exists() and KEY_FILE.exists():
        return
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "h3-drill.local")])
    now = datetime.datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("h3-drill.local"),
                    x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    KEY_FILE.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    CERT_FILE.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class DrillRequest(BaseModel):
    scenario: str = Field(
        default=SCENARIO_NORMAL,
        pattern=f"^({'|'.join(SCENARIOS)})$",
        description=(
            "演练场景：normal=通告有效且 QUIC 可达，走 HTTP/3；"
            "udp_blackhole=UDP 不应答，握手超时后回退 HTTP/1.1；"
            "h3_no_receipt=HTTP/3 收齐文件但不回执，报未确认且不重送；"
            "altsvc_expired=通告已过期，直接走 HTTP/1.1。"
        ),
    )
    file_size: int = Field(
        default=256 * 1024, ge=4096, le=4 * 1024 * 1024,
        description="样例诊断包字节数（随机数据，SHA-256 随请求头上报）",
    )
    handshake_timeout_seconds: float = Field(
        default=3.0, ge=0.3, le=30.0,
        description="QUIC 握手成功的时限；超时即回退 HTTP/1.1",
    )
    receipt_timeout_seconds: float = Field(
        default=4.0, ge=0.5, le=30.0,
        description="发出 HTTP/3 上传后等待回执的时限；超时报未确认",
    )
    altsvc_ma_seconds: int = Field(
        default=3600, ge=1, le=86400,
        description="原站 Alt-Svc 通告的有效期 ma（秒）",
    )
    chunk_interval_seconds: float = Field(
        default=0.01, ge=0.0, le=1.0,
        description="HTTP/3 分块发送间隔，便于观察上传过程",
    )
    tamper_checksum: bool = Field(
        default=False,
        description="测试用：上报错误的 x-expected-sha256，服务端应回 400 并记录校验失败",
    )


class ResetResponse(BaseModel):
    reset: bool
    phase: str


def _params_from_request(req: DrillRequest) -> DrillParams:
    # Scenario switches set the fault-injection flags; explicit per-run flags
    # are derived from the scenario so the Swagger UI stays simple.
    return DrillParams(
        file_size=req.file_size,
        handshake_timeout_seconds=req.handshake_timeout_seconds,
        receipt_timeout_seconds=req.receipt_timeout_seconds,
        altsvc_ma_seconds=req.altsvc_ma_seconds,
        force_altsvc_expired=req.scenario == SCENARIO_ALTSVC_EXPIRED,
        udp_blackhole=req.scenario == SCENARIO_UDP_BLACKHOLE,
        h3_no_receipt=req.scenario == SCENARIO_H3_NO_RECEIPT,
        chunk_interval_seconds=req.chunk_interval_seconds,
        scenario=req.scenario,
        tamper_checksum=req.tamper_checksum,
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    ensure_self_signed_cert()

    # HTTP/3 upload server (UDP).
    configuration = QuicConfiguration(
        is_client=False,
        alpn_protocols=["h3"],
        max_datagram_frame_size=65536,
    )
    configuration.load_cert_chain(str(CERT_FILE), str(KEY_FILE))
    quic_server = await serve(
        "0.0.0.0",
        H3_SERVER_PORT,
        configuration=configuration,
        create_protocol=lambda *args, **kwargs: UploadH3Protocol(
            *args, store=store, **kwargs
        ),
    )

    # HTTPS HTTP/1.1 origin (TCP) in its own thread + event loop.
    origin = OriginServer(store)
    origin.start()

    app.state.quic_server = quic_server
    app.state.origin = origin
    try:
        yield
    finally:
        origin.stop()
        quic_server.close()


app = FastAPI(
    title="HTTP/3 巡检平板双协议演练（Alt-Svc）",
    description=(
        "本地演练：巡检平板先从 HTTPS 原站的 HTTP/1.1 响应读取 Alt-Svc，"
        "缓存同主机 HTTP/3 入口与有效期；通告仍有效且 QUIC 握手在时限内"
        "成功才走 HTTP/3 上传，否则回退原站 HTTP/1.1。HTTP/3 上传后等不到"
        "回执则报未确认且不换协议重送。可模拟 UDP 不应答与收齐不回执，"
        "两条路径均实收文件并核对 SHA-256。"
    ),
    version="2.0.0",
    lifespan=lifespan,
)

# Only one drill at a time.
_drill_lock = asyncio.Lock()


@app.get("/", tags=["meta"])
async def root() -> dict:
    return {
        "service": "h3-dual-protocol-drill",
        "docs": "/docs",
        "https_origin_http1": f"https://{ORIGIN_HOST}:{ORIGIN_PORT}",
        "h3_endpoint": f"{ORIGIN_HOST}:{H3_SERVER_PORT}/upload (udp, advertised via Alt-Svc)",
        "scenarios": list(SCENARIOS),
    }


@app.post("/drill/start", tags=["drill"], status_code=202)
async def start_drill(req: DrillRequest, background_tasks: BackgroundTasks) -> dict:
    if _drill_lock.locked():
        raise HTTPException(status_code=409, detail="a drill is already running")
    await _drill_lock.acquire()
    drill_id = uuid.uuid4().hex[:12]
    params = _params_from_request(req)

    async def _job() -> None:
        try:
            runner = DrillRunner(store, params, drill_id=drill_id)
            await runner.run()
        finally:
            _drill_lock.release()

    background_tasks.add_task(_job)
    return {
        "started": True,
        "drill_id": drill_id,
        "scenario": req.scenario,
        "config": req.model_dump(),
    }


@app.get("/drill/status", tags=["drill"])
async def drill_status() -> dict:
    return store.snapshot()


@app.post("/drill/reset", tags=["drill"], response_model=ResetResponse)
async def reset_drill() -> ResetResponse:
    if _drill_lock.locked():
        raise HTTPException(status_code=409, detail="a drill is currently running")
    store.reset()
    return ResetResponse(reset=True, phase=store.snapshot()["phase"])

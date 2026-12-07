# HTTP/3 巡检平板双协议演练（Alt-Svc：HTTP/1.1 回退 + HTTP/3）

本地演练“巡检平板连不上通告里的 HTTP/3 入口时，也得把诊断包交上去”。
平板先向 **HTTPS 原站发起一次 HTTP/1.1 请求**读取 `Alt-Svc` 响应头，缓存
通告里的**同主机端口**与 **`ma` 有效期**；上传前仅当通告仍有效、且到
HTTP/3 入口的 **QUIC 握手在设定时限内成功**，才发 HTTP/3 上传请求，否则
回退原站的 HTTP/1.1。HTTP/3 请求一旦发出却等不到回执，判定为**未确认**，
本次上传**不换协议重送**。两条路径都实收文件并核对 SHA-256，控制面 API
展示**实际协议、该包的接收请求次数与校验结果**。

## 目录结构

```
app/
  main.py         FastAPI 控制面（/docs、演练启动/状态/复位）+ 服务生命周期
  origin.py       HTTPS 原站（HTTP/1.1, TCP 8443）：/alt-svc 通告、/upload 回退接收
  h3_server.py    HTTP/3 上传服务端（UDP 4433）：SHA-256 校验、请求计数、可“收齐不回执”
  h3_client.py    HTTP/3 客户端传输：UDP 黑洞丢弃、握手时限
  http1_client.py HTTP/1.1 客户端（标准库 http.client，线程池中运行，跳过自签证书校验）
  altsvc.py       Alt-Svc（RFC 7838）解析与通告缓存（同主机/有效期判定）
  drill.py        DrillRunner：发现通告 → 缓存判定 → 握手 → 双协议上传 → 回执确认
  state.py        进程内演练状态存储（客户端决策链 + 两协议服务端接收证据）
  certs/          首次启动自动生成的自签名证书（cert.pem / key.pem）
scripts/
  e2e_verify.py            仅通过控制面 API 的端到端校验（5 场景，58 项断言）
  test_checksum_failure.py HTTP/1.1 回退路径上的校验失败（400）分支
  observe_drill.py         轮询 /drill/status，实时观察双协议决策轨迹
Dockerfile
docker-compose.yml
requirements.txt
```

## 用 Docker Compose 启动

```bash
docker compose up --build
# 浏览器打开 http://localhost:8000/docs ，在 Swagger UI 里直接演示
```

端口：

| 端口 | 协议 | 用途 |
| --- | --- | --- |
| 8000 | TCP | FastAPI 控制面 + Swagger UI（/docs） |
| 8443 | TCP | HTTPS 原站，HTTP/1.1：`GET /alt-svc` 通告、`POST /upload` 回退上传 |
| 4433 | UDP | HTTP/3 上传入口，由原站通过 `Alt-Svc: h3=":4433"; ma=...` 通告 |

- `POST /drill/start`：启动一次演练（后台任务），参数均可调
- `GET  /drill/status`：查询通告缓存、协议决策、握手/回执、两协议接收计数与校验结果
- `POST /drill/reset`：复位状态（演练进行中返回 409）

同一时刻只允许一个演练：并发启动返回 409，客户端应稍候重试
（`scripts/e2e_verify.py` 已内置退避重试）。

不用 Docker 时的本地跑法：

```bash
python -m venv --without-pip .venv   # 若系统带 ensurepip 可省略后续引导
.venv/bin/python get-pip.py          # 仅在没有 pip 时需要
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
.venv/bin/python -I scripts/e2e_verify.py
```

## 演练场景（/docs 中 `scenario` 可选）

| scenario | 含义 | 预期结果 |
| --- | --- | --- |
| `normal` | 通告有效、UDP/QUIC 可达 | 走 HTTP/3，握手成功、回执 200、SHA-256 一致 |
| `udp_blackhole` | 模拟 UDP 不应答：客户端出站数据报在 QUIC 层前全部丢弃 | 握手超时 → 回退 HTTP/1.1；H3 服务端请求次数为 0 |
| `h3_no_receipt` | H3 服务端收齐整个文件但**不发回执**（流保持打开） | 回执等待超时 → `unconfirmed`，不换协议重送 |
| `altsvc_expired` | 上传时缓存的通告已过 `ma` 有效期 | 不尝试 QUIC，直接 HTTP/1.1 |

### 其余可调参数

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `file_size` | 262144 | 样例诊断包字节数（随机数据，SHA-256 随请求头上报） |
| `handshake_timeout_seconds` | 3.0 | QUIC 握手成功时限；超时即回退 HTTP/1.1 |
| `receipt_timeout_seconds` | 4.0 | 发出 H3 上传后等待回执的时限；超时报未确认 |
| `altsvc_ma_seconds` | 3600 | 原站 `Alt-Svc` 通告的有效期（秒） |
| `chunk_interval_seconds` | 0.01 | H3 分块发送间隔，便于逐块观察 |
| `tamper_checksum` | false | 测试用：上报错误摘要，服务端应回 400 |

## 决策流程（实现要点）

1. **通告发现与缓存（HTTP/1.1 over TLS）**
   平板对原站 `GET /alt-svc` 发一次 HTTP/1.1 请求；`app/altsvc.py` 解析
   `Alt-Svc` 头（支持 `h3=":4433"; ma=3600` 与显式 `host:port`、多条目、
   缺省 `ma`），把 ALPN、同主机地址、端口、`ma` 与到期时刻写入缓存。
   冒号开头的 authority（`:4433`）按 RFC 7838 视为“与原站同主机”。
2. **上传前的资格判定**
   仅当缓存条目**未过期**、通告主机与原站**同主机**、ALPN 为 `h3` 时才
   具备走 HTTP/3 的资格；否则记录原因并直接走原站 HTTP/1.1（连 QUIC 都
   不尝试）。
3. **握手时限与回退**
   `app/h3_client.py` 在单 UDP socket 上建立一条 QUIC 连接。`udp_blackhole`
   时出站数据报在进入 socket 前全部丢弃（服务端收不到任何包，自然不应答），
   客户端的握手等待被 `handshake_timeout_seconds` 硬性截断；任何握手失败都
   触发 HTTP/1.1 回退，且**此时尚未发出任何 HTTP/3 请求**。
4. **请求提交后禁止换协议重送**
   握手成功后才发 H3 `POST /upload`（携带 `x-package-id` 与
   `x-expected-sha256`）。`h3_no_receipt` 时服务端流式收齐并校验后不发响应、
   流保持打开；客户端在 `receipt_timeout_seconds` 内等不到回执即把演练置为
   `unconfirmed`，关闭连接结束，**不会**再向 HTTP/1.1 重发同一包
   （`resend_attempted` 恒为 false，HTTP/1.1 请求次数保持 0）。
5. **两条路径实收 + SHA-256**
   H3 与 HTTP/1.1 服务端都对请求体流式计算 SHA-256，与请求头摘要比对，
   一致回 200、不一致回 400；每个收到的上传请求都按 `x-package-id` 计数
   （`request_count`、`package_ids`），状态接口分协议展示。
6. **自签名证书**
   首次启动自动生成 EC P-256 证书（SAN 含 `h3-drill.local` 与
   `127.0.0.1`）；本地演练中客户端关闭证书校验。

## 状态接口字段（GET /drill/status 摘要）

```jsonc
{
  "phase": "completed",            // idle|running|completed|unconfirmed|checksum_failed|error
  "scenario": "udp_blackhole",
  "package_id": "pkg-....",
  "altsvc": {
    "raw_header": "h3=\":4433\"; ma=3600",
    "alpn": "h3", "host": "127.0.0.1", "port": 4433,
    "ma_seconds": 3600,
    "fetched_at": "...", "expires_at": "...",
    "valid_at_upload_time": true,          // 上传时刻通告是否仍有效
    "same_host_as_origin": true
  },
  "decision": {
    "attempted_protocol": "h3",            // 先尝试哪个
    "used_protocol": "http1",              // 实际用了哪个
    "fallback_reason": "QUIC handshake ... TimeoutError",
    "detail": "..."
  },
  "client": {
    "bytes_sent": 131072,
    "handshake": {"succeeded": false, "elapsed_ms": null, "deadline_seconds": 1.5, ...},
    "receipt": {"awaited": true, "received": true, "status": 200, ...},
    "resend_attempted": false              // 未确认时也绝不重送
  },
  "servers": {
    "h3":   {"request_count": 0, "bytes_received": 0, "checksum_ok": null,
             "receipt_sent": null, "response_status": null, ...},
    "http1": {"request_count": 1, "bytes_received": 131072, "checksum_ok": true,
             "receipt_sent": true, "response_status": 200, ...}
  }
}
```

## 实测结果（本地，aioquic 1.9.3 / Python 3.11）

`scripts/e2e_verify.py` 五个场景 **58 项断言全部通过**：

- **正常上传（normal）**：通告缓存有效；QUIC 握手约 20ms 成功；实际上传协议
  为 HTTP/3；H3 服务端该包请求次数 = 1、131072 字节收齐、SHA-256 一致、
  回执 200；HTTP/1.1 请求次数 = 0。
- **握手回退（udp_blackhole）**：通告仍有效、先尝试 H3；UDP 全丢导致握手在
  1.5s 时限内失败；回退 HTTP/1.1 并成功上传，H3 请求次数 = 0（未发出过
  H3 请求），HTTP/1.1 请求次数 = 1、SHA-256 一致、回执 200。
- **回执缺失（h3_no_receipt）**：H3 握手成功、131072 字节全部收齐且
  SHA-256 一致，但服务端 `receipt_sent=false`；客户端 2.0s 等不到回执，
  `phase=unconfirmed`；HTTP/1.1 请求次数保持 0，确认没有换协议重送。
- **通告过期（altsvc_expired）**：`valid_at_upload_time=false`，不尝试 QUIC，
  直接 HTTP/1.1 上传成功。
- **校验失败（tamper_checksum）**：服务端实收全量文件、`checksum_ok=false`、
  回 400，演练置 `checksum_failed`。
- 另测 1 MiB 文件在 H3 与 HTTP/1.1 两路径均收齐并校验通过；并发启动返回
  409、运行中复位返回 409、非法参数返回 422；`/docs` 与 `/openapi.json`
  正常。`test_checksum_failure.py` 另覆盖 HTTP/1.1 回退路径上的 400 分支。

## 余项 / 局限

- 客户端、HTTPS 原站与 HTTP/3 服务端在同一容器内经 loopback 通信；部署到
  真实网络时把 `ORIGIN_HOST` / 通告地址换成平板可达的主机即可，Alt-Svc
  解析与缓存判定逻辑无需改动。
- “UDP 不应答”通过在客户端 QUIC 层之前丢弃出站数据报模拟，不涉及内核/
  网卡级故障注入；“不回执”在应用层吞掉 HTTP 响应实现，连接保持打开。
- 通告过期场景通过把缓存条目的到期时刻提前来模拟（`ma` 仍按真实通告解析
  与展示），避免自测时真的等待数小时。
- 证书为本地自签名，客户端关闭了证书校验；生产场景需替换为受信证书并开启
  校验。
- 状态保存在进程内存，单实例、同时只允许一个演练（并发启动返回 409）。

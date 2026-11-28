# Warden 综合性能测试（2026-11-08）

## 环境与方法

- 主机：macOS / OrbStack，测试期间主机负载较高且波动（load average 约 8–13），绝对值仅用于同轮对比。
- Warden：release 镜像，Docker Compose，PostgreSQL 18.6。
- HTTP/1.1、Body 大小、HTTPS/HTTP2：`tests/perf/loadgen`（Go，独立容器）。
- WebSocket、DNS：`tests/perf/comprehensive.py`（E2E client 容器，Python）。
- HTTPS/HTTP2 使用公网 `https://www.example.com/`，经 Warden MITM；客户端信任 Warden CA。外部网络 RTT 会主导该组绝对值。
- 所有场景 `errors=0`，除非表中另注。

## 结果

### HTTP/1.1 与小 Body

| 场景 | 吞吐 | p50 | p95 | 说明 |
|---|---:|---:|---:|---|
| 直连 nginx，3 B | 81.1k req/s | 141 µs | 3.34 ms | 同轮基线 |
| 显式代理，3 B | 45.8k req/s | 870 µs | 2.42 ms | 直连的 56% |
| 透明代理，3 B | 41.4k req/s | 937 µs | 2.83 ms | 直连的 51% |
| 显式代理，文本 3 B（inline） | 46.8k req/s | 819 µs | 2.50 ms | 0 条 `bodies` 行 |
| 显式代理，JSON 16 B | 28.8k req/s | 1.49 ms | 3.54 ms | 直连 origin 32.3k |
| 显式代理，gzip JSON | 15.8k req/s | 3.04 ms | 5.38 ms | 直连 origin 19.0k；inline 解码预览 |

JSON/gzip 的 origin 是 Python aiohttp，直连自身只有 32k/19k，因此代理比例更接近 89%/83%，不是 nginx 的 56%。

### 大 Body

| 场景 | 吞吐 | 带宽 | p50 | p95 |
|---|---:|---:|---:|---:|
| 直连 origin，1 MiB | 3,964 req/s | 3.96 GB/s | 3.41 ms | 5.46 ms |
| 显式代理，1 MiB | 2,391 req/s | 2.39 GB/s | 4.82 ms | 7.85 ms |

代理约为直连的 60%；该场景每个响应都走 `bodies` 行 + 正文文件。

### HTTPS / HTTP2（公网 example.com）

| 场景 | 吞吐 | p50 | p95 | 协议 |
|---|---:|---:|---:|---|
| HTTPS MITM HTTP/1.1 | 250 req/s | 69.1 ms | 130.8 ms | HTTP/1.1 |
| HTTPS MITM HTTP/2 | 265 req/s | 68.2 ms | 119.4 ms | HTTP/2（600/600 响应） |

公网 RTT 约 60–70 ms，绝对值主要受网络限制；HTTP/2 已成功协商并全部返回 h2。

### WebSocket

32 连接 × 200 条 echo 消息：

| 场景 | 消息吞吐 | p50 | p95 | 错误 |
|---|---:|---:|---:|---:|
| 直连 origin | 22,881 msg/s | 0.98 ms | 2.55 ms | 0 |
| Warden 显式代理 | 21,827 msg/s | 1.04 ms | 2.63 ms | 0 |

代理约为直连的 95%，WS 逐消息转发开销很小。

### DNS

| 场景 | QPS | p50 | p95 | 错误 |
|---|---:|---:|---:|---:|
| 缓存命中 `example.com` | 7,355 qps | 3.63 ms | 11.0 ms | 0 |
| 唯一子域名 `perf-<ts>.example.com` | 7,185 qps | 3.76 ms | 12.0 ms | 0 |

唯一域名仍会走上游；两者接近说明该环境下上游解析没有成为明显瓶颈。

## 审计/Body 落库验证

同轮压测后按路径统计：

| 路径 | 事务数 | `bodies` 行 | `inline_bodies` |
|---|---:|---:|---:|
| `/perf`（二进制 3 B） | 423,860 | 342,639 | 0 |
| `/perf.txt`（文本 3 B） | 171,294 | 0 | 171,294 |
| `/json`（JSON） | 305,037 | 33 | 305,004 |
| `/gzip`（gzip JSON） | 302,018 | 17 | 302,001 |
| `/large`（1 MiB） | 140 | 140 | 0 |

说明 inline 路径确实跳过了 `bodies` 行；少量 `bodies` 行来自边界/丢弃或捕获竞态。1 MiB 响应按设计全部走 `bodies` 行。

## 结论

- 小响应下，Warden 的瓶颈主要是审计/body 管道：直连 81k，代理 46k/41k；其中 body 捕获和 DB 写入占主要部分。
- 1 MiB 大 Body 代理约为直连的 60%，说明大 Body 的对象写入/审计仍有明显成本。
- HTTPS/HTTP2 功能正常，HTTP/2 已实际协商；该组绝对值受公网 RTT 限制。
- WebSocket 几乎无明显损耗（约 95%）。
- DNS 缓存/上游路径均约 7.2k–7.4k qps（当前 Python 客户端 + 主机负载下的结果）。

## 复现

```bash
# HTTP/1.1、Body、HTTPS/HTTP2
docker run --rm --network warden_warden_net \
  -v "$PWD/tests/perf/loadgen:/bench" -v /tmp/warden-ca.pem:/ca.pem:ro \
  -w /bench golang:1.27 go run main.go \
  -n 100000 -c 50 -rounds 3 -url http://static:80/perf

# HTTP/2
docker run --rm --network warden_warden_net \
  -v "$PWD/tests/perf/loadgen:/bench" -v /tmp/warden-ca.pem:/ca.pem:ro \
  -w /bench golang:1.27 go run main.go \
  -n 300 -c 20 -rounds 2 -url https://www.example.com/ \
  -proxy http://warden:8080 -ca /ca.pem -http2

# WebSocket + DNS + 协议冒烟
docker run --rm --network warden_warden_net \
  -v "$PWD/tests/perf:/perf" -w /perf warden-e2e-client:dev \
  python comprehensive.py
```

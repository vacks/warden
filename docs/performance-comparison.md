# Warden 与同类代理性能横向对比

> 结论先行：**不能把下表的绝对值直接当成胜负**。Warden 的数字包含 PostgreSQL 审计、Body 捕获、规则、DNS 和 UI/API；Fluxzy 官方 benchmark 默认只做 MITM + 转发，不落审计库；两者硬件、OS、并发数、响应大小、连接方式也不同。下表只用于判断量级和相对开销。

## Warden 本机实测（本轮）

| 场景 | 直连 | Warden | 保留比例 |
|---|---:|---:|---:|
| HTTP/1.1，3 B，显式代理 | 81.1k req/s | 45.8k req/s | 56% |
| HTTP/1.1，3 B，透明代理 | 81.1k req/s | 41.4k req/s | 51% |
| HTTP/1.1，文本 3 B（inline） | 81.1k req/s | 46.8k req/s | 58% |
| HTTP/1.1，JSON | 32.3k req/s | 28.8k req/s | 89% |
| HTTP/1.1，1 MiB | 3.96 GB/s | 2.39 GB/s | 60% |
| WebSocket echo | 22.9k msg/s | 21.8k msg/s | 95% |
| DNS 缓存命中 | — | 7.35k qps | — |
| HTTPS/HTTP2（公网） | — | 265 req/s | 受 RTT 限制 |

Warden 环境：macOS / OrbStack，主机负载约 8–13，50 并发，PostgreSQL 审计开启，Body 捕获开启。

## Fluxzy 官方公开数据

Fluxzy 官方 README 的参考数据：Ryzen 9 7950X3D / Linux / .NET 10 / loopback，56 并发 HTTPS，SOCKS5 + MITM：

| 场景 | 直连 Kestrel | Fluxzy | 保留比例 |
|---|---:|---:|---:|
| HTTP/1.1，空 Body | 272k req/s | 138k req/s | 51% |
| HTTP/1.1，8 KB Body | 155k req/s | 61k req/s | 39% |
| HTTP/2，空 Body | 270k req/s | 154k req/s | 57% |
| HTTP/2，8 KB Body | 75k req/s | 57k req/s | 76% |

Fluxzy 官方博客的另一组当前版本数据（Ryzen 7 9700X / Linux / 16 并发 / HTTP CONNECT）：

| 场景 | 无代理 | Fluxzy | mitmproxy | Squid |
|---|---:|---:|---:|---:|
| 明文，空 Body | 316,980 | 140,289 | 1,874 | 39,052 |
| TLS，空 Body | 325,503 | 87,164 | 1,711 | 107,325（仅隧道） |
| 明文，8 KiB | 236,988 | 75,964 | 1,747 | 24,893 |
| TLS，8 KiB | 143,663 | 37,867 | 1,555 | 75,137（仅隧道） |

Fluxzy 开启 `--serve-h2` 后，TLS 空 Body 约 167,770 req/s，8 KiB Body 约 75,267 req/s。

## 同机原生 arm64 实测

使用 `temp/fluxzy-console/fork/fluxzy/out/linux-arm64/fluxzy`（Fluxzy fork 1.39.52）在 `linux/arm64` 的 `rust:bookworm` 容器中直接运行，**与 Warden 同为 arm64 原生**，同一台 Mac、同一 Docker 网络、同一 origin 和 loadgen。Fluxzy 参数：

```bash
fluxzy start -l 0.0.0.0:44344 -k --max-upstream-connection 256
```

| 场景 | Warden | Fluxzy arm64 | 说明 |
|---|---:|---:|---|
| HTTP/1.1，3 B，20k × 3 | 43.4k req/s | **49.3k req/s** | 短跑 Fluxzy 约快 14% |
| HTTP/1.1，3 B，100k × 1 | **40.7k req/s** | 33.0k req/s | 长跑 Fluxzy 下降 |
| HTTP/1.1，3 B，100k × 2 | **稳定 40k+** | 中位 8.8k，`bad=51,708` | Fluxzy 后半段大量非 200，未定位 |
| HTTP/1.1，8 KiB | 26.6k req/s | 26.1k req/s | origin 为 Python，已接近其上限 |
| HTTP/1.1，1 MiB | 3.08 GB/s | **3.81 GB/s** | Fluxzy 大 Body 更快，接近直连 3.96 GB/s |
| HTTPS MITM HTTP/1.1 | 114 req/s | 73.5 req/s | 公网 RTT 主导 |
| HTTPS MITM HTTP/2 | 95 req/s | 79.4 req/s | 两者都确认 h2=300/300 |
| WebSocket echo | 21.8k msg/s | **23.4k msg/s** | 32 连接 × 200 条 |

关键观察：

- **短时小请求**：原生 Fluxzy 约 49k，Warden 约 43k（Warden 仍开着 PostgreSQL 审计和 Body 捕获），Fluxzy 略快。
- **长时小请求**：Fluxzy 在累计约 20 万请求后出现严重退化（`bad` 数万，吞吐跌到个位数千），Warden 在同负载下保持 40k 以上且 0 bad。该退化需要 Fluxzy 侧进一步定位；不能直接归因于代理引擎设计。
- **大 Body**：Fluxzy 3.81 GB/s，Warden 3.08 GB/s；Warden 的 `bodies` 行 + 内容寻址正文文件写入是主要成本。
- **WebSocket**：Fluxzy 23.4k vs Warden 21.8k msg/s，差距很小。
- 公网 HTTPS 的绝对值不可比较，RTT 约 60–70 ms。

## 如何解读

1. **绝对吞吐**：Fluxzy 的 87k–138k 明显高于 Warden 的 41k–46k。但 Fluxzy 跑在 8 核 Ryzen Linux 上，且不写 PostgreSQL 审计；Warden 跑在 macOS 容器和审计链路上。这个差距不能直接归因于代理引擎。
2. **相对开销**：只看“代理后 / 同轮直连”的比例，Warden 的空 Body 为 51%–56%，Fluxzy 为 51%（HTTP/1.1）/57%（HTTP/2），处于同一量级。Warden 的 8 KiB 级别大 Body 为 60%（1 MiB 场景），Fluxzy 的 8 KiB 为 39%–76%，测试尺寸和实现不同，不能直接对齐。
3. **功能范围**：Warden 每个请求还写事务/明细/审计、捕获 Body、维护规则与 UI；Fluxzy benchmark 默认不落盘。若把 Warden 的审计停掉，小响应可到约 58.6k req/s，仍受 macOS/容器和硬件限制。
4. **mitmproxy**：单实例 TLS 约 1.5k–1.9k req/s，8 实例 + HAProxy 约 8.7k req/s；Warden 的绝对数字高一个数量级，但同样是不同硬件/方法。
5. **Squid**：TLS 107k 只是 CONNECT 隧道，不解密、不检查内容，不能与 MITM 审计工具直接比较。
6. **Charles / Proxyman / Fiddler**：没有可复现的公开吞吐基准，且以 GUI/桌面调试为主，不适合与服务器审计网关做数字横比。

## 公平对比需要什么

要得到可下结论的横向数据，应在同一台 Linux 机器、同一 origin、同一并发/响应大小下运行：

- Fluxzy：`fluxzy start -k --max-upstream-connection 256`，关闭 dump/output；
- Warden：同一请求路径，分别测审计开启/关闭；
- 记录 CPU 核数、CPU 时间/请求、内存、p50/p95/p99、错误率；
- HTTP/1.1 与 HTTP/2 分开，TLS 与明文分开，空 Body 与 8 KiB/1 MiB 分开。

当前 Warden 的测试基础设施已支持这些维度（`tests/perf/loadgen` 的 `-http2/-ca`、`docs/performance-comprehensive.md`）。本次已用 Warden 目录内 `fluxzy-console` 的 arm64 原生 Fluxzy 做同机测试；但 Fluxzy 官方 87k–138k 是 x86 Linux 数据，要比较绝对上限仍应在原生 x86 Linux 上重跑，并单独定位 Fluxzy 长跑退化问题。

## 来源

- Fluxzy README benchmark：https://github.com/haga-rak/fluxzy.core/
- Fluxzy 官方对比博客：https://www.fluxzy.io/resources/blogs/performance-benchmark-fluxzy-mitmproxy-mitmdump-squid
- mitmproxy 性能讨论：https://github.com/mitmproxy/mitmproxy/issues/3018

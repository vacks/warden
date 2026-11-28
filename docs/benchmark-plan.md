# Warden 基准测试计划（草案）

状态：设计草案
目标：证明“经过 Warden”尽可能接近“直连”，并验证 1 万条规则、并发、DNS、存储写入的生产可用性。

---

## 1. 原则

- 所有性能数据以 **Linux amd64 生产环境** 为准；OrbStack/macOS 数据只用于功能验证。
- 每组测试必须有 **直连基线**，报告“绝对性能”和“相对直连的百分比”。
- 冷连接与热连接分开测；TLS 会话复用单独测。
- 规则数量、body 大小、并发数分别做阶梯，避免只报一个“好看”的数字。
- 记录硬件、内核、Docker 版本、PostgreSQL 参数。

---

## 2. 环境

| 项 | 要求 |
|---|---|
| CPU | 至少 8 核，记录型号 |
| 内存 | 16 GB+ |
| 网络 | 1 Gbps+，客户端/服务端同机或同局域网 |
| OS | Linux amd64/arm64（按 NAS 实际架构；开发环境 arm64） |
| 容器 | Docker Compose，生产镜像 |
| PostgreSQL | 18.6，独立容器，调优参数固定 |
| 压测机 | 独立容器/主机，避免与 Warden 抢 CPU |
| 部署拓扑 | 专用 Docker bridge/macvlan（地址可配置）；主机应用与容器两种客户端各测一组 |

---

## 3. 测试矩阵

### 3.1 基础转发

| 维度 | 取值 |
|---|---|
| 协议 | HTTP/1.1、HTTP/2 |
| 连接 | 冷连接（每次新建）、热连接（keep-alive/多路复用） |
| 请求体 | 0、1 KiB、100 KiB、1 MiB |
| 响应体 | 0、1 KiB、100 KiB、1 MiB、8 MiB、50 MiB |
| 并发 | 1、10、100、1,000、10,000 |
| 规则数 | 0、1,000、10,000 |
| 上游 | 本机静态服务、真实外网服务各一组 |

### 3.2 TLS

- 首次握手（证书签发 + 完整握手）；
- 会话复用（TLS 1.3 ticket）；
- ECDSA 叶证书 vs RSA 回退；
- 证书缓存命中率 0% / 50% / 99%；
- 客户端证书固定场景（开启 `auto_bypass_tls_failures` 后验证绕过不阻断其他流量）；
- 443 非 HTTP TLS 透传：ALPN 为 `dot`/自定义协议时，连接成功且只记元数据；
- 无 ALPN 的非 HTTP TLS：确认默认 MITM 后发现非 HTTP 能正确关闭并记录；
- CA Web 生成/上传/切换/下载流程。 

### 3.3 流式协议

- SSE：10 事件/秒、1,000 事件/秒；正文前缀预览；
- WebSocket：文本小消息 100/s、二进制高频 10,000/s；仅记录元数据，不保存帧内容；
- gRPC：unary、server streaming、bidi；仅记录元数据，不保存消息预览；
- 记录 added latency、CPU、内存、抓取字节。

### 3.4 DNS

- 缓存命中 QPS：1k、10k、50k、100k；
- 缓存未命中 + DoH 上游；
- DoT 上游；
- 上游故障切换；
- 策略匹配（1k、10k 条 DNS 策略）；
- 审计写入采样关闭/开启；
- 代理不健康时 fail-closed（SERVFAIL）与 fail-open（真实 IP）；
- 逃生：`--direct` 切换后新查询立即返回真实 IP；`--relay` 切换后 MITM 停止、L4 转发生效；缓存清理正确；
- 容器/主机两种客户端解析路径。

### 3.5 存储

- 元数据 COPY 写入：1k、5k、10k、20k RPS；
- body 写入：小文件、8 MiB 文件、去重命中；
- 保留任务：删除分区耗时；
- DB 故障注入：队列丢弃策略、恢复行为。

### 3.6 故障注入

- PostgreSQL 断连 30s；
- 上游 DNS 断连；
- 上游 HTTP 服务断连；
- 客户端大量半开连接；
- 大 body 并发（内存预算耗尽）；
- QUIC/h3 缓存提示（验证回退）。

### 3.7 部署模式与网络

- `on_demand_proxy` 与 `unified_egress` 切换：显式规则保留，默认动作正确切换；
- `unified_egress` 下所有域名返回 Warden 客户端侧 IP；
- 指定域名 `direct` 返回真实 IP（网关放行/未放行两种结果）；
- Warden 双网卡默认路由走 macvlan：容器内确认出网源 IP 是 macvlan IP；
- 容器能力检查：`CapEff` 仅 `NET_BIND_SERVICE`，无 `NET_ADMIN`/`NET_RAW`；
- Compose `gw_priority` 选择默认网关、`egress_ip` 绑定生效；启动自检失败时明确报错；
- 旧 Compose 的 fallback 路径（internal bridge / 可选 NET_ADMIN）单独验证；
- 非 HTTP TLS / 无 ALPN 在 `unified_egress` 下走 L4 转发，不断连接；
- 逃生 `--direct` 与 `--relay` 的行为差异；
- IPv6 关闭时 proxy 域名 AAAA 返回 NODATA；
- Warden 容器停止时，`unified_egress` 下客户端断网行为符合预期。

---

## 4. 工具

| 用途 | 工具 |
|---|---|
| HTTP/1.1 压测 | `oha`、`wrk2` |
| HTTP/2 压测 | `h2load`、`oha` |
| WebSocket | 自研 Rust 压测器（tokio-tungstenite） |
| gRPC | `ghz` |
| SSE | 自研 Rust 压测器 |
| DNS | `dnsperf` |
| TLS 握手 | `openssl s_time`、自研 |
| 系统指标 | Prometheus + node_exporter |
| CPU 分析 | `perf`、`cargo flamegraph` |
| 异步运行时 | `tokio-console` |
| 内存 | `heaptrack` / `samply` |

---

## 5. 指标

### 5.1 延迟

- p50 / p90 / p99 / p99.9；
- 首字节时间（TTFB）；
- 完整响应时间；
- 冷/热连接分开；
- 附加延迟 = 经过 Warden − 直连（同条件）。

### 5.2 吞吐

- RPS；
- 字节/秒；
- 并发连接数；
- TLS 握手/秒；
- DNS QPS；
- 规则匹配/秒。

### 5.3 资源

- CPU 使用率（总/每核）；
- RSS / 堆内存；
- 每连接内存；
- 每 1 Gbps 所需核心数；
- 磁盘 IOPS / 写入带宽；
- 网络软中断分布。

### 5.4 正确性

- 请求/响应字节一致性；
- header/trailer 保留；
- gRPC 状态码/trailers；
- WebSocket 帧顺序；
- SSE 事件完整性；
- 规则命中与最终动作一致。

---

## 6. 验收阈值（初稿，首轮实测后校准）

| 指标 | 目标 |
|---|---|
| 冷连接附加延迟 p99 | < 5 ms |
| 热连接附加延迟 p99 | < 2 ms |
| 大流量吞吐 | ≥ 直连的 80% |
| 10,000 条规则匹配 p99 | < 2 µs（不含 body） |
| 10,000 并发连接 | 稳定，无错误，RSS 可控 |
| 元数据写入 | 5,000 RPS 无队列丢弃 |
| DNS 缓存命中 | ≥ 50,000 QPS |
| 1 小时 soak | 无内存增长、无 FD 泄漏 |
| DB 断连 30s | 代理不中断，恢复后按策略补写/丢弃 |

---

## 7. 报告格式

每组测试输出：

```
scenario: h2 / warm / 100 KiB response / 100 concurrency / 10k rules
hardware: ...
direct:   p50=..., p99=..., throughput=...
warden:   p50=..., p99=..., throughput=...
added:    p50=..., p99=..., throughput ratio=...
cpu:      warden=...%, per-Gbps=...
memory:   RSS=..., per-conn=...
notes:    ...
```

结论必须区分“功能可用”和“性能达标”，不混淆。

---

## 8. 后续

- M1 后先跑基础转发与 TLS；
- M3 后跑规则阶梯；
- M4 后跑 body/流式/保留；
- M6 做完整矩阵与故障注入；
- 每次性能相关改动都在 CI 跑轻量回归，避免退化。

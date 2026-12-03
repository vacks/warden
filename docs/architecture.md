# Warden 架构设计

版本：v1.0（设计基线）
状态：已确认，待编码
最后更新：2026-11-05

---

## 1. 定位与设计原则

Warden 是一个单机部署的高性能上网行为审计与流量处置网关：

- 客户端把 DNS 指向 Warden，Warden 对指定域名返回自己的 VIP，从而把 HTTP(S) 流量引入；
- Warden 以 MITM 方式解密 TLS，审计并处置 HTTP/1.1、HTTP/2、WebSocket、gRPC；
- 内置 DNS 服务，支持通配符策略、选择性代理、上游 DoH/DoT；
- 规则引擎支持 1 万条以上规则的高效匹配；
- 数据异步落 PostgreSQL 与本地正文文件存储，热路径不访问数据库。

设计原则：

1. **热路径零阻塞**：代理转发路径不做同步 DB I/O、不做同步日志、不持有全局锁。
2. **控制面与数据面分离**：规则/DNS 策略以不可变快照存在内存，热更新原子替换。
3. **抓取与检查分离**：抓取可流式落盘；检查/改写才需要缓冲，且有独立上限。
4. **可解释优先**：规则执行顺序、命中原因、最终生效结果可预览、可审计。
5. **单机优先，不过度设计**：家庭单机场景，不引入 ClickHouse、MinIO、多实例、复杂 HA。

---

## 2. 部署拓扑

```
                    ┌──────────────────────────────────────┐
   客户端 ──DNS 53──▶│                                      │
   客户端 ──TCP 80──▶│            warden (单二进制)          │
   客户端 ──TCP 443─▶│  proxy + dns + api + 后台任务         │
   客户端 ──SOCKS5──▶│                                      │
   客户端 ──HTTP代理▶│                                      │
                    └───────┬───────────────┬──────────────┘
                            │ COPY 批量      │ 正文文件
                            ▼               ▼
                     ┌────────────┐   ┌──────────────┐
                     │ PostgreSQL │   │ 本地卷        │
                     │   18.6     │   │ body files   │
                     └────────────┘   └──────────────┘
                            ▲
                     ┌──────┴───────┐
                     │ web (nginx)  │◀── 浏览器
                     │ Vue 3 SPA    │
                     └──────────────┘
```

容器：

| 容器 | 职责 |
|---|---|
| `warden` | 代理、DNS、管理 API、后台任务（单进程多任务） |
| `postgres` | PostgreSQL 18.6，独立容器与数据卷 |
| `web` | nginx + 构建后的 Vue SPA，反向代理 `/api` 到 warden |

目标环境：**绿联 NAS（UGREEN，amd64/arm64 多架构镜像）**；方案同样适用于其他 Docker/Linux 单机；审计主机应用与 Docker 容器的出站 HTTP(S) 流量。

网络与端口：

- 专用 Docker bridge 网络；Warden 的 bridge IP 可配置（示例 `172.30.0.2`，不是固定要求）；
- 被审计的容器加入该网络，`dns` 指向 `<warden_bridge_ip>`；
- NAS 主机应用把系统 DNS 指向 `<warden_bridge_ip>`；
- Warden 在自己配置的 IP 上监听 53/80/443，**不占用 NAS 主机 IP 的 443**，避免与管理界面/反向代理冲突；
- 管理 API 通过 `web` 容器或映射端口访问，只绑定内网；
- 容器内 CA 需要单独挂载；主机应用安装到 NAS 系统信任库；
- 单机单实例；不做多副本与 HA。

### 2.1 两种可切换部署模式

两种模式都保留，通过配置/UI 切换；切换只改变默认行为，不删除显式规则。

| 模式 | 适用 | DNS 默认 | 流量路径 | 逃生 |
|---|---|---|---|---|
| `on_demand_proxy`（默认） | 网关不封锁客户端 IP | `direct` | 未代理域名直连；proxy 组走 Warden | `--direct` / `--relay` |
| `unified_egress` | 网关只允许 Warden 出网 | `proxy` | 所有被审计流量经 Warden；Warden 决定 MITM/L4 转发 | `--relay`（`--direct` 需网关放行） |

```toml
[deployment]
mode = "on_demand_proxy"                  # or "unified_egress"
proxy_answer_ip = "<client-facing-ip>"    # DNS 对 proxy 域名返回的地址
egress_ip = "<macvlan-egress-ip>"         # 可选：上游 socket 绑定源地址
```

- `on_demand_proxy`：保留“默认 direct + 显式 proxy 组”的原有行为。
- `unified_egress`：DNS 默认 `proxy`；仍支持按域名/组配置 `direct` 返回真实 IP（需网关放行该域名）。
- 两种模式共用同一套规则、CA、存储、UI；不维护两套代码。
- 网络地址（bridge/macvlan/网关/应答 IP/出口 IP）全部配置化，文档中的地址只是示例。
- Docker Compose 用 `gw_priority` 选择 macvlan 为默认网关；Warden 用 `egress_ip` 绑定上游源地址；**不需要 `NET_ADMIN`**。

---

## 3. 进程模型

单个 Rust 二进制 `warden`，子命令：

```
warden all        # 容器默认：proxy + dns + api
warden proxy      # 仅数据面
warden dns        # 仅 DNS
warden api        # 仅管理 API
warden migrate    # 数据库迁移
```

`warden all` 在一个进程内运行多个 tokio 任务，共享：

- `ArcSwap<RuleSet>`：编译后的规则快照
- `ArcSwap<DnsPolicySet>`：DNS 策略快照
- `ArcSwap<AppConfig>`：可热更新配置
- 事件队列、body 存储句柄、DB 连接池
- 证书缓存、DNS 缓存、上游连接池

好处：规则/DNS 策略热更新进程内即时生效，内存占用最低。保留子命令是为了将来拆分进程/容器，不需要重构。

运行时隔离（避免管理后台/大 body 查看拖慢代理）：

- `proxy` 使用独立 tokio runtime/线程池；
- `dns` 使用独立 runtime；
- `api` 使用独立的小 runtime，并限制并发与导出任务；
- 批量写库/body 写盘使用独立后台 runtime/线程；
- 通过有界 channel 与 `ArcSwap` 共享状态，避免锁竞争；
- 每个子系统有 supervisor，任务异常退出可重启，不影响其他子系统；
- 提供 `warden panic --direct` CLI 与 UI 逃生按钮。

### 3.1 Workspace 拆分（高内聚低耦合）

```
crates/
  warden-core        # 共享类型、配置、错误、ID
  warden-tls         # CA、证书缓存、ClientHello 预读、上游 TLS
  warden-proxy       # 监听器、h1/h2/ws/grpc、转发、连接池
  warden-dns         # DNS 服务、策略、上游 DoH/DoT、缓存
  warden-rules       # 规则模型、编译器、索引、动作
  warden-store       # PG、body 存储、批量写入、保留任务
  warden-api         # axum、认证、实时流、CA API
  warden-telemetry   # 指标、日志、追踪
  warden-bin         # CLI/组合入口
web/                 # Vue 3 SPA
deploy/              # Docker Compose、镜像
docs/                # 设计文档
```

依赖方向：`warden-bin` → 各业务 crate → `warden-core`；业务 crate 之间通过 trait/消息解耦，避免循环依赖。

---

## 4. 入站与 DNS 重定向

### 4.1 监听端口

| 端口 | 协议 | 用途 |
|---|---|---|
| 53 | UDP/TCP | DNS 服务 |
| 80 | TCP | HTTP 明文审计/转发 |
| 443 | TCP | HTTPS MITM |
| 1080 | TCP | SOCKS5（v1 支持 CONNECT；UDP ASSOCIATE 后续） |
| 8080 | TCP | HTTP 代理（CONNECT + 普通请求） |
| 8443 | TCP | 管理 API（仅内网）与受认证的 `/metrics` |

v1 **不监听 UDP 443**，不做 HTTP/3。

### 4.2 重定向方式

客户端把 DNS 指向 Warden。Warden DNS 的默认动作由部署模式决定：

- `on_demand_proxy`：默认 `direct`，只有 proxy 组返回 Warden VIP；未代理域名直连。
- `unified_egress`：默认 `proxy`，所有被审计域名返回 Warden 的客户端侧 IP；客户端只能经 Warden 出网。
- 两种模式都支持显式 `direct` 策略，让指定域名返回真实 IP；`unified_egress` 下该域名需要网关放行。
- 不使用 TPROXY，不依赖原始目的地址。
- 目标主机通过 TLS SNI 或 HTTP Host 还原。
- 真实源站 IP 由 Warden 的“源站解析器”（上游 DoH/DoT）解析。

### 4.2.1 NAS 内部部署（网络地址全部可配置）

- 被审计对象：NAS 主机应用 + Docker 容器。
- Warden 使用专用 Docker bridge 网络，bridge IP 由配置项决定（示例 `172.30.0.2`，不是固定要求）。
- `unified_egress` 可再挂一个 macvlan 网络，出口 IP 由配置项决定；网关只放行这个出口 IP。
- 客户端侧 DNS 返回 `proxy_answer_ip`（通常是 bridge IP，不是 macvlan IP）。
- 容器通过 compose `dns: [<warden_bridge_ip>]` 指向 Warden；主机应用改系统 DNS。
- Warden 在 `<warden_bridge_ip>:443` 上 MITM，NAS 主机 IP 的 443 保持给管理界面/反向代理。
- 容器 CA 通过挂载证书 + `SSL_CERT_FILE` 或 `update-ca-certificates` 注入。
- 主机应用把 CA 安装到 NAS 系统信任库。
- 只有以后要审计局域网其他设备时，才需要把 Warden 暴露到 LAN IP/macvlan IP。
- 逃生开关：`--direct`（on_demand_proxy 生效）或 `--relay`（两种模式都生效，Warden 保持出口，仅转发不解密）。
- 所有网络地址通过配置项设置，不写死；后续开放给其他设备/用户时可以调整。

### 4.3 为什么必须选择性代理

DNS 只决定 IP，不区分端口。若把 `example.com` 解析到 Warden VIP，客户端连接 `example.com:22` 也会打到 Warden，而 Warden 只监听 80/443，非 Web 协议会直接断。

因此两种模式的处理不同：

- `on_demand_proxy`：默认 `direct`，只有显式 proxy 组返回 Warden VIP；非 Web 协议默认直连，不受影响。
- `unified_egress`：默认 `proxy`，所有域名走 Warden；Warden 不是通用 NAT 网关，非 80/443 协议必须在网关上给客户端 IP 放行例外，或让应用走 HTTP CONNECT 8080。SOCKS5 1080 只处理 TLS/HTTP，不能承载 SSH、SMTP 等非 TLS 非 HTTP 明文 TCP。
- 两种模式都支持按域名/组配置 `direct` 返回真实 IP；`unified_egress` 下该域名需要网关放行。
- 不支持用 DNS 查询历史猜测目标端口来中继任意协议。

### 4.4 非 HTTP TLS 与协议识别

- 先读首包：不是 TLS ClientHello → 关闭并记录（DNS 方式无法还原目标，除非有独立 LAN IP + 原始目的地址能力）；
- ALPN 为 `h2` / `http/1.1` / 空 → MITM；
- ALPN 为其他协议 → 默认**透传**，只审计连接元数据；可按规则改为拦截；
- 无 ALPN 的 TLS：`on_demand_proxy` 默认尝试 MITM（非 HTTP 则关闭并记录）；`unified_egress` 默认 L4 转发（避免误断未知协议），可配置为 MITM；
- **统一出口模式下，透传 = Warden 用 macvlan 出口做 L4 转发**，客户端仍然连 Warden；不是客户端直连；
- 透传可审计：客户端、SNI、ALPN、目标 IP/端口、TLS 版本、字节数、时长、连接结果；
- 透传不能审计：HTTP 请求行、请求/响应头、body；
- 记录 SNI 与 HTTP Host 不一致的情况（domain fronting），供规则和审计使用；
- 设置握手超时、header 大小上限、慢连接限制。

### 4.5 已知入口边界

- 目标是 NAS 单机的主机应用与容器，不是整个局域网的网关；
- IP 直连、非 DNS 流量不会被拦截；
- 容器/应用自带 DoH/DoT 会绕过 Warden DNS（需在容器/应用配置中禁用）；
- 非 80/443 端口不在代理范围；
- 这些边界在 UI 和文档中明确提示。

---

## 5. TLS MITM

### 5.1 CA 体系与 Web 管理

- 根 CA + 中间 CA，由 Warden 生成或上传；
- 私钥静态加密（XChaCha20-Poly1305，主密钥来自 `WARDEN_CA__MASTER_KEY` 环境变量或受保护的 `ca.master_key_file`，默认 `/var/lib/warden/master.key`）；
- **Web 界面必须支持**：
  - 生成自定义 CA（RSA/ECDSA、密钥长度、有效期、Subject）；
  - 上传已有 CA 证书 + 私钥（校验证书与私钥匹配后加密保存）；
  - 列出 CA、切换当前生效 CA；
  - **下载当前生效 CA 证书**（PEM/DER；私钥永不下载）；
  - 可选下载证书链；
- 上传用于签发的 CA 必须同时提供证书和私钥（PEM）；只上传证书可保存为信任锚/下载，但不能激活为签发 CA；
- 没有生效 CA 时，MITM 不可用；proxy 域名默认透传（可配为阻断），UI 提示先生成/上传 CA；
- 切换生效 CA 后清空叶证书缓存；旧连接不受影响，新连接使用新 CA；
- 根证书下载页/API 仅管理员可访问；客户端安装后再加入 proxy 组；
- CA 私钥与主密钥所在目录必须纳入你的定期备份（丢失后所有客户端需要重新安装证书）。

### 5.2 动态证书

- 按 SNI 动态签发叶证书；
- 默认 ECDSA P-256；根据 ClientHello 的 `signature_algorithms` 对老客户端回退 RSA；
- 证书缓存：分片 LRU（默认 1 万条，可调；10 万条按每条约 2–5KB 估算会占 200–500MB，家庭 NAS 不建议）；
- 热点域名可预热；
- 支持 SAN、通配符证书策略；
- 证书缓存按 SNI 归一化（大小写、punycode），IDN 统一转 punycode。

### 5.3 TLS 参数

- TLS 1.2 / 1.3；
- ALPN：对客户端提供 `h2, http/1.1`；对上游按实际协商；
- 会话复用：TLS 1.3 ticket + server session cache；
- 不做 OCSP Stapling、不强制 CT（本地 CA 场景）。

### 5.4 ClientHello 预读

在握手前读取并解析 ClientHello（TCP 聚包，上限 64 KiB）：

- 提取 SNI、ALPN、ECH 扩展、JA3/JA4 素材；
- 决定：MITM / 透传 / 阻断；
- **ALPN 策略**：`h2`/`http/1.1`/空 → MITM；其他 ALPN → 默认透传并审计连接元数据，可按规则拦截；无 ALPN 默认尝试 MITM，发现非 HTTP 后关闭并记录（可配置为默认透传）；
- **非 TLS 首包**：直接关闭并记录；
- **透传**：连接真实源站，重放已缓冲的 ClientHello，然后双向转发（Linux 用 splice，其他平台大 buffer 拷贝）；
- **证书固定 / CA 不受信任**：客户端 TLS 握手失败时，默认不会自动绕过，而是记录失败；开启 `proxy.auto_bypass_tls_failures` 后，把该客户端 IP + SNI 加入 10 分钟绕过缓存，后续连接走 L4 转发（仍由 Warden 出口）；首次连接仍可能失败一次，这是协议决定的；
- **ECH**：对 proxy 域名，DNS 的 HTTPS RR 不返回 ECH 配置，避免客户端启用；若仍检测到 ECH，按策略透传或关闭。

### 5.5 上游 TLS

- 默认浏览器同等校验：Mozilla 根证书 + 主机名 + EKU + 有效期；
- 不提供按域名/组关闭校验的开关；
- 支持按域名上传 `upstream_client` 证书作为上游 mTLS 身份；
- 上游使用标准 rustls 配置，不伪造浏览器 TLS 指纹。

---

## 6. 协议处理

### 6.1 HTTP/1.1

- hyper 1.x；
- 支持 chunked、trailers、100-continue、Upgrade；
- 支持代理绝对 URI 形式与透明 origin-form；
- 支持 CONNECT（HTTP 代理入站）；
- 请求/响应头顺序尽量保留；改写时遵循 HTTP 语义。

### 6.2 HTTP/2

- 下游：hyper h2，单连接多路复用；
- 上游：按 `(origin, alpn)` 维护连接池，默认共享 h2 连接并多路复用；
- 当前按 `(origin, alpn)` 共享 h2 连接并多路复用，不提供 per-client 隔离；
- WebSocket / 长流使用独立连接或专用流，避免阻塞普通请求；
- 不支持 RFC 8441 extended CONNECT（WebSocket over h2）；WebSocket 仅走 HTTP/1.1 Upgrade。

### 6.3 WebSocket

- 握手阶段按普通 HTTP 审计（URL、Origin、Cookie、子协议）；
- 升级后只做双向字节转发，并写入 `streams` 元数据（主机、路径、状态、字节、时长、关闭原因），`mode` 固定为 `metadata`；
- 不保存 WebSocket 帧内容，不提供 tunnel/preview/full 模式，也不做帧级解析、改写或丢弃；
- 规则可在握手阶段阻断；升级后的消息体不做内容审计；
- HTTP/2 WebSocket（RFC 8441）：当前不支持；WebSocket 仅通过 HTTP/1.1 Upgrade 建立。

### 6.4 gRPC

- HTTP/2 上运行；路径即 `/:package.Service/Method`；
- 记录 metadata、trailers（`grpc-status` / `grpc-message`）、消息数、大小、耗时；
- trailers 落库（`streams.trailers` / `streams.grpc_status`），用于查看 RPC 结果；
- 不保存逐条消息或首条消息预览；`stream_messages` 表当前未使用；
- 不做 gRPC 消息体改写，也不提供 protobuf 解码或 gRPC-Web 特殊处理。

### 6.5 SSE

- 识别 `text/event-stream` 并按流式转发；
- 统计事件数量、字节和耗时；正文前缀按流式捕获上限保存用于预览；
- 不逐事件写库，不做事件级匹配、阻断或改写。

### 6.6 HTTP/3 / QUIC

v1 不实现。理由与保障：

- 主流站点 h3 普及率高，但浏览器在 QUIC 失败时会自动回退 TCP h2/h1；
- Warden 控制 DNS 与 HTTP 响应，可主动抑制 h3 广告：
  - proxy 域名的 HTTPS/SVCB/AAAA 查询返回 NODATA，抑制 h3/ECH 与 IPv6 发现；
  - 经 Warden 转发的响应统一剥离 `Alt-Svc`；
- direct 域名由客户端直连，不经过 Warden，也不受这些响应处理影响；
- 未来通过 `quic` feature、UDP 监听占位、Alt-Svc/HTTPS RR 改写钩子接入，不需要重构。

残余风险：客户端缓存的 h3 提示可能导致一次失败尝试；DNS TTL 30–60s + Alt-Svc 剥离可快速收敛。可选后续加一个极简 UDP 443 拒绝器，让缓存客户端立即回退；v1 可不做。

---

## 7. DNS 子系统

### 7.1 双解析上下文

| 上下文 | 用途 | 数据来源 |
|---|---|---|
| 客户端解析器 | 面向客户端，按策略返回 Warden VIP / 真实 IP / 阻断 / 重定向 | DNS 策略 + 上游缓存 |
| 源站解析器 | 代理出站专用，永远解析真实 IP | 上游 DoH/DoT，不经过客户端策略 |

两套缓存隔离，避免策略污染和“解析到自己”的环路。

### 7.2 策略模型

动作：

| 动作 | 行为 |
|---|---|
| `proxy` | A/AAAA 返回 Warden VIP；HTTPS RR 仅 `h2,http/1.1`，无 h3/ECH；TTL 30s |
| `direct` | 真实解析，透传 h3/ECH |
| `block` | NXDOMAIN / 0.0.0.0 / :: / REFUSED（可配） |
| `redirect` | 固定 A/AAAA/CNAME |
| `forward(group)` | 指定上游组解析 |

匹配条件：域名模式、客户端 CIDR、qtype、时间、共享对象组；最长后缀优先 + 显式优先级。

默认策略随部署模式：

- `on_demand_proxy`：`direct`；只有显式 proxy 组才返回 Warden VIP。
- `unified_egress`：`proxy`；所有被审计域名返回 Warden 客户端侧 IP。
- 两种模式都保留 `direct` / `proxy` / `block` / `redirect` / `forward`；`unified_egress` 下 `direct` 需要网关放行该域名。
- 显式规则优先于默认动作，切换模式不会删除显式规则。

### 7.3 通配符与高级语法

```
example.com              精确
*.example.com            子域名（不含 apex）
**.example.com           apex + 所有子域名
*                        全部
re:^ads\d+\.example\.com$ 线性正则
group:广告域名组          引用共享对象组
```

动作可带参数：`redirect:1.2.3.4`、`block:nxdomain`。

对于 `proxy` 域名，仅合成 A/AAAA/HTTPS；MX/TXT/SRV 等仍转发上游真实解析，尽量减少对邮件等服务的破坏。

### 7.4 上游

- DoH（RFC 8484）：HTTP/2 POST `application/dns-message`，连接池 + 多路复用；
- DoT（RFC 7858）：TLS 连接池 + 会话复用；
- 可选普通 UDP 53 最后回退；
- 上游组：优先级、健康检查、主备/最快响应/对冲请求、熔断；
- 上游 socket 绑定 `egress_ip`，确保走 macvlan 出口；
- 引导解析：DoH/DoT 端点用 IP 或独立普通 DNS 引导，避免自环；
- 缓存：TTL 感知、负缓存、serve-stale、single-flight 合并并发回源；
- 默认不发送 ECS。

### 7.5 失败策略

- 默认 **fail-closed**：代理不健康时，proxy 域名返回 SERVFAIL；direct 域名不受影响；
- 可切换 fail-open：proxy 域名返回真实 IP，保业务但漏审计；
- **逃生开关**：
  - `--direct`：DNS 默认切 `direct`，清理 proxy 答案缓存；仅在 `on_demand_proxy` 且网关未封锁客户端 IP 时能恢复上网；
  - `--relay`：Warden 停止 MITM，proxy 域名全部 L4 转发；两种模式都有效（只要 Warden 还活着）；
  - UI 按钮 + CLI + 文件标志；API 不可用时也能触发；
- 健康信号：代理监听器存活、上游连通性、队列饱和度、最近错误率；
- Warden 自身域名、CA 下载地址、上游 DoH/DoT 端点内置 direct，禁止自代理。

### 7.6 性能

- 目标：缓存命中 5–10 万 QPS/实例（按硬件实测）；
- `SO_REUSEPORT` 多 worker；UDP 批量收发（recvmmsg/sendmmsg）；
- 零分配热路径；wire-format 缓存；proxy 应答预编码；
- 策略快照 `ArcSwap`，查询路径零锁、零 DB；
- 审计日志异步批量写并采样。

### 7.7 审计与安全

- `dns_queries` 分区表：时间、客户端、qname、qtype、动作、应答、上游、延迟、缓存命中、策略 ID；
- 默认保留 7 天；
- 限制递归客户端 CIDR，防开放解析器/放大攻击；限速；禁用 ANY；控制响应大小；
- 边界：客户端自带 DoH/DoT 会绕过；IP 直连不经过 DNS；DNSSEC 校验客户端会拒绝合成应答。

---

## 8. 规则引擎

### 8.1 模型

- 规则 = 匹配表达式 + 动作列表 + 优先级 + 阶段 + `stop` 标志；
- 对象组 = 域名组 / IP 地址组，规则共享；域名支持分级通配符，IP 支持单地址与 CIDR。
- 规则快照编译为不可变结构，放 `ArcSwap`，请求路径只做一次原子 load。

### 8.2 阶段

| 阶段 | 可用字段 |
|---|---|
| `connect` | SNI、目标 IP/端口、客户端 IP、TLS 版本、ALPN、JA3 |
| `request` | method、host、path、query、headers、body |
| `response` | status、headers、body |
| `stream` | SSE 事件、WS 消息、gRPC 消息 |

### 8.3 索引与候选集

- 域名：反向标签 Trie（精确 + 后缀 + 通配）；
- IP/CIDR：Radix Trie；
- 路径/URL：前缀段 Trie + 预编译多模式正则集合；
- 方法/状态码/头等廉价谓词在候选集上执行；
- 对象组在编译期展开进索引，运行时不遍历组成员；
- Header 规则合并编译：相同 header 的匹配器合并为多模式自动机，一次扫描后映射回规则；正文不支持内容匹配，只支持替换动作；
- **无索引键的全局规则**数量受限（默认 100 条）并在 UI 告警，避免每请求全扫。

目标：1 万条规则下，候选集通常个位数，匹配 p99 < 2µs（不含 body）。

### 8.4 执行语义

默认“分阶段有序管道 + 终态提前停止”：

- 每阶段内按优先级升序执行；
- `terminal` 动作（阻断/重定向/替换响应）执行后停止；
- 非终态动作（加头、打标、抓包、限速）继续叠加；
- 每条规则可设 `stop: false` 强制继续；
- 全局可切换“纯首条命中”模式。

冲突处理：同一 header 后执行覆盖前者；UI 提供 dry-run，显示最终请求/响应与命中规则。

### 8.5 动作

- `allow` / `block`（403、自定义响应、RST）/ `redirect`
- `passthrough`：连接阶段跳过 MITM；`on_demand_proxy` 客户端可直连，`unified_egress` 由 Warden 做 L4 转发；只审计连接元数据
- `mitm`：强制 MITM
- 请求/响应头增删改
- 请求/响应 body 替换（文本、正则、JSON Path）
- 限速、延迟
- 打标签、强制抓取 body
- 关闭连接
- 仅记录

### 8.6 正则

- 默认 Rust `regex`：线性时间，抗 ReDoS；
- 高级模式：`fancy-regex` + 回溯步数上限（默认 1e6）+ 单次匹配超时；
- 不引入 PCRE2；
- 编译期限制 pattern 长度、重复次数、捕获组数量。

### 8.7 Body 改写

- 规则不支持按正文内容匹配，只支持整体替换与正则/字面替换；
- 仅处理可判定为 UTF-8 的文本 body；
- 解压 gzip/deflate/br，受 `rewrite_max_bytes`、decoded 上限与压缩比限制；
- 二进制与流式正文不做缓冲改写。

### 8.8 规则统计

当前不聚合规则命中次数或最近命中时间；命中规则只记录在事务的 `rule_ids` 中。

---

## 9. 数据面性能

### 9.1 运行时与监听

- tokio multi-thread，worker 数默认等于 CPU 核数；
- 每个 worker 独立 `SO_REUSEPORT` listener；
- 端口 <1024 通过 `NET_BIND_SERVICE` 解决；不申请 `NET_ADMIN`/`NET_RAW`；
- 上游 socket 绑定 `egress_ip`；默认路由由 Compose `gw_priority` 选择 macvlan；
- 启动自检：`egress_ip` 必须是本机地址，实际出网源 IP 与配置一致。

### 9.2 热路径

- 全程 `bytes::Bytes`，避免不必要拷贝；
- 不逐请求 `serde_json`；headers 按需解析；
- 不做同步日志；`tracing` 异步/采样；
- 上游连接池；h2 多路复用；DNS 缓存；
- 透传路径 Linux 用 `splice`，其他平台大 buffer 拷贝。

### 9.3 抓取与缓冲

- **抓取**：流式 tee 到本地正文文件，64 KiB 缓冲，不整条进内存；
- **检查/改写**：需要连续内存，受独立上限与全局预算约束；
- 全局 body 缓冲预算默认 256 MiB，信号量控制；
- 预算按实际需要预留；未知长度按增量预留，设置排队/超时上限，避免死等；
- Body 写入使用独立有界队列/后台线程；队列或缓冲预算耗尽时写入本地 audit WAL，不反压转发；
- 预算耗尽只影响检查/改写，继续转发与流式抓取，并记录降级指标；
- WAL 不可用或已满时才丢弃并计入 `warden_audit_spool_dropped_total`。

### 9.4 事件队列与背压

```
热路径 → 有界队列 → 批量器 → PG
              └→ 队列满 / DB 故障 → segment WAL → 重放 → PG
                                      └→ WAL 满 → 丢弃并告警
```

- 队列有界；绝不反压到代理转发；
- DB 故障时继续转发，记录进入本地 segment WAL；DB 恢复后按段重放并删除段文件；
- 默认 WAL 容量 1 GiB、64 MiB 分段、500 ms fsync，可按 NAS 磁盘调整；
- 队列深度、WAL 字节数、重放数、丢弃数、降级状态暴露为指标。

### 9.5 过载保护

- 全局代理连接信号量（默认 4096）；
- 全局 body 缓冲预算、捕获队列与 WAL 容量上限；
- 队列/预算耗尽时降级为元数据或写入 WAL，不反压转发；
- 当前没有每客户端速率限制或主动健康检查。

---

## 10. 存储

### 10.1 元数据

- PostgreSQL 18.6，原生 RANGE 分区（按天，必要时按小时）；
- `uuidv7()` 主键，时间有序；
- 分区表按 `(ts,id)` 主键；UI 详情链接必须携带 `ts`；同时为 `id` 建索引，避免按 id 查详情扫全部分区；
- 窄表 `transactions` + 独立 `transaction_details`（headers/trailers/timings），避免宽行 TOAST；
- 批量 `COPY` 写入，每批 1000–5000 行；
- `synchronous_commit` 默认 on，可配置 off；
- 索引控制：BRIN(ts) + `(host, ts)` + `(client_ip, ts)`，避免过多索引拖慢写入；
- 查询使用 keyset 游标分页，禁用 OFFSET。

### 10.2 Body

- 本地卷 + 内容寻址：`sha256` 前两级目录分片；
- 临时文件写入后原子 rename；
- 文本/JSON 用 zstd 压缩；已压缩格式原样存；
- PG 只存正文文件 key、大小、哈希、类型、编码；小文本（≤ 8 KiB）走 inline，其余预览不落库；
- 捕获和落库阶段不解压、不额外克隆未压缩 body；打开事务详情时按 `inspect_max_bytes` 解码到 `preview_bytes`，并计算 `decoded_size`；
- `binary_capture_max_bytes` 可为已知非文本类型设置阈值：超过后按 `binary_prefix_bytes` 只存文件头（0 表示只存元数据），`binary_full_capture_types` 中的 MIME 仍完整捕获；未知类型和流式协议不套用该策略；
- 相同内容去重；GC 删除无引用正文文件；
- 超限 body 存元数据 + 原始正文文件（按 `capture_max_bytes` 截断）+ SHA-256；预览在查看时生成。

### 10.3 默认上限

| 参数 | 默认值 | 说明 |
|---|---|---|
| `capture_max_body_bytes` | 8 MiB | 单方向原始 wire bytes |
| `binary_capture_max_bytes` | 0（关闭） | 二进制正文阈值；超过后按前缀/元数据策略处理 |
| `binary_prefix_bytes` | 4 KiB | 超限后保留的文件头；0 表示只存元数据 |
| `binary_full_capture_types` | 空 | 始终完整捕获的 MIME（支持前缀通配） |
| `inspect_max_body_bytes` | 2 MiB | 解码后文本，规则检查上限 |
| `rewrite_max_body_bytes` | 2 MiB | 改写上限 |
| `preview_bytes` | 64 KiB | 超限 body 预览 |
| `stream_capture_max_bytes` | 8 MiB | SSE/WS/gRPC 整条流累计 |
| `stream_preview_bytes` | 256 KiB | 流式预览 |
| `max_decoded_bytes` | 16 MiB | 解压炸弹保护 |
| `max_compression_ratio` | 100:1 | 解压炸弹保护 |
| `body_buffer_budget` | 256 MiB | 全局缓冲预算 |
| `body_daily_quota` | 20 GiB | 每日 body 存储配额 |
| Body 保留 | 7 天 | 到期删 body，元数据保留 |
| 元数据保留 | 30 天 | |
| DNS 日志保留 | 7 天 | |

规则可按 host/组覆盖上限，例如对某个 API 设 `capture=64 MiB, inspect=8 MiB`。

### 10.4 保留策略

- 元数据：按时间 `DROP`/`DETACH` 分区，O(1)；
- Body：独立分区/目录，按时间、大小、类型、host 组清理；
- 策略引擎：内置 cron + PG advisory lock；
- 容量护栏：磁盘水位 85% 停止 body 抓取，90% 降级采样并告警；
- 归档可选：分区导出 Parquet 后删除。

### 10.5 耐久性

- 默认开启本地 segment WAL（proxy 的 capture 与 body 各一个），DB 故障或内存队列满时落盘；
- 每条记录带 magic、payload 版本、长度、CRC32 和递增序号；只重放已封口段，处理成功后删除段文件并立即释放容量计数；
- 重放使用幂等写入（`ON CONFLICT DO NOTHING`），按 8 MiB 批次读取，损坏段隔离为 `*.corrupt` 后继续后续段；
- 容量上限后丢弃新记录并告警；`audit_spool_bytes` gauge 显示当前占用；进程重启会截断活动段的不完整尾部；
- 关闭时先停止接收新事件、等待 writer 队列清空，再关闭 WAL；DB 故障期间 Body 以 `Rows` 落盘并暂停孤儿正文文件清理；
- DNS/管理审计目前不经过该 WAL，仍依赖数据库可用性；长连接/长流在结束前没有周期 checkpoint。

### 10.6 数据目录规划（供你自行备份）

不内置备份功能；所有需要备份的数据放在独立目录，便于你用 NAS 自带工具定期备份：

```
/volume1/docker/warden/
  config/        warden.toml、规则/策略导出
  data/          master.key（CA 主密钥，路径可配置）、运行时数据
  postgres/      PostgreSQL 数据目录（含加密的 CA 私钥）
  bodies/        内容寻址正文文件（7 天，由部署者自行备份）
  audit-wal/     代理审计 WAL（瞬态，正常会自动清空；不要单独恢复到旧数据库）
  logs/          日志（可选）
  exports/       手动导出（可选）
```

- `config/` 与主密钥必须备份；CA 私钥在 `postgres/` 中加密保存，主密钥默认在数据目录的 `master.key`（权限 600），两者缺一不可；
- 主密钥路径由 `ca.master_key_file` 配置，也可用 `WARDEN_CA__MASTER_KEY`（64 位 hex）注入；迁移部署时不要只备份数据库；
- `bodies/` 体积大、7 天滚动，可按需备份；
- `postgres/` 建议停库或用 PG 自带方式备份；
- 目录路径通过 compose volume 映射，避免散落在容器内部。

---

## 11. 管理 API 与前端

### 11.1 API

- axum；`/api/v1/*` REST；
- Argon2id 密码哈希 + 数据库会话（HttpOnly + SameSite=Strict Cookie，SHA-256 存储 token）；
- 默认账号 `admin/admin`，不强制首次改密；登录失败按客户端 IP + 用户名锁定、全量审计；`/metrics` 需登录；
- 每个部署实例单管理员；`users` 表保留角色字段作为可选扩展，不做多用户 UI；
- API 绑定地址由配置决定；当前没有内置 IP allowlist，依赖容器端口绑定、防火墙和反向代理限制来源；
- CA：`GET /api/v1/ca`、`POST /api/v1/ca/generate`、`POST /api/v1/ca/upload`、`POST /api/v1/ca/{id}/activate`、`GET /api/v1/ca/active/download`（仅证书，不含私钥）；
  - 这些接口受会话认证保护并写入管理审计；部署时不要把 `8443` 暴露到不可信网络。
- 运维：`POST /api/v1/system/escape`（`mode=direct|relay`，对应两种逃生方式）；
- 代理端口：无内置认证或来源白名单；默认不映射到主机，仅容器网络可达，必须通过网络/防火墙限制来源；
- 流量/连接/流/DNS 查询使用 keyset 游标分页，不使用 OFFSET；新增 `/api/v1/live` WebSocket 实时推送与 `/api/v1/live/recent` 最近摘要回填。`all` 模式下代理与 API 共享进程内 LiveHub；`api`/`proxy` 分离部署时不跨进程推送。

### 11.2 前端

- Vue 3 + TypeScript + Vite + Vue Router（自定义轻量状态与 i18n）；
- Tailwind；明亮/暗黑主题，跟随系统并可手动切换；
- UI 方向：清爽的蓝/青绿管理面板，参考 Zoraxy；白色卡片 + 渐变状态横幅；不用土黄色/赛博霓虹；桌面与手机 H5 共用响应式布局，手机使用抽屉导航；详见 `docs/ui-design.md`；
- 自绘 SVG 统计图表；
- 服务端筛选 + keyset 游标分页表格；实时流量页使用 WebSocket + 最近 5000 条虚拟滚动窗口，详情抽屉含请求/响应与耗时瀑布图；
- 中英双语（自建 i18n）。

页面：仪表盘、实时流量、流量审计、连接/事务详情、Body 查看、规则管理、对象组、DNS 策略、CA 管理、保留策略、系统设置、审计日志。

CA 管理页：生成（RSA/ECDSA、有效期、Subject）、上传（证书 + 私钥）、切换生效、下载当前生效证书（PEM/DER）；私钥永不显示或下载。

系统设置页：部署模式、代理应答 IP、`egress_ip`、捕获/预览/每日配额保存在数据库并可 Web 编辑（重启生效）；监听地址仍由配置文件/环境变量决定；`--direct`/`--relay` 逃生开关。会话有效期与 Secure Cookie 仍由配置/数据库维护，但不在 Web UI 中展示。

---

## 12. 安全

- 根 CA 私钥静态加密，永不通过 API 明文导出；
- CA 上传校验证书与私钥匹配；生成的 CA 私钥只进不出；
- 管理 API 仅内网，强认证 + 限速 + 审计；
- 规则编译限制（正则长度、回溯步数、body 大小）；
- 改写 header 时过滤 CR/LF，防响应拆分；
- h1↔h2 转换拒绝 CL/TE 歧义，防请求走私；
- SOCKS5/HTTP 代理默认只在容器网络监听，不映射到主机；当前没有内置认证或来源白名单，必须用网络/防火墙避免变成开放代理；
- DNS 限制递归客户端 CIDR，防开放解析器；
- 抓取数据可能含敏感信息：7 天保留、访问控制；正文文件不做应用层静态加密，依赖数据目录权限与磁盘/卷加密；
- 所有管理操作写审计日志；
- 运行镜像默认非 root；Compose 部署以 root 运行（`user: "0:0"`，保留 `DAC_OVERRIDE`）以便写入绑定数据目录，只读根文件系统、`cap_drop: ALL` + `NET_BIND_SERVICE` + `DAC_OVERRIDE`；不需要 `NET_ADMIN`/`NET_RAW`；
- `no-new-privileges`、tmpfs、pids/mem 限制。

---

## 13. 部署与开发

### 13.1 生产

- Docker Compose：`warden`、`postgres`、`web`；
- `warden` 需要 `NET_BIND_SERVICE`（绑定 53/80/443）与 `DAC_OVERRIDE`（写绑定数据目录）；`cap_drop: ALL`，不申请 `NET_ADMIN`/`NET_RAW`；
- 默认路由由 Compose `gw_priority` 选择 macvlan；`egress_ip` 绑定上游源地址；
- PostgreSQL 使用独立数据目录（`./data/postgres`）；按内存调 `shared_buffers`、`wal_compression=zstd`；
- 健康检查、restart policy；
- 多阶段构建，运行镜像 debian-slim；镜像默认 `USER 10001`，Compose 以 root 覆盖；
- buildx 支持 amd64/arm64。

### 13.1.1 NAS 部署（绿联示例）

- UGREEN UGOS 的 Docker/Compose 部署；镜像同时提供 amd64/arm64。
- 网络地址全部配置化：bridge 子网/IP、macvlan 父网卡/IP/网关、客户端侧应答 IP、出口 IP，不写死。
- `on_demand_proxy`：一个 bridge/LAN 网络即可；客户端 DNS 指向 Warden，默认 direct。
- `unified_egress`：
  - Warden 双网卡：bridge 面向 NAS 主机/容器，macvlan 面向网关出网；
  - **默认路由必须走 macvlan**，否则出网会 NAT 成 NAS IP 被网关拒绝；
  - 用 Compose `gw_priority`（2.33.1+）把 macvlan 设为默认网关；**不需要 `NET_ADMIN`**；
  - Warden 配置 `egress_ip`，上游 socket 绑定该源地址；启动时自检实际出网源 IP，不一致则告警/拒绝启动；
  - 若 UGOS Compose < 2.33.1：优先把 bridge 设为 `internal: true`，让 macvlan 成为唯一默认网关；仍不行才启用可选的 `NET_ADMIN` 初始化（默认关闭，文档标注风险）；
  - 网关只放行 macvlan 出口 IP；NAS 主机/容器 IP 禁止出网；
  - 客户端侧 DNS 返回 `proxy_answer_ip`（通常是 bridge IP，不是 macvlan IP）；
  - Warden 自身 DNS 不能指向自己；用公共 DNS 或 DoH/DoT bootstrap IP；
  - 非 80/443 协议（NTP/SMTP/SSH/系统更新等）由网关给 NAS IP 放行例外；这些域名必须在 DNS 中配成 `direct` 返回真实 IP，否则 DNS 仍返回 Warden IP，客户端会连到 Warden 的错误端口；网关只放行所需端口，80/443 保持封锁；同一域名同时有 Web/非 Web 需求时，优先让应用走 HTTP CONNECT 8080；SOCKS5 1080 只处理 TLS/HTTP，不能承载 SSH/SMTP 等非 TLS 非 HTTP 明文 TCP；Docker 拉镜像建议配置 Docker daemon 走 Warden 的 HTTP 代理 8080；
  - Warden 是唯一出口；容器重启期间/NAS 断网已接受，无备用。
- IPv6：NAS 已关闭；Warden 默认 IPv4，proxy 域名的 AAAA 返回 NODATA；若未来启用 IPv6，必须同时封锁 NAS IPv6 出网，否则会绕过。
- 容器非 root、只读根文件系统、`cap_drop: ALL` + `NET_BIND_SERVICE`、`no-new-privileges`；不申请 `NET_ADMIN`/`NET_RAW`；若 UGOS 限制 capability，记录风险并给出最小化替代方案。
- 端口 53 若与 NAS 自带 DNS 冲突：使用独立 IP、调整 NAS DNS 或关闭冲突服务。
- 修改主机系统 DNS 前，先把 NAS 管理/更新域名加入 direct，避免影响系统服务。
- CA 通过 Web 生成/上传，下载当前生效 CA 安装到主机和容器。
- 逃生：`warden panic --direct`（on_demand_proxy）/ `--relay`（两种模式）；UI 按钮。
- 数据目录按 10.6 规划，挂载到 NAS 独立目录，便于定期备份。

### 13.2 开发

- OrbStack 容器内编译，主机不安装 Rust/Node；
- `dev-rust` 容器挂载源码与 target 缓存，`cargo watch`；
- `dev-web` 容器跑 Vite HMR；
- 开发 compose profile + 生产 compose profile；
- DNS 引导测试用“客户端容器 + 自定义 DNS + 信任开发 CA”，避开 macOS 主机 443 冲突；
- 性能基准必须在 Linux 主机/CI 上跑，OrbStack 数据不代表生产。

---

## 14. 性能目标与验收

“接近直连”拆开定义：

| 指标 | 目标（待实测校准） |
|---|---|
| 冷连接附加延迟 p99 | < 5 ms（同区域） |
| 热连接附加延迟 p99 | < 1–2 ms |
| 大流量吞吐 | ≥ 直连的 80–90%（同机对比） |
| 1 万条规则匹配 p99 | < 2 µs（不含 body） |
| 并发连接 | ≥ 10,000（按内存校准） |
| 元数据写入 | 5,000–20,000 RPS（单机 PG） |
| 内存 | 稳定，无随流量线性增长的泄漏 |

测试矩阵：直连 vs 经过 Warden；h1/h2；WS/gRPC/SSE；冷/热连接；0/1k/10k 规则；小/中/大 body；并发阶梯；故障注入（DB 断、上游断、DNS 上游断）。

---

## 15. 已知边界

1. 目标是 NAS 单机的主机应用与 Docker 容器，不是通用 NAT 网关。
2. 两种模式：`on_demand_proxy` 默认 direct；`unified_egress` 默认 proxy。`unified_egress` 下未代理/未放行的域名无法上网。
3. `unified_egress` 下 Warden 是唯一出口；Warden 挂了 NAS 断网；无备用（已接受）。
4. Warden v1 只处理 80/443，以及通过 8080/1080 显式接入的 TLS/HTTP 流量；NTP/SMTP/SSH 等非 Web 协议需网关给 NAS IP 放行例外。
5. 容器/应用自带 DoH/DoT 会绕过 Warden DNS，需要在容器/应用配置中禁用。
6. 443 非 HTTP TLS 默认 L4 转发（`unified_egress` 仍经 Warden 出口），只能审计连接元数据，不能看 headers/body。
7. 无 ALPN 的 TLS 在 `unified_egress` 默认 L4 转发，避免误断未知协议；可配置 MITM。
8. 不保存原始 pcap，只保存 HTTP 事务/headers/body。
9. h3 暂不实现；缓存的 Alt-Svc/HTTPS RR 可能导致一次失败尝试。
10. 证书固定/CA 不受信任首次可能失败一次；默认不会自动绕过，开启 `auto_bypass_tls_failures` 后才在 10 分钟内走 L4 转发。
11. ECH 通过 DNS 抑制；已有缓存可能短暂生效。
12. 容器 CA 需要单独挂载；未挂载的容器无法解密。
13. IPv6：NAS 已关闭；Warden 默认 IPv4，proxy 域名 AAAA 返回 NODATA；未来启用必须同时封锁 NAS IPv6。
14. SOCKS5 v1 只支持 TCP CONNECT；UDP ASSOCIATE 后续。
15. HTTP/2 WebSocket 下游可支持（hyper 1.x server API）；上游默认 h1 Upgrade，M0 验证接线。
16. 每个部署实例单管理员；不做多租户/RBAC；其他人员自行部署独立实例。
17. v1 不做 body 全文检索/自动网站分类；支持按 host/path/header/规则过滤和逐条查看 body。
18. 默认容器权限为 `NET_BIND_SERVICE`，不申请 `NET_ADMIN`/`NET_RAW`；若 Compose 版本不支持 `gw_priority`，需要部署时选择 fallback（`internal` bridge 或可选的 `NET_ADMIN` 初始化，默认关闭）。
19. M1 管理 API 尚未认证；CA 生成/上传/激活属于高权限操作，升级到 M5 前只应在可信内网运行。
20. M1 只采集连接与 HTTP 事务（方法、URL、状态、headers、字节数、耗时）；Body 内容、WS/gRPC 流式消息分别从 M4 开始采集。
21. M1 上游 DNS 使用容器系统解析器；M2 接入专用源站解析器/DoH/DoT。M1 上游 TLS 使用 Mozilla webpki 根证书，暂不提供按域名关闭校验的 UI。
22. M1 只启动 443 MITM 与 80 明文 HTTP 监听；HTTP 代理/SOCKS5 入站尚未启用。
23. M1 对非 HTTP TLS、无生效 CA、ECH 或非 HTTP ALPN 走 L4 转发，仅记录连接元数据；不产生 HTTP 事务。
24. M1 CA 上传支持 PKCS#8（ECDSA/RSA）与 PKCS#1 RSA 私钥；SEC1 格式的 EC 私钥需先转换为 PKCS#8。

---

## 15.1 M2–M6 实现扩展

- **入站**：443 TLS MITM（DNS/hosts/显式代理引导）、80 明文 HTTP、8080 HTTP 代理（CONNECT 后 MITM/透传，可隧道任意 TCP）、1080 SOCKS5（仅 TLS MITM/转发或 HTTP 审计）。HTTP 代理与 SOCKS5 默认只监听容器网络，Compose 不映射主机端口。
- **认证**：单管理员 Argon2id；登录创建随机 256-bit 会话 token，SHA-256 存入 `refresh_tokens`，浏览器使用 HttpOnly + SameSite=Strict Cookie；所有 `/api/v1/*`（除登录/登出）经过认证中间件；管理变更写入 `audit_log`。
- **域名证书**：`host_certificates` 表按 `(host, usage)` 唯一，`client_facing` 覆盖 MITM 叶证书，`upstream_client` 作为上游 mTLS 客户端证书；私钥同样 XChaCha20-Poly1305 加密。
- **规则 v2**：按阶段建立 host 精确/通配符索引；组合域名、host:port、path、完整 URL、query、method、request/response headers、content-type、status、client CIDR、scheme、port、HTTP version、域名组/IP 组；支持 equals/contains/prefix/suffix/regex/wildcard；UI 按需添加条件，动作与条件分区；候选 bucket 按 priority 合并，不对全量规则 clone/sort；规则版本未变时跳过重编译。
- **DNS**：UDP/TCP 监听、通配符/CIDR/qtype 策略、DoH/DoT/UDP/TCP 上游、缓存、审计；上游配置写入 `settings.dns`，DNS 服务每 5 秒检查并原子切换 resolver/清空缓存；策略 exact/wildcard/global 索引。
- **Body**：请求/响应 tee 到有界内存，完成后由单 writer 做 SHA-256 内容寻址落盘并写 `bodies`；预览、截断、日配额（`omitted`/`skip_reason`）；保留 worker 删除数据库行与正文文件。
- **流**：WebSocket 101 使用独立的 HTTP/1.1 上游客户端完成升级，双向计数转发并写 `streams`（metadata 模式，不保存帧内容）；gRPC/SSE 通过流式 body 直接转发。
- **管理 API/UI**：概览、流量详情、连接、流、规则/对象组、DNS 查询/策略、CA/域名证书、保留、审计、设置、Escape、Egress 自检；响应统一 `no-store` 与安全头。
- **保留**：配置默认值可由 `settings.retention` 覆盖，worker 每 30 秒检查是否到期，清理元数据/Body/DNS/审计/流。

## 16. 里程碑

| 阶段 | 内容 |
|---|---|
| M0 | workspace、Docker Compose、CI、配置/日志/指标骨架；HTTP/2 WebSocket、非 HTTP TLS 识别、`gw_priority`/`egress_ip` 做技术验证 |
| M1 | TLS MITM + HTTP/1.1/2 转发 + 连接/事务采集 + PG 写入；CA 生成/上传/下载 |
| M2 | DNS 服务（策略、通配符、DoH/DoT、缓存、审计、`--direct`/`--relay` 逃生） |
| M3 | 规则引擎（索引、多模式匹配、动作、对象组、热更新） |
| M4 | Body 存储、流式审计（WS/gRPC/SSE）、保留策略、数据目录 |
| M5 | 管理 API + Vue UI（规则、DNS、CA、流量、保留、逃生按钮） |
| M6 | 绿联 NAS 部署、压测、调优、安全加固、故障注入 |
| 后续 | HTTP/3、SOCKS5 UDP、浏览器指纹增强、spool |

---

## 17. 编码前检查清单

- [x] 部署形态与端口：NAS 单机、bridge/macvlan、地址全部可配置、主机+容器
- [x] 两种部署模式可切换：`on_demand_proxy` / `unified_egress`
- [x] DNS 默认随模式、指定域名 direct、fail-closed、`--direct`/`--relay` 逃生
- [x] 443 非 HTTP TLS 默认 L4 转发 + 元数据审计
- [x] CA Web 生成/上传/切换/下载当前生效证书
- [x] 存储方案与保留策略、数据目录规划
- [x] Body/流式审计默认值与上限
- [x] 规则执行语义、多模式匹配、正则策略
- [x] workspace crate 拆分与依赖方向
- [x] TLS 校验、证书固定、指纹范围
- [x] 最小权限：`cap_drop: ALL` + `NET_BIND_SERVICE`；无 `NET_ADMIN`；`egress_ip` + Compose `gw_priority`
- [x] 管理账号策略（每个部署实例单管理员；schema 保留角色字段）
- [ ] 你明确发出“开始编码”

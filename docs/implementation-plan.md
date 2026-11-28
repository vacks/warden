# Warden 实施计划

状态：M0–M6 已完成并通过容器内真实流量验证
更新：2026-11-06

---

## 阶段划分

| 阶段 | 目标 | 主要交付 |
|---|---|---|
| M0 ✅ | 工程骨架与可运行壳 | Rust workspace、二进制启动、配置/日志/指标、PostgreSQL 迁移、Compose、Vue UI 壳、CI、容器构建验证 |
| M1 ✅ | TLS MITM 与 HTTP 转发 | CA/证书缓存、ClientHello 预读、TLS MITM、HTTP/1.1/2 转发、上游连接池、连接/事务采集落库 |
| M2 ✅ | DNS 服务 | UDP/TCP DNS、策略、通配符、DoH/DoT、缓存、fail-closed、`--direct`/`--relay` 逃生、DNS 审计 |
| M3 ✅ | 规则引擎 | DSL 编译、域名/CIDR/路径索引、Header 多模式匹配、动作、对象组、热更新 |
| M4 ✅ | 存储与流式审计 | 本地内容寻址 body、WS/gRPC/SSE 审计、保留策略、分区管理、配额与水位 |
| M5 ✅ | 管理 UI | 规则/DNS/CA/流量/保留/设置页面、实时刷新、认证、明暗主题、中英双语 |
| M6 ✅ | NAS 部署与加固 | UGOS 部署、双模式、`gw_priority`/`egress_ip`、macvlan、安全加固、故障排查 |

---

## M0 验收标准

- [x] Rust workspace 与 9 个 crate 边界
- [x] `warden` 二进制支持 `all/proxy/dns/api/migrate/panic`
- [x] 配置加载：TOML + `WARDEN_*` 环境变量
- [x] 日志初始化（text/json）
- [x] Prometheus 指标与 `/metrics`
- [x] `/healthz`、`/readyz`、`/api/v1/system/info`
- [x] PostgreSQL 18.6 初始迁移
- [x] `docker-compose.yml`：warden/postgres/web
- [x] `docker-compose.dev.yml`：Rust/Node 开发容器
- [x] 最小权限：`cap_drop: ALL` + `NET_BIND_SERVICE`，无 `NET_ADMIN`
- [x] Vue 3 UI 壳：概览、明暗主题、中英切换、精致设计系统
- [x] CI：fmt/clippy/test/build + Web build + 镜像构建
- [x] 容器内 `cargo check` / `cargo clippy -D warnings` / `npm run build` 通过
- [x] API 容器连接 PostgreSQL 18.6，迁移与 `/healthz`、`/readyz` 通过
- [x] `docker compose` 全栈镜像构建与健康检查通过
- [x] UI 明暗主题、中英切换、桌面/移动布局已视觉验证

---

## M1 验收标准

### CA 与证书

- [x] 生成 CA：ECDSA P-256、RSA-2048、RSA-4096；Subject、有效期可配置
- [x] 首张 CA 自动激活；切换生效 CA 原子更新并清空叶证书缓存
- [x] 列出 CA、激活 CA；只有带私钥的 CA 允许激活
- [x] 下载当前生效 CA：PEM/DER；可选包含证书链；私钥永不返回
- [x] CA 私钥 XChaCha20-Poly1305 加密入库；主密钥来自文件或 `WARDEN_CA__MASTER_KEY`
- [x] 上传 CA：校验 CA 属性、有效期、证书与私钥匹配；支持 PKCS#8 与 PKCS#1 RSA
- [x] 上传仅证书（信任锚）可保存，但不能激活为签发 CA

### TLS / ClientHello

- [x] 读取并解析 ClientHello：SNI、ALPN、支持版本、签名算法、ECH；非 TLS/超限/超时关闭并审计
- [x] SNI 归一化：大小写、尾点、IDN → punycode
- [x] TLS 1.2 / 1.3；对客户端提供 `h2,http/1.1`
- [x] 动态叶证书：默认 ECDSA P-256；仅支持 RSA 的客户端回退 RSA-2048
- [x] 叶证书缓存（容量可配、30 天 TTL），CA 切换后清空
- [x] 非 HTTP ALPN、ECH、无生效 CA、`unified_egress` 无 ALPN → L4 转发
- [x] MITM 握手失败可配置加入客户端 IP + SNI 绕过缓存（10 分钟，默认关闭），后续转 L4
- [x] 透传/转发使用 `egress_ip` 绑定源地址；上游 TLS 校验 Mozilla 根证书

### HTTP 转发

- [x] 443 MITM：HTTP/1.1 与 HTTP/2 下游
- [x] 上游连接池：hyper-rustls，h1/h2 ALPN、连接复用
- [x] 80 明文 HTTP 审计转发
- [x] 请求/响应 body 流式转发，不缓冲完整内容
- [x] 过滤 hop-by-hop headers；保留 trailers 帧
- [x] 记录 SNI 与 `Host` 不一致（domain fronting）
- [x] 上游失败/超时返回 502/504，并记录 error

### 采集与落库

- [x] `connections`：客户端、SNI、TLS 版本、ALPN、字节数、时长、关闭原因
- [x] `transactions`：host/path/query、方法、版本、状态、req/resp 字节、TTFB、总耗时
- [x] `transaction_details`：请求/响应 headers、TLS 信息、timings
- [x] 事务与连接使用同一 connection id
- [x] 有界 mpsc + 后台批量写入；DB 故障不阻塞转发，丢弃批次并告警
- [x] 日分区自动创建 + 每 6 小时维护未来 2 天
- [x] 采集关闭时 flush（最多 3 秒）

### API / 部署 / 验证

- [x] `GET /api/v1/ca`、`POST /api/v1/ca/generate`、`POST /api/v1/ca/upload`、`POST /api/v1/ca/{id}/activate`、`GET /api/v1/ca/active/download`
- [x] `/api/v1/system/info` 返回 `ca_active`
- [x] Compose 暴露 443/80；主密钥持久化在 `warden_data`
- [x] Rust 单元测试（ClientHello、规范化、ECDSA/RSA CA、叶证书）通过
- [x] 容器内真实流量验证：h2 MITM、h1 MITM、明文 HTTP、RSA CA、CA 上传、非 HTTP ALPN 转发、无 CA 自动转发、运行中激活 CA
- [x] 连接/事务/详情落库与连接 ID join 验证
- [x] `cargo fmt`、`cargo clippy -D warnings`、`cargo test --workspace`、release 镜像构建通过

### M1 已知限制（已由后续里程碑解决）

- 管理 API 认证、限速、审计 → M5 已接入。
- Body 存储、WS/gRPC/SSE 审计 → M4 已接入。
- DNS 与源站专用解析器 → M2 已接入。
- HTTP 代理 / SOCKS5 入站 → 已启用（8080/1080）。
- 规则引擎 → M3 已接入。
- UI 演示数据 → M5 已接入真实 API。

---

## M2 DNS 服务

- [x] UDP/TCP 监听，hickory-resolver
- [x] 双解析上下文：`on_demand_proxy` 默认 direct，`unified_egress` 默认 proxy
- [x] 通配符域名、client CIDR、qtype 匹配
- [x] 动作：proxy/direct/block/redirect/forward
- [x] DoH/DoT/UDP/TCP 上游解析
- [x] 本地缓存（容量/TTL 可配）
- [x] fail-closed，代理域名 AAAA NODATA
- [x] 逃生 override（direct/relay）
- [x] DNS 查询审计落库 + UI
- [x] 策略热更新（5 秒）
- [x] UI 上游 DNS 增删改（system/UDP/TCP/DoH/DoT），运行时热切换
- [x] 策略 UI 改为域名文本/ CIDR / qtype 选择，不使用 JSON
- [x] DNS policy exact/wildcard/global 索引 + 候选优先级合并

## M3 规则引擎

- [x] connect/request/response/stream 阶段
- [x] host 精确/通配符索引，域名组、IP 组
- [x] 方法、路径、Header、scheme、端口、状态码匹配
- [x] allow/block/reset/redirect/rewrite/relay
- [x] 请求/响应 Header 改写
- [x] 优先级、stop、热更新
- [x] 规则与对象组 CRUD API + UI
- [x] 事务记录 `action` 与 `rule_ids`
- [x] UI 匹配条件/动作分区，按需添加条件行
- [x] 域名/主机端口/路径/完整 URL/查询参数/方法/请求头/响应头/状态码/内容类型/CIDR/协议/端口/对象组
- [x] equals/contains/prefix/suffix/regex/wildcard、状态码 4xx/区间
- [x] Header 改写使用键值行，对象组下拉引用
- [x] 保存前服务端完整校验，空 match 拒绝
- [x] host 精确/通配符索引、无每请求全量 clone/sort；10k host 规则测试
- [x] 客户端网段/IP 组前缀树索引，避免逐请求线性扫描 CIDR
- [x] 规则版本未变时跳过重编译
- [x] stream 阶段规则在 WS/SSE/gRPC 建立时执行

## M4 Body / 流式存储 / 保留

- [x] 请求/响应 Body tee 捕获，8 MiB 上限与截断标记
- [x] 内容寻址正文文件存储（SHA-256，分片目录）
- [x] `bodies` 元数据、预览、下载 API
- [x] 日配额（20 GiB）与 `omitted/skip_reason`
- [x] 元数据/Body/DNS/审计保留策略，Web 可调
- [x] 后台清理并删除正文文件
- [x] WebSocket 101 升级透传 + `streams` 元数据（字节数/时长/关闭原因）
- [x] gRPC/SSE 流式转发
- [x] 连接/事务/详情/流/审计分区与清理

## M5 认证 / 管理 API / UI

- [x] Argon2id 单管理员，初始 `admin/admin`
- [x] HttpOnly + SameSite=Strict Cookie 会话，30 天
- [x] 登录失败锁定、改密、登出、会话撤销
- [x] 全部管理 API 认证 + 审计日志
- [x] 系统设置安全响应头、无 CORS 通配
- [x] 概览、流量/详情/Body、连接、WebSocket/gRPC 流、规则/对象组、DNS、证书/域名证书、保留、审计、设置页面
- [x] 明暗主题、中英双语、H5 适配、自动刷新
- [x] Escape 切换、密码修改、Egress 绑定自检

## M6 部署与加固

- [x] NAS 部署文档（bridge + macvlan、gw_priority、egress_ip）
- [x] 8080 HTTP 代理（CONNECT/MITM）与 1080 SOCKS5
- [x] 多架构镜像构建能力（amd64/arm64 Dockerfile）
- [x] 安全响应头、登录限速、审计
- [x] 配置模板、README、部署与运维文档
- [x] fmt/clippy/test、Web 构建、镜像构建
- [x] 真实流量回归：透明 443/80、HTTP 代理、SOCKS5、WebSocket、Body、规则、DNS、CA、域名证书

### 后续版本

- HTTP/3/QUIC MITM（h3 暂缓）
- 单管理员之外的可选 RBAC（当前明确非目标）
- 外部对象存储归档（当前非目标）

---

## 开发方式

所有编译、测试、前端构建均在容器内完成，主机不安装 Rust/Node：

```bash
# Rust 检查
docker compose -f docker-compose.yml -f docker-compose.dev.yml --profile dev run --rm dev-rust cargo check --workspace

# Rust 测试
docker compose -f docker-compose.yml -f docker-compose.dev.yml --profile dev run --rm dev-rust cargo test --workspace

# 前端开发
docker compose -f docker-compose.yml -f docker-compose.dev.yml --profile dev up dev-web

# 完整栈
docker compose up --build
```

---

## 代码约定

- Rust edition 2024；`cargo fmt` + `clippy -D warnings`。
- 业务 crate 依赖方向：`warden-bin` → 业务 crate → `warden-core`。
- 热路径禁止同步 DB I/O、同步日志、全局锁。
- 所有网络地址、证书路径、数据目录使用配置项；示例只使用占位符。
- 不提交密钥、CA 私钥、真实域名/IP。
- UI 方向：精致、克制、有高级感；避免霓虹/赛博/密集网格；明暗两套设计变量。

---

## 当前文件（M1）

```
Cargo.toml
rust-toolchain.toml
config/warden.toml
config/warden.example.toml
docker-compose.yml
docker-compose.dev.yml
deploy/Dockerfile
deploy/Dockerfile.web
deploy/nginx.conf
crates/warden-core
crates/warden-telemetry
crates/warden-store
crates/warden-tls         # CA、证书加密/缓存、ClientHello、MITM TLS
crates/warden-proxy       # 监听、MITM/转发/透传、采集队列与落库
crates/warden-dns
crates/warden-rules
crates/warden-api
crates/warden-bin
web/
docs/architecture.md
docs/implementation-plan.md
.github/workflows/ci.yml
```

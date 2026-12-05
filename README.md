# Warden

高性能上网行为审计与流量处置网关（MITM Proxy + DNS + Rule Engine）。

> **状态：1.0.0，M0–M6 已完成并通过容器内真实流量验证。**
> 管理 API 已启用 Cookie 会话认证，UI 已接入真实数据。目标环境为绿联 NAS 等单机 Docker 部署，也可直接运行在 Linux 主机。

## 功能

- **HTTPS MITM**：443 TLS 拦截（DNS 引导），HTTP/1.1、HTTP/2；动态叶证书（ECDSA P-256，RSA 客户端自动回退）
- **明文 HTTP**：80 明文 HTTP 审计
- **显式代理**：HTTP 代理 8080（CONNECT/MITM，可隧道任意 TCP 端口）、SOCKS5 1080（TLS/HTTP 流量）
- **WebSocket / SSE / gRPC**：透传与流式转发；记录流元数据（主机、路径、状态、字节、消息数、grpc-status、请求/响应 trailers）；gRPC 阻断返回 trailers-only
- **DNS**：UDP/TCP、通配符策略、direct/proxy/block/redirect、上游 DoH/DoT、缓存、审计；上游 DNS 可在 UI 增删改，运行时热切换；支持并行竞速/轮询/顺序故障转移、客户端 CIDR ACL、QPS 限速、负缓存、single-flight、fail-open
- **规则引擎**：UI 按需添加匹配条件（域名/主机端口/路径/完整 URL/查询参数/方法/请求头/响应头/状态码/内容类型/CIDR/协议/端口/对象组），文本操作符 equals/contains/prefix/suffix/regex/wildcard；动作与条件分区编辑，支持 Header 改写、请求/响应正文整体替换、正则替换与 mock 响应；host 索引 + 规则版本未变跳过重编译，10k host 规则不按请求全量扫描
- **证书**：Web 生成/上传/激活/下载/删除 CA（私钥永不可下载）；按域名上传证书，支持客户端 Pinning 证书（向客户端出示）与上游 mTLS 客户端证书
- **审计**：连接、事务、Header/TLS/timings、请求/响应 trailers、gRPC 状态、内容寻址 Body 存储、DNS 查询、管理审计；代理上游解析也使用 Warden DNS
- **实时流量**：WebSocket 推送请求生命周期（已接收/请求上游/接收响应/完成），支持暂停/恢复、清空当前列表、HOST/路径/客户端 IP/状态码/方法/动作筛选；最近 5000 条窗口，虚拟滚动；详情含请求/响应/时间线
- **Body**：gzip/deflate/br 解压预览、decoded size、检查/改写上限、压缩比限制；本地正文文件原子写与共享引用安全保留
- **保留策略**：元数据 30 天、Body/流 7 天、DNS 7 天、管理审计 90 天，Web 可调；后台清理并删除无引用的正文文件
- **系统设置**：部署模式、代理应答 IP、出口 IP、捕获上限、每日配额等保存在数据库并可在 Web 修改（重启生效）
- **分页**：流量、连接、流、DNS 查询统一使用 keyset 游标翻页，支持浏览任意规模历史数据，不使用 OFFSET
- **认证**：单管理员 `admin/admin`，Argon2id、HttpOnly + SameSite=Strict 会话、登录失败锁定、改密后会话失效
- **UI**：Vue 3 + Tailwind，明亮/暗黑，中英双语，完整 H5 适配；游标分页、toast 通知、流详情、文件上传证书、可 Web 编辑的系统设置
- **部署**：标准 bridge Compose；统一出口模式提供 macvlan overlay 模板与固定出口 IP 示例

## 非目标

- HTTP/3 / QUIC MITM（DNS/Alt-Svc 抑制，后续里程碑）
- TPROXY 真透明代理
- SOCKS5 UDP ASSOCIATE（仅 TCP CONNECT）
- 多实例 / HA / 分布式存储
- ClickHouse / 外部对象存储（MinIO、S3、云对象存储）
- 原始 pcap 抓包（只保存 HTTP 事务、headers、body 与流元数据）
- 内置备份/恢复（数据目录由你自行备份）
- 多用户/RBAC（每个部署实例单管理员）

## 技术栈

| 层 | 选型 |
|---|---|
| 语言 | Rust stable（`rust-toolchain.toml` 锁定 1.99.1） |
| 运行时 | tokio |
| HTTP | hyper 1.x、h2 |
| TLS | rustls 0.23 + ring |
| 证书 | rcgen（叶证书、域名证书校验） |
| API | axum |
| 数据库 | PostgreSQL 18.6（原生分区、`uuidv7()`） |
| 前端 | Vue 3 + TypeScript + Vite + Tailwind |
| 部署 | Docker Compose（warden / postgres / web） |
| 开发 | OrbStack / Docker 容器内编译，主机零工具链 |

## 快速开始

```bash
docker compose up -d
```

`docker-compose.yml` 直接使用 GHCR 上的 `ghcr.io/vacks/warden:latest` 与 `ghcr.io/vacks/warden-web:latest`，不需要 `.env`。Warden 应用设置都在 `config/warden.toml`（数据库地址、DNS 监听、可信代理等）；首次启动时如果该文件不存在或为空，容器会自动从镜像内默认配置生成。Compose 只保留端口、绑定目录和 PostgreSQL 容器参数。数据库和 Warden 数据分别保存在 `./data/postgres` 和 `./data/warden`。镜像默认以 root 运行（Dockerfile `USER 0`），使用 Docker 默认能力，避免绑定目录的属主/权限问题。

- UI：<http://localhost:3000>（初始账号 `admin` / `admin`，登录后可在设置中改密）
- API（经 Web 反向代理）：<http://localhost:3000/healthz>
- HTTP 代理：`<warden>:8080`
- SOCKS5：`<warden>:1080`
- DNS 引导的 HTTPS / HTTP 入口：`443` / `80`
- DNS：Warden 容器 IP:53（容器内监听 `0.0.0.0:53`，不映射宿主机端口）

> 8080/1080 默认不映射到主机，避免把开放代理暴露到局域网。NAS 主机应用/容器通过 Docker bridge IP 访问；如确需主机映射，请在 Compose 中显式添加端口并配合规则/防火墙限制来源。

### 1. 生成并信任 CA

打开 UI → 证书 → 生成 CA（首张自动激活），下载 PEM 并安装到被审计客户端/容器的信任库。

或使用 API（先登录）：

```bash
curl -c cookies.txt -H 'content-type: application/json' \
  -d '{"username":"admin","password":"admin"}' \
  http://localhost:3000/api/v1/auth/login

curl -b cookies.txt -H 'content-type: application/json' \
  -d '{"common_name":"Warden Root CA","key_type":"ecdsa-p256","validity_days":3650}' \
  http://localhost:3000/api/v1/ca/generate

curl -b cookies.txt -o warden-ca.pem \
  http://localhost:3000/api/v1/ca/active/download
```

CA 私钥仅以 XChaCha20-Poly1305 密文存入 PostgreSQL；主密钥默认位于 `/var/lib/warden/master.key`，可用 `ca.master_key_file` 或 `WARDEN_CA__MASTER_KEY`（64 hex）指定。**备份时必须同时备份数据库与主密钥，否则 CA 私钥不可恢复。**

### 2. 指向 Warden

- **统一出口模式 `unified_egress`**：被审计主机/容器的 DNS 指向 Warden，Warden 统一决定 MITM / L4 转发 / 拦截。
- **按需代理模式 `on_demand_proxy`**（默认）：DNS 默认直连，只有显式 proxy 组或被审计容器的 DNS 指向 Warden 的域名走代理。
- **显式代理**：客户端配置 `http://<warden>:8080` 或 `socks5h://<warden>:1080`。HTTP 代理通过 CONNECT 建立隧道后 MITM；SOCKS5 仅处理 TLS/HTTP 流量，非 TLS 非 HTTP 的明文 TCP 请使用 HTTP CONNECT。

验证：

```bash
curl --cacert warden-ca.pem --resolve example.com:443:<warden-ip> https://example.com/
curl -x http://<warden-ip>:8080 -I https://example.com/
curl --socks5-hostname <warden-ip>:1080 -I https://example.com/
```

没有生效 CA 时，HTTPS 自动转为 L4 转发并记录连接元数据。客户端不信任 CA 导致握手失败时，默认不会自动绕过；开启 `proxy.auto_bypass_tls_failures` 后，该客户端 IP + SNI 会在 10 分钟内走 L4 转发。

### 3. SSL Pinning 与上游 mTLS

UI → 证书 → 域名证书，上传指定域名的证书与私钥：

- **向客户端出示证书（client_facing）**：该域名 MITM 时直接使用上传证书，而不是动态叶证书，用于通过客户端证书固定校验。
- **上游客户端（upstream_client）**：访问该域名上游时作为 mTLS 客户端证书。

私钥加密保存、永不返回；支持精确域名与 `*.example.com` 通配符。

## 关键默认值

| 项 | 默认值 |
|---|---|
| Body 抓取上限 | 8 MiB / 单方向（超出截断并标记） |
| Body 预览 | 64 KiB（流式 256 KiB） |
| Body 日配额 | 20 GiB，超出仅记录元数据（`omitted=true`） |
| 元数据 / Body / DNS / 管理审计保留 | 30 / 7 / 7 / 90 天 |
| 部署模式 | `on_demand_proxy` / `unified_egress`，可自由切换 |
| DNS 默认策略 | 随模式：`on_demand_proxy` → `direct`；`unified_egress` → `proxy` |
| 443 非 HTTP TLS | 默认 L4 转发 + 连接元数据审计 |
| 逃生开关 | `normal` / `direct`（DNS 直连）/ `relay`（只转发不解密） |
| 出口 IP | 配置 `egress_ip`；Compose `gw_priority` 选择 macvlan 默认网关 |
| 容器权限 | 镜像以 root 运行，使用 Docker 默认能力；Compose 不额外限制 capability |
| IPv6 | NAS 默认仅 IPv4；proxy 域名 AAAA 返回 NODATA |
| 管理账号 | `admin/admin`（不强制改密，但 UI 会提示） |
| CA 私钥 | 只进不出，永不可下载 |

## 部署形态

- `warden`：proxy + DNS + API 单二进制（子命令 `all/proxy/dns/api/migrate/panic`）
- `postgres`：PostgreSQL 18.6，原生分区表
- `web`：nginx + Vue SPA，`/api` 反向代理到 warden
- 数据目录：`data/postgres`（数据库）、`data/warden`（主密钥、CA 密文依赖、正文文件、`escape.json`），均为当前目录下的绑定挂载
- 两份 Compose 配置：
  - `docker-compose.yml`：按需代理（默认），只使用 bridge 网络
  - `docker-compose.unified-egress.yml`：统一出口，bridge + macvlan，出口源地址由 `egress_ip` 绑定
- 支持 bridge + macvlan 双网卡；无需 NET_ADMIN
- amd64 / arm64 多架构镜像，自动发布到 GHCR：
  - `ghcr.io/vacks/warden:1.0.0` / `:latest`
  - `ghcr.io/vacks/warden-web:1.0.0` / `:latest`

详见 [NAS 部署指南](docs/nas-deployment.md)。

## 版本与发布

- 版本以仓库根目录的 `VERSION` 为唯一来源，`Cargo.toml`、`Cargo.lock`、`web/package.json` 和 `web/package-lock.json` 必须同步。
- 本地修改版本：`python3 scripts/version.py bump patch`（也支持 `minor` / `major` / `set X.Y.Z`）。
- push 到 `main` 只运行 CI（fmt、clippy、audit、test、build），**不会自动发版或构建镜像**。
- 正式发版在 GitHub Actions 手动触发 `release` workflow：
  - 输入可选版本号 `X.Y.Z`，留空则自动递增 patch；
  - 工作流更新版本文件、构建并推送 amd64 + arm64 的 `warden` 与 `warden-web` 镜像到 GHCR；
  - 构建成功后创建 `vVERSION` tag 与 GitHub Release，并更新 `latest`。
- 建议先确认 `main` 的 CI 通过，再手动触发 release。

## 开发

主机不安装 Rust/Node，全部在容器内：

```bash
# Rust 检查 / 测试（使用开发镜像或 rust 容器）
docker compose -f docker-compose.yml -f docker-compose.dev.yml --profile dev run --rm dev-rust cargo check --workspace
docker compose -f docker-compose.yml -f docker-compose.dev.yml --profile dev run --rm dev-rust cargo test --workspace

# 前端开发
docker compose -f docker-compose.yml -f docker-compose.dev.yml --profile dev up dev-web

# 本地构建完整栈（不使用 GHCR 镜像）
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

CI：`.github/workflows/ci.yml` 执行 fmt、clippy、test、release build、Web build；PR 构建多架构 OCI 镜像。版本发布由手动触发的 `.github/workflows/release.yml` 完成。

UI 手工测试数据（流量、Body、会话、DNS、审计、规则/组/策略/证书，含分页、搜索、时间范围）：

```bash
docker exec -i warden-postgres-1 psql -U warden -d warden -v ON_ERROR_STOP=1 \
  < tests/seed/ui_seed.sql
tests/seed/certs.sh   # 可选：上传测试域名证书、生成一个非激活 CA
```

详见 [tests/seed/README.md](tests/seed/README.md)；清理使用 `tests/seed/cleanup.sql`。

## 文档

- [架构设计](docs/architecture.md)
- [NAS 部署指南](docs/nas-deployment.md)
- [规则 DSL](docs/rules-dsl.md)
- [DNS 策略](docs/dns-policy.md)
- [数据库 DDL](docs/schema.sql)
- [基准测试计划](docs/benchmark-plan.md)
- [架构决策记录](docs/adr.md)
- [实施计划](docs/implementation-plan.md)
- [UI 设计方向](docs/ui-design.md)

## 安全说明

- 管理 API 需要登录；Cookie 为 HttpOnly + SameSite=Strict，生产启用 HTTPS 时请设置 `auth.cookie_secure = true`。
- 登录连续失败 10 次锁定 5 分钟；所有管理变更写入审计日志。
- CA 私钥、域名证书私钥均加密入库，任何 API 都不会返回私钥。
- 8080/1080 是开放代理入口，默认不映射主机端口；当前没有内置代理认证或来源白名单，如需暴露必须用防火墙/网络策略限制来源。
- 示例配置只使用占位符；不要提交真实 IP、域名、私钥或主密钥。

## License

TBD。

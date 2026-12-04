# NAS 部署指南

适用于绿联 UGOS、群晖、威联通及普通 Linux + Docker 主机。Warden 以单机单实例运行，不需要在多台设备间同步状态。

## 1. 前提

- Docker / Docker Compose 2.33.1+（macvlan 默认网关优先级需要该版本）
- PostgreSQL 18.6 由 Compose 启动；无需外部数据库
- NAS 主机与目标容器能访问 Warden 的 443/80/53/8080/1080
- 若使用 macvlan 出网：确认 NAS 交换机允许该 MAC/IP，且不要与宿主 IP 冲突

## 2. 目录与权限

```text
warden/
├── config/
│   ├── warden.toml
│   └── warden.example.toml
├── data/
│   ├── postgres/        # PostgreSQL 数据
│   └── warden/          # 主密钥、escape.json、bodies/ 等
├── docker-compose.yml                 # 按需代理（默认）
├── docker-compose.unified-egress.yml  # 统一出口
└── deploy/
```

需要持久化的两个目录（绑定挂载到当前目录）：

- `data/postgres`：PostgreSQL 数据
- `data/warden`：主密钥、`escape.json`、`bodies/` 内容寻址正文文件，以及运行时状态

**备份必须同时包含数据库与主密钥**。只备份数据库无法解密 CA/域名证书私钥。

镜像默认以 root 运行（Dockerfile `USER 0`），使用 Docker 默认能力，因此不需要提前 `chown` 绑定目录。`data/warden` 和 `data/postgres` 由 Docker 自动创建；`data/postgres` 的属主由 PostgreSQL entrypoint 处理。

首次启动时，如果 `config/warden.toml` 不存在或为空，容器会自动从镜像内的默认配置生成该文件；之后可以直接编辑 `config/warden.toml`。`./config` 以可写方式挂载。

> 以 root 运行会降低容器隔离性。如果更看重安全，可以改为非 root 镜像并自行调整数据目录属主。

如果是从旧版本（命名卷 `pg_data` / `warden_data`）升级，数据不会自动出现在 `data/` 下，需要先停机迁移：

```bash
docker compose down
mkdir -p data/postgres data/warden
docker run --rm -v warden_warden_data:/from -v "$PWD/data/warden":/to alpine sh -c 'cp -a /from/. /to/'
docker run --rm -v warden_pg_data:/from -v "$PWD/data/postgres":/to alpine sh -c 'cp -a /from/. /to/'
```

## 3. 网络拓扑

### 方案 A：统一出口（推荐用于完整审计）

```text
NAS 应用/容器 ──DNS──> Warden(bridge) ──macvlan──> 网关
                       │
                       └─ MITM / L4 relay / block
```

- Warden 使用 bridge 面向 NAS，macvlan 面向网关出网。
- `egress_ip` 设为 macvlan 地址，上游 socket 绑定该源地址。
- `deployment.mode = "unified_egress"`，DNS 默认返回 `proxy_answer_ip`，所有被审计域名经 Warden。
- 被审计容器的 DNS 指向 Warden bridge 地址；主机应用同理。

### 方案 B：按需代理（默认）

- 普通域名直连；只有规则/DNS 策略标记为 proxy 的域名经 Warden。
- 也可让应用显式配置 HTTP 代理或 SOCKS5；SOCKS5 仅支持 TLS/HTTP 流量，SSH/SMTP 等非 TLS 非 HTTP 明文 TCP 请使用 HTTP CONNECT 8080。
- 适合只审计少数服务、尽量降低对现有网络影响的场景。

两种模式共用同一套 CA、规则和 DNS 策略，但网络要求不同，因此仓库提供两份独立的 Compose 配置：

## 4. Compose 示例

- `docker-compose.yml`：按需代理（默认），只使用 bridge 网络。
- `docker-compose.unified-egress.yml`：统一出口，Warden 同时接入 bridge 和 macvlan，并通过固定出口 IP 发包。

两份配置都直接使用 GHCR 镜像，不需要 `.env`；Warden 应用配置仍在 `config/warden.toml`。统一出口文件只通过 environment 覆盖 `mode`、`egress_ip`、`proxy_answer_ip`，因为这三个值与网络拓扑绑定。

按需代理启动：

```bash
docker compose up -d
```

统一出口启动前，编辑 `docker-compose.unified-egress.yml` 中标有 `EDIT` 的值：

- macvlan 的网卡、子网、网关、固定出口 IP
- 如果 `172.30.0.0/24` 与 LAN 或已有 Docker 网络冲突，同时修改 bridge 子网、`proxy_answer_ip` 和 warden 的 bridge `ipv4_address`

然后启动：

```bash
docker compose -f docker-compose.unified-egress.yml up -d
```

通用生产建议：

1. 管理 API 不发布到宿主机，统一通过 web 的 `3000` 端口访问；不要把 `3000` 暴露到公网。
2. 不要映射 `8080`/`1080` 到公网；NAS 主机应用通过 bridge IP 访问。
3. 设置固定 IP 或使用 Docker DNS 名称；不要依赖会变化的容器 IP。
4. 如 NAS 上还有其他不可信容器，修改 Compose 里的 `POSTGRES_PASSWORD`，并同步修改 `config/warden.toml` 中 `[database] url`。

`config/warden.toml` 中的监听配置：

```toml
[server]
api_listen = "0.0.0.0:8443"
proxy_listen = "0.0.0.0:443"
http_listen = "0.0.0.0:80"
http_proxy_listen = "0.0.0.0:8080"
socks5_listen = "0.0.0.0:1080"
dns_listen = "0.0.0.0:53"
```

DNS 在容器内监听 `0.0.0.0:53`，不发布到宿主机，因此不会和宿主机已有的 DNS 服务冲突。客户端使用 Warden 容器的 bridge IP:53；同一 Docker 网络内的容器也可以直接用服务名 `warden`。如果希望局域网设备统一使用 Warden DNS，可以让现有 DNS 服务器把请求转发到 Warden 的 bridge IP:53。

## 5. 安装 CA

1. 登录 UI（初始 `admin/admin`）→ 证书 → 生成 CA。
2. 下载 PEM。
3. 安装到需要审计的客户端信任库：
   - Linux 容器：复制到 `/usr/local/share/ca-certificates/warden.crt` 后执行 `update-ca-certificates`
   - Debian/Ubuntu 主机：同上
   - Java：`keytool -importcert`
   - Node：`NODE_EXTRA_CA_CERTS=/path/warden-ca.pem`
   - Python requests：`REQUESTS_CA_BUNDLE`
4. 不需要审计的客户端不要安装该 CA。

## 6. 让流量经过 Warden

### DNS 方式

把目标容器/主机的 DNS 改为 Warden 容器的 bridge IP（端口 53）。该端口不会发布到宿主机，因此不会与宿主机已有 DNS 冲突；同一 Docker 网络内的容器可以直接使用 `warden`。`unified_egress` 模式下 Warden 对代理域名返回 `proxy_answer_ip`；`on_demand_proxy` 模式下默认返回真实 IP，只有策略指定的域名返回代理地址。

验证：

```bash
dig @<warden-ip> example.com
```

### 显式代理方式

```bash
export HTTPS_PROXY=http://<warden-ip>:8080
export HTTP_PROXY=http://<warden-ip>:8080
# 或
export ALL_PROXY=socks5h://<warden-ip>:1080
```

使用 `socks5h` 让域名由 Warden 解析，避免客户端本地 DNS 泄露。

## 7. 校验

```bash
# 登录
curl -c cookies.txt -H 'content-type: application/json' \
  -d '{"username":"admin","password":"admin"}' \
  http://<warden-ip>:3000/api/v1/auth/login

# 概览
curl -b cookies.txt http://<warden-ip>:3000/api/v1/dashboard

# HTTPS（信任 CA 后）
curl --cacert warden-ca.pem https://example.com/

# 显式代理
curl -x http://<warden-ip>:8080 -I https://example.com/
curl --socks5-hostname <warden-ip>:1080 -I https://example.com/
```

在 UI 的流量、连接、DNS、证书页面应能看到对应记录。

## 8. 逃生模式

```bash
# 停止代理并直连
docker compose exec warden warden panic --direct

# 保持出口但不解密
docker compose exec warden warden panic --relay

# 恢复
curl -b cookies.txt -H 'content-type: application/json' \
  -d '{"mode":"normal"}' http://<warden-ip>:3000/api/v1/system/escape
```

`escape.json` 写入 `data/warden`，2 秒内被 proxy/DNS 轮询生效，重启后保留。逃生模式不需要数据库或 API 可用。

## 9. 升级

```bash
docker compose pull
docker compose up -d
```

迁移在启动时自动执行（`database.auto_migrate = true`）。升级前备份 `data/postgres` 与 `data/warden`（尤其主密钥）。降级不保证兼容。

## 10. 故障排查

| 现象 | 检查 |
|---|---|
| HTTPS 被 L4 转发而非 MITM | 是否有生效 CA；客户端 ALPN 是否含 http/1.1 或 h2；ECH；逃生模式；MITM 失败绕过缓存 |
| 客户端证书错误 | CA 是否安装到正确信任库；是否下载当前激活 CA；主机名是否匹配 |
| 502/504 | `egress_ip` 是否可绑定；上游 DNS/网络；连接超时配置 |
| DNS 无响应 | 客户端是否使用 Warden 容器 IP:53；客户端所在网络能否访问 `warden_net`；warden 容器是否 healthy |
| 登录后仍跳登录页 | 是否通过同一域名访问 UI 与 API；Cookie 是否被 Secure 设置阻断（HTTP 下需 `cookie_secure=false`） |
| Body 无内容 | 超过 8 MiB 被截断；日配额耗尽（`omitted=true`）；二进制不生成预览但仍可下载 |
| 8080/1080 不可达 | 是否发布端口；bridge IP 是否正确；防火墙是否放行 |

日志：

```bash
docker compose logs -f warden
```

## 11. 性能建议

- 规则按 host 建索引；优先使用精确主机和路径前缀，避免大规模正则。
- 关闭不需要的 Body 抓取（降低 `capture_max_bytes` 或提高保留清理频率）。
- PostgreSQL 与 Warden 使用独立卷；不要放在网络文件系统上。
- 大流量场景将 `database.max_connections` 调整到 20–40，并观察数据库 CPU。
- 不需要审计的域名使用 `direct` 规则/DNS 策略，减少 MITM 与存储。
- 单实例吞吐主要受 TLS 握手、上游延迟与 body 写入影响；基准方法见 `docs/benchmark-plan.md`。

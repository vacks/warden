# 架构决策记录（ADR）

状态：已接受（设计阶段）
日期：2026-11-05

---

## ADR-0001：单二进制、单机单实例

**背景**：家庭使用、单机部署，要求低资源、高性能。

**决策**：一个 Rust 二进制 `warden`，通过子命令运行 `proxy` / `dns` / `api` / `all`；容器默认 `all`。单机单实例，不做多副本/HA。

**后果**：
- 规则/DNS 策略热更新进程内即时生效，无跨进程同步；
- 资源占用最低；
- 代理、DNS、API 共享故障域；DNS 是单点，需要 restart policy；
- 保留子命令，未来可拆进程/容器。

---

## ADR-0002：v1 只做 HTTP/1.1 与 HTTP/2，HTTP/3 延后

**背景**：h3 的 MITM 复杂度高（QUIC、0-RTT、迁移、ECH），而浏览器在 QUIC 失败时会自动回退 TCP。

**决策**：v1 完整实现 HTTP/1.1、HTTP/2、WebSocket、gRPC；不做 h3。通过 DNS HTTPS RR 与 `Alt-Svc` 剥离主动抑制 h3。

**后果**：
- 显著降低 v1 风险与工期；
- 避开 QUIC 证书固定/ECH/迁移等边角；
- 缓存的 h3 提示可能导致一次失败尝试；
- 未来通过 feature + UDP 监听占位接入，无需重构。

---

## ADR-0003：DNS 优先的选择性代理 / 统一出口模式，fail-closed

**背景**：不使用 TPROXY；靠 DNS 把流量引到 Warden。DNS 只决定 IP，不区分端口。

**决策**：
- `on_demand_proxy`：默认 `direct`，只有显式 proxy 组返回 Warden VIP；
- `unified_egress`：默认 `proxy`，所有被审计域名返回 Warden 客户端侧 IP；
- 两种模式都支持显式 `direct`/`proxy`/`block`；切换模式不删除显式规则；
- 代理不健康时，proxy 域名默认 SERVFAIL（fail-closed），可切 fail-open；
- 客户端解析器与源站解析器分离，避免环路。

**后果**：
- `on_demand_proxy`：不会破坏 SSH/邮件等非 Web 协议；需要显式配置 proxy 组，默认审计覆盖有限；
- `unified_egress`：审计覆盖最大，但所有流量依赖 Warden；非 80/443 协议需网关例外；
- DNS 成为单点，需要高可用运维；
- 客户端自带 DoH/DoT 会绕过，属于已知边界。

---

## ADR-0004：PostgreSQL 原生分区 + 本地内容寻址 Body 存储

**背景**：单机、家庭场景；需要高并发写入、按时间清理、body 与元数据分离保留。

**决策**：
- 元数据用 PostgreSQL 18.6 原生 RANGE 分区 + 批量 `COPY`；
- body 存本地卷，SHA-256 内容寻址，zstd 压缩，PG 只存元数据；
- 不引入 ClickHouse、MinIO、TimescaleDB、pg_partman；
- 保留策略通过 `DROP PARTITION` + body GC 实现。

**后果**：
- 写入路径简单、可预测；
- 单机 PG 舒适区约 5k–20k RPS 元数据；更高需采样或另行评估；
- body 无跨节点复制；家庭场景可接受；
- 备份需要分别处理 PG 与 body 卷。

---

## ADR-0005：规则采用“有序管道 + 终态提前停止”

**背景**：首条命中简单可预测；全部执行可组合但需要冲突规则。

**决策**：
- 分 `connect` / `request` / `response` / `stream` 四阶段；
- 阶段内按优先级执行；终态动作停止，非终态动作叠加；
- 每条规则可 `stop: false`；
- 保留“纯首条命中”模式作为可选。

**后果**：
- 兼顾可解释性与组合能力；
- 需要 UI 展示最终生效结果与冲突；
- 无索引键的全局规则受限，避免每请求全扫。

---

## ADR-0006：Body 抓取/检查/改写分离上限

**背景**：8 MiB 作为唯一上限会导致检查/改写时内存与延迟失控。

**决策**：
- 抓取上限 8 MiB（单方向 wire bytes）；
- 检查上限 2 MiB（解码后文本）；
- 改写上限 2 MiB；
- 流式抓取上限 8 MiB/流；
- 预览 64 KiB；流式预览 256 KiB；
- decoded 上限 16 MiB，压缩比 100:1；
- 全局缓冲预算 256 MiB，信号量控制；
- 每日 body 配额 20 GiB；
- 规则可按 host/组覆盖，但不超过硬上限。

**后果**：
- 抓取可流式落盘，不占大内存；
- 大 body 可能只抓不查，UI 明确标记；
- 需要埋点统计 body 大小分布，后续调参。

---

## ADR-0007：TLS 校验浏览器同等；证书固定可配置绕过；不做指纹伪装

**背景**：上游站点多样性；客户端可能有证书固定。

**决策**：
- 上游默认 Mozilla 根证书 + 主机名 + EKU + 有效期校验；
- 不提供按域名/组关闭校验的开关；
- 客户端证书固定：默认不自动绕过；开启 `proxy.auto_bypass_tls_failures` 后，客户端 TLS 握手失败时把该客户端 IP + SNI 加入 10 分钟绕过缓存；
- 不做浏览器 TLS 指纹伪装；使用标准 rustls 配置，客户端请求头按原样转发（hop-by-hop 除外）；
- 支持按域名上传 `upstream_client` 证书作为上游 mTLS 身份。

**后果**：
- 兼容性与安全性平衡；
- 强反爬站点可能识别出代理；
- 未来如确需精确指纹，可加可选 BoringSSL feature。

---

## ADR-0008：流式协议以元数据为主

**背景**：SSE/WebSocket/gRPC 全量存储体积大、成本高、审计价值不均。

**决策**：
- 记录流元数据（握手/方法/状态/消息数/大小/耗时/关闭原因）；
- 不保存逐条消息，也不提供 `tunnel` / `preview` / `full` 模式；
- WebSocket 升级后仅双向字节转发；SSE/gRPC 正文前缀按流式捕获上限保存用于预览；
- 不支持逐消息或帧级规则匹配。

**后果**：
- 资源占用可控；
- 无法审计 WebSocket/SSE/gRPC 的完整对话内容；
- 后续如需完整消息审计，需要新增流式消息解析与存储设计。

---

## ADR-0009：单一管理员，admin/admin，不强制改密

**背景**：家庭单机使用。

**决策**：
- 单管理员 `admin/admin`，Argon2id 哈希；
- 不强制首次改密；
- 登录限速、全量审计；
- API 仅绑定内网；没有内置 IP allowlist，依赖端口绑定、防火墙和反向代理限制来源。

**后果**：
- 上手简单；
- 默认口令存在风险，部署文档需明确提示修改；
- 未来如需多用户/RBAC，可扩展 users 表与角色。

---

## ADR-0010：明确不做 TPROXY、ClickHouse、MinIO

**背景**：避免过度设计，聚焦单机高性能。

**决策**：v1 不实现 TPROXY 透明代理、ClickHouse 分析库和 MinIO/外部对象存储；上游 mTLS 已通过域名证书支持。

**后果**：
- 架构更简单，部署更轻；
- 非 DNS 流量、非 Web 端口不覆盖；
- 超大规模分析需要另行评估 ClickHouse；
- 多实例/共享存储留待未来版本。

---

## ADR-0011：NAS 单机、专用 Docker 网络审计出站流量

**背景**：目标环境是绿联 NAS，程序也会发布给其他人自行部署；审计主机应用与 Docker 容器的出站 HTTP(S)，不是整个局域网的网关。

**决策**：
- Warden 使用专用 Docker bridge 网络；bridge/macvlan 的 IP、网关、父网卡、客户端侧应答 IP、出口 IP 全部配置化，不写死；
- 被审计容器设置 `dns` 指向 Warden；主机应用改系统 DNS；
- Warden 在自己配置的 IP 上监听 53/80/443，不占用 NAS 主机 443；
- 容器单独挂载 CA；主机应用安装到 NAS 系统信任库；
- 镜像支持 amd64/arm64；
- `unified_egress` 可选 macvlan 作为唯一出口；
- 未来审计局域网其他设备/用户时，通过配置调整 IP 与 ACL，不需要改代码结构。

**后果**：
- 不与管理界面/反向代理抢 443；
- 不影响 NAS 系统 DNS（只影响被审计对象）；
- 容器需要逐个配置 DNS 和 CA，属于部署工作量；
- DNS 是单点，容器重启期间 DNS 不可用（已接受）；
- 网络地址配置项较多，部署文档需要给出示例而不是固定值。

---

## ADR-0012：CA 通过 Web 生成/上传/切换/下载

**背景**：用户要求在 Web 界面生成自定义 CA、上传已有 CA，并下载当前生效 CA。

**决策**：
- `POST /ca/generate`：生成 RSA/ECDSA CA，指定有效期/Subject；
- `POST /ca/upload`：上传证书 + 私钥，校验证书与私钥匹配；
- `POST /ca/{id}/activate`：切换当前生效 CA；
- `GET /ca/active/download`：只下载证书（PEM/DER），私钥永不下载；
- 私钥加密存储；切换后清空叶证书缓存。

**后果**：
- 客户端可随时获取当前 CA 证书安装；
- 上传私钥的校验与加密是关键安全点；
- CA 私钥/主密钥目录必须由用户定期备份。

---

## ADR-0013：443 非 HTTP TLS 默认透传 + 元数据审计

**背景**：443 上不只有 HTTP，强行解密非 HTTP 协议会断服务。

**决策**：
- 先读 ClientHello，按 ALPN 判断；
- `h2` / `http/1.1` → MITM；
- 其他 ALPN → 默认透传，只审计连接元数据；可配置拦截；
- 无 ALPN：`on_demand_proxy` 默认尝试 MITM，非 HTTP 则关闭并记录；`unified_egress` 默认 L4 转发，避免误断未知协议；
- `unified_egress` 下透传 = Warden 用出口 IP 做 L4 转发，客户端仍连 Warden；
- 透传审计字段：客户端、SNI、ALPN、目标 IP/端口、TLS 版本、字节数、时长、结果。

**后果**：
- 不破坏非 HTTP 服务；
- 透传看不到 headers/body，这是加密的必然结果；
- 无 ALPN 的协议存在少量误判成本。

---

## ADR-0014：不内置备份，只规划独立数据目录

**背景**：用户已有 NAS 备份流程。

**决策**：
- 不实现内置备份/恢复功能；
- 规划 `config/`、`postgres/`、`bodies/`、`logs/`、`exports/` 独立目录；
- `config/`（含 CA 私钥/主密钥）必须备份；`bodies/` 可选；
- 文档说明备份边界。

**后果**：
- 减少功能复杂度；
- 备份可靠性依赖用户的 NAS 备份任务；
- CA 私钥丢失需要所有客户端重新安装证书。

---

## ADR-0015：保留两种部署模式，可自由切换

**背景**：当前 NAS 网关只允许 Warden 出网，但未来可能改变部署方式；用户要求之前的功能继续保留。

**决策**：
- `on_demand_proxy`（默认）：DNS 默认 `direct`，显式 proxy 组走 Warden；逃生 `--direct` / `--relay`。
- `unified_egress`：DNS 默认 `proxy`，所有被审计流量经 Warden；Warden 决定 MITM/L4 转发/拦截；逃生 `--relay`（`--direct` 需网关放行）。
- 通过配置/UI 切换；只改变默认行为，不删除显式规则；两种模式共用同一套代码、规则、CA、存储、UI。

**后果**：
- 未来换部署模式不需要重写；
- 需要测试两种模式及切换路径；
- 文档必须明确两种模式的 DNS/逃生差异。

---

## ADR-0016：网络地址全部配置化，不写死固定 IP

**背景**：当前没有规划固定 IP，未来可能开放给其他设备/用户。

**决策**：
- bridge/macvlan 子网、Warden IP、网关、父网卡、客户端侧应答 IP、出口 IP、DNS 监听地址、代理端口、客户端 ACL 全部配置化；
- 文档中的地址只是示例；
- 部署时通过配置文件/环境变量注入，Compose 不硬编码。

**后果**：
- 部署更灵活；
- 配置项较多，需要校验和示例；
- 切换网络环境不需要改代码。

---

## ADR-0017：单管理员、每个部署实例独立，面向开源分发

**背景**：程序会发布到 GitHub，供其他人员自行部署；不是同一个实例多租户。

**决策**：
- 每个部署实例单管理员 `admin/admin`；不实现多用户/RBAC；
- `users` 表保留 `role` 字段作为未来可选扩展，但不做多用户 UI；
- 代理端口无内置认证/来源白名单，默认不映射主机端口，依赖网络与防火墙隔离；
- 配置/文档面向其他部署者：占位符、示例 Compose、CA 安装、网关配置；
- 不提交密钥/CA 私钥/真实 IP；License 发布前确定。

**后果**：
- v1 简单，符合“自己部署自己用”的场景；
- 每个部署者自行管理 admin 密码与网络；
- 未来若真要多用户/RBAC，可基于 `users.role` 扩展，不影响当前结构。

---

## ADR-0018：最小容器权限，出口 IP 配置化

**背景**：用户要求 Docker 权限尽可能小，不申请 `NET_ADMIN`。

**决策**：
- 默认 `cap_drop: ALL` + 仅 `NET_BIND_SERVICE`；不申请 `NET_ADMIN`/`NET_RAW`；
- `unified_egress` 用 Compose `gw_priority`（2.33.1+）选择 macvlan 默认网关；
- Warden 配置 `egress_ip`，上游 socket 绑定该源地址；启动自检实际出网源 IP；
- 旧 Compose：优先把 bridge 设为 `internal: true`，让 macvlan 成为唯一默认网关；仍不行才启用可选的 `NET_ADMIN` 初始化（默认关闭）。

**后果**：
- 默认不需要 `NET_ADMIN`，攻击面更小；
- 依赖 Compose 版本；UGOS 需在 M0 验证 `gw_priority`；
- 配置错误（`egress_ip`/路由）会导致出网失败，需要自检和清晰报错。

---

## ADR-0019：M1 TLS/CA 与采集实现选择

**背景**：M1 需要在不引入 BoringSSL/OpenSSL 运行时依赖的前提下完成 CA 管理、动态 MITM、h1/h2 转发与审计落库，并保持 NAS/arm64 可构建。

**决策**：
- rustls 加密后端统一使用 `ring`，关闭默认 `aws-lc-rs` 特性，避免 NAS 构建工具链/NASM 依赖；rcgen 同样使用 ring。
- CA 私钥以 XChaCha20-Poly1305 加密存入 `ca.key_ciphertext`；主密钥来自 `ca.master_key_file`（默认 `/var/lib/warden/master.key`，权限 600）或 `WARDEN_CA__MASTER_KEY`（64 位 hex）。
- CA 上传接受 PKCS#8（ECDSA/RSA）与 PKCS#1 RSA 私钥；SEC1 EC 私钥暂要求先转换。CA 与私钥通过 SPKI 比对校验。
- 叶证书默认 ECDSA P-256；依据 ClientHello `signature_algorithms` 仅在客户端不支持 ECDSA 时回退 RSA-2048。叶证书缓存 30 天 TTL，切换 CA 时清空。
- 采用自研 ClientHello 顺序解析 + `PrefixedStream` 回放已读字节：MITM 交给 rustls，透传原样重放到源站；避免依赖库内部缓冲无法取回的问题。
- 客户端 TLS 握手失败默认记录失败；开启 `auto_bypass_tls_failures` 后把客户端 IP + SNI 放入 10 分钟绕过缓存；无生效 CA、ECH、非 HTTP ALPN、`unified_egress` 无 ALPN 直接走 L4 转发。
- 上游 HTTP 使用 hyper-rustls 连接池；HTTPS 与 HTTP 共用一个 `HttpsConnector`（`https_or_http`），显式 `enforce_http(false)` 允许 https scheme。
- 连接/事务通过有界 mpsc 交给后台批量写入；转发热路径只做 `try_send`，队列满或 DB 故障时丢弃并计数，不反压。
- PostgreSQL 使用日分区；启动与每 6 小时维护未来 2 天分区。

**后果**：
- 构建简单、无 OpenSSL/BoringSSL；ring 的 RSA 生成由 `rsa` crate 生成 PKCS#8 后交给 rcgen/ring 签名。
- CA 上传格式比 aws-lc-rs 方案窄（SEC1 EC 不支持），需在 UI 提示转换。
- 绕过缓存是 10 分钟内存态，重启或切 CA 后清空；后续可在 M6 持久化/可视化。
- 初始 M1 未启用认证；CA 管理 API 在 M5 前只能在可信内网使用。

---

## ADR-0020：域名证书、显式代理、WebSocket 与认证

**背景**：M2–M6 需要解决 SSL Pinning、NAS 应用显式代理接入、WebSocket 审计和单管理员安全访问。

**决策**：
- `host_certificates` 以 `(host, usage)` 唯一，支持 `client_facing`（MITM 时向客户端展示上传证书）与 `upstream_client`（作为上游 mTLS 身份）。私钥与 CA 私钥使用同一 XChaCha20-Poly1305 主密钥体系，API 永不返回私钥。
- 8080 使用 hyper 接收 absolute-form 请求；CONNECT 返回 200 后通过 `hyper::upgrade` 取得隧道，再读取 ClientHello 进入与 443 相同的 MITM/relay 流程。SOCKS5 实现无认证 CONNECT；TLS 目标复用 MITM，明文 HTTP 目标复用 hyper 转发。
- WebSocket 使用独立仅 HTTP/1.1 的上游客户端，避免 ALPN 协商到 h2 后无法 101 Upgrade；升级后双向计数转发，仅写 `streams` 元数据，不保存帧内容。
- 管理认证使用服务端会话，不使用 JWT：随机 256-bit token 的 SHA-256 存入 `refresh_tokens`，Cookie 为 HttpOnly + SameSite=Strict；支持 Bearer 便于脚本。登录失败 10 次锁定 5 分钟。
- Body 使用单 writer、有界队列、内容寻址文件与 `bodies` 元数据；日配额耗尽时写 `omitted=true` 行而不落盘。保留 worker 同时删除 DB 行与正文文件。
- 保留策略默认值来自配置，可由 `settings.retention` JSON 覆盖，worker 动态读取；UI 修改无需重启。

**后果**：
- 8080/1080 是开放代理入口，默认不映射主机端口；生产需用网络/规则限制。
- WebSocket 只审计握手与字节/时长元数据，不解析帧；gRPC 依赖 HTTP/2 流式转发，trailers 原样透传但未单独入库。
- 单管理员模型不提供 RBAC；`users.role` 字段保留供未来扩展。

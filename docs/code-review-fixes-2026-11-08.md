# 代码审查修复记录（2026-11-08）

本轮先修复了 P0 和大部分 P1；复杂的设计级问题保留在文末，未用临时补丁掩盖。

## 已修复

### 认证

- 登录锁到期后清零失败计数，不再永久锁死：`crates/warden-api/src/auth.rs`。
- 增加用户名/密码长度上限（128/1024），避免 4 MiB 用户名进入内存 map/审计。
- 增加每 IP 失败上限（60 次/5 分钟），防止用户名轮换绕过账户级限制。
- 登录 guard 满时按 `last_seen` 淘汰，而不是按字典序淘汰锁定项。
- 新增 `login_lock_expires_and_allows_attempts_again` 测试。

### 规则

- `match_all` 规则不再按 host 建索引，进入 global fallback：`CompiledRule::index_keys`。
- 状态类解析改用 `strip_suffix("xx")` + 数字/范围校验，`"éxx"` 不再 panic。
- `client_cidrs` / IP 组匹配把 IPv4-mapped IPv6 规范化为 IPv4。
- 规则 reload 改为 fail-closed：任一启用规则编译失败则保留旧规则集，不再静默跳过。
- 删除/改名/改 kind 的规则组如果仍被规则引用，API 返回 400，避免规则静默消失。
- 新增 match_all、多字节状态、IPv4-mapped 三个回归测试；规则测试 26 个通过。

### Body / 保留

- `body_json` 输出 `downloadable` 和可空 `content_url`；8–64 KiB inline body / quota omitted body 不再显示必然 404 的下载按钮。
- Retention worker 改为始终启动，每轮读取数据库 `enabled`；Web UI 开启后无需重启。
- 保存 retention 时校验 `metadata_days >= body_days`；文件配置也校验同一约束。
- 新增 `0006_inline_body_indexes.sql`：`transaction_details (ts) WHERE inline_bodies IS NOT NULL` 部分索引。
- `bodies` 清理后删除已经完全为空且早于 `body_cutoff` 的分区。
- `bodies_for_transaction` 增加 `ts` 条件，避免详情查询扫描所有历史分区。
- 验证 16 KiB 文本 body：API 返回 `downloadable=false`、`content_url=null`；大 body 仍可下载。

### 代理

- body rewrite 的 `collect_limited_body` 增加逐 frame idle timeout。
- HTTP/2 增加 `max_concurrent_streams(256)`、`max_header_list_size(64 KiB)`。
- 每个 listener 增加全局连接 semaphore（4096），避免无限 spawn。
- 不再删除 `TE` 头，保留 gRPC `TE: trailers`。
- Mock 响应不再记录为 `error`/Live error。
- Capture/body flush 的发送增加 2 秒超时，避免 shutdown 卡死。

### DNS / TLS / API / 前端

- DNS TCP 改为每查询持有 permit，并增加 30 秒读超时；空闲 TCP 不再耗尽 UDP 查询额度。
- DNS audit 批次失败重试 3 次，再逐行拆分；新增丢行指标。
- DNS policy `match` 非对象时拒绝；client CIDR 匹配规范化 IPv4-mapped；qtype 越界拒绝。
- DNS policy 增加 count/max(updated_at) revision，未变化时不再每 5 秒全量重编译。
- 上传 CA 拒绝 not_before 在未来的证书；激活/reload 拒绝过期 CA；leaf chain 包含签发 CA，修复中间 CA 链缺失。
- CA Internal 错误不再把 sqlx/文件系统原文返回客户端。
- 持久化 system settings 重新执行 `AppConfig::validate()`。
- Pinned/上游证书通配符 `*.example.com` 只匹配一级。
- Docker healthcheck 改用 `/readyz`。
- 统一出口 overlay 注入 `WARDEN_DEPLOYMENT__MODE=unified_egress` / egress IP（实际变量名为 `WARDEN_...`）。
- 前端重路由改为动态 import：首包 JS 从 478 KB 降到约 258 KB；Dashboard 增加请求序号，避免旧响应覆盖新响应。

### 追加修复

- 响应 body 中途 RST/idle timeout 现在写入 transaction `error`，不再记录成成功完整响应。
- Proxy 关闭时等待 in-flight 连接最多 5 秒再 flush capture/body，减少 SIGTERM 丢最后几条审计。
- inline preview 计入 `daily_quota_bytes`，不再绕过 body 配额。
- DNS rate map 满时按最久未活跃淘汰，避免随机清空合法客户端桶。
- `WARDEN_CONFIG` 显式指定但文件缺失时 fail-fast；补充 retention 的 `WARDEN_RETENTION__*` 环境变量覆盖。
- 响应完成现在等待请求 body 完成（最多 5 秒）后再 emit transaction，`req_bytes`、请求 trailers、inline body 不再因早期响应缺失。
- Body 捕获不丢弃：已移除“无 slot 就跳过捕获”的方案；审计系统必须完整捕获，性能优化不得以丢审计为代价。
- 启动时清理 1 小时前、DB 中无引用的 body 正文文件。
- Retention DELETE 改为 10000 行一批；retention 使用 PostgreSQL advisory xact lock，多实例只允许一个执行。
- 不新增角色授权：Warden 只保留 admin，未引入 viewer/auditor 额外功能。
- Live resync 从 5000 行降为 1000 行，降低慢客户端反馈循环。
- DNS cache 写入带 runtime generation，切换上游后旧请求结果不会回填新 cache。
- TLS leaf cache TTL 绑定 `leaf_validity_days`（最多 30 天）；过期 client-facing pin 改为 fail-closed，不再静默回退 CA。
- TLS RSA leaf key 改为后台预生成池（4 把/轮），冷启动常见路径不再同步 keygen；池空时保留同步兜底。
- Dashboard 增加 2 秒短缓存，降低多标签页/轮询重复查询；数据最多滞后 2 秒。
- 请求侧 body 中途错误与响应侧错误统一写入 transaction `error`，不再只覆盖响应。
- 无引用 body 正文文件清理从“仅启动”改为启动 + 每 6 小时周期执行（保留 1 小时宽限期）。
- Body 落库改为惰性解压：捕获和后台写入不再解压 gzip/br/deflate，也不再为未压缩对象额外克隆整条 body；只有打开事务详情时才按 `inspect_max_bytes`/`preview_bytes` 解码预览并计算 `decoded_size`。
- 新增二进制正文捕获策略（Web 设置页可编辑）：`binary_capture_max_bytes` 阈值（0=关闭）、`binary_prefix_bytes` 超限保留文件头（0=只存元数据）、`binary_full_capture_types` 始终完整捕获的 MIME（支持前缀通配）。未知/缺失 Content-Type 和流式协议沿用原上限，避免误伤审计。

## 验证

- `cargo clippy --workspace --all-targets -D warnings` 通过。
- `cargo test --workspace` 全部通过：65 个测试（规则 26、代理 16、TLS 8、DNS 5、API 4、Core 4、存储 1、Live 1）。
- 前端 `npm run build` 通过。
- E2E：65 passed / 0 failed。
- Warden `/readyz` 返回 ready。

## 仍未完成（需单独决策）

- **极端内存上限**：当前 8 MiB/方向 capture，理论最坏 HTTP/1.1 4096 连接为 64 GiB，h2 4096 连接 × 256 流为 16 TiB；实际只在大 Body 并发时接近。不能按 slot 丢审计；可选 backpressure（降速保审计）或落盘 spool（保审计并降低大 Body 内存）。见 `docs/performance-audit-2026-11-08.md`。
- Body rewrite/stream 仍受既有功能限制（流式正文不改写、h2 WebSocket RFC8441 不支持），属于功能范围而非本轮缺陷。

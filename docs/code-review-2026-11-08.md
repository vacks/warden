# Warden 代码审查（2026-11-08）

审查范围：`crates/*`、`web/src`、migrations、Compose/config。只读审查，未修改代码。以下按严重级别排序，`文件:行` 为关键位置。

## P0：应优先修复

### 1. 登录失败锁永久不恢复
`crates/warden-api/src/auth.rs:100-116`

`reserve_login_attempt` 在 `locked_until` 到期后仍检查 `failures >= 10`，立即重新加锁并返回 `false`。唯一清零路径是成功登录后的 `clear_login_failures`，但成功登录永远无法发生。结果是同一 `(client_ip, username)` 10 次失败后永久拒绝，直到进程重启或 map 被 8192 条记录挤出。

影响：NAT/LAN 共享出口可永久锁死唯一管理员。

修复：在 `locked_until <= now` 时清零 `failures` 和锁；或改用滑动窗口计数。

### 2. 部分 Body 显示下载按钮但必然 404
`crates/warden-api/src/lib.rs:1170-1174`、`crates/warden-proxy/src/body_store.rs:340-356`、`web/src/components/TransactionDetailDrawer.vue:300,326`

8 KiB–64 KiB 的文本 Body 会命中 `body_store` 的 `inline_only`，写入 `bodies` 行但 `object_key=NULL`；配额 dropped 的 Body 也一样。`body_json` 仍无条件生成 `content_url`，UI 只根据 `downloadable === false` 隐藏按钮，而 DB 行没有该字段。

影响：常见 HTML/JSON 大小（8–64 KiB）点击下载 404。

修复：`body_json` 输出 `downloadable: body.object_key.is_some()`，或 `object_key` 为空时不生成 `content_url`；前端按此隐藏按钮。

### 3. `match_all` 规则仍按 host 索引，静默只匹配一个 host
`crates/warden-rules/src/lib.rs:707-710`

`CompiledRule::index_keys` 只排除 `match_any` 和空 host，没有排除 `match_all`。`{"all": true, "hosts": [...]}` 会进入该 host 的 bucket；`matches` 却对所有 host 返回 true，但其他 host 的 bucket 不会访问到它。

影响：开启“匹配全部流量”的 Block 规则只对一个 host 生效，其他流量 fail-open。

修复：`index_keys` 对 `self.match_all` 返回 `None`，让规则进入 global fallback。

### 4. 多字节状态字符串触发 panic，可能杀死规则 reload
`crates/warden-rules/src/lib.rs:1471-1475`

`raw.ends_with("xx")` 后执行 `raw[..1]`；`"éxx"` 的字节 1 不是 UTF-8 边界，直接 panic。API 校验路径会 panic 请求任务；若数据库已有此类规则，`build_rule_set` 在 reload 任务中 panic，规则热更新永久停止。

修复：使用 `raw.chars().next()` 或 `strip_suffix("xx")`，并限制 class 为 1–5。

### 5. 规则组删除/改名会静默停用引用它的规则
`crates/warden-api/src/lib.rs:1882-1929`、`crates/warden-rules/src/lib.rs:1584-1587`

规则通过组名引用对象组；删除或改名没有引用检查，`build_rule_set` 对无法解析的组引用只打日志并跳过整条规则。

影响：删除 `ads` 组会让所有引用它的 Block 规则从热规则集消失，流量 fail-open。

修复：删除/改名/改 kind 前检查引用，拒绝或同事务重写规则 JSON；reload 失败时保留旧规则集。

### 6. 开启 Retention 后 worker 可能根本没启动
`crates/warden-bin/src/main.rs:229-232`、`crates/warden-api/src/lib.rs:1363-1397`

worker 只在**文件配置** `retention.enabled` 为 true 时启动；Web UI 写的是数据库设置。文件为 false、UI 改为 true 时，PUT 成功但没有任何后台任务执行清理。

修复：始终启动 worker，每个周期读取数据库 `enabled`；或 API 更新时重启 worker。

## P1：安全/稳定性

### 7. DNS TCP 连接每个占用共享查询 permit，可耗尽 UDP 查询额度
`crates/warden-dns/src/lib.rs:897,1306-1365`

TCP 接受连接即获取 4096 个共享 permit 之一，并在整个无读超时的连接生命周期内持有。4096 个空闲 TCP 连接即可让所有 UDP 查询被 `try_acquire` 拒绝。

修复：按查询而不是按连接持有 permit；给 TCP 读增加 idle timeout。

### 8. Body rewrite 收集没有超时
`crates/warden-proxy/src/forward.rs:629,990,1684-1698`

`collect_limited_body` 只限制字节数，没有 frame idle 超时；`upstream_timeout` 只包住 `client.request`（收到响应头即结束），response body 的 idle 计时器在 `CountingBody` 之后才建立。

影响：恶意/卡住的上游在返回头后不发送 body，会永久占用连接、8 MB 捕获缓冲和运行时任务。

修复：用 `response_idle_timeout`/`upstream_timeout` 包住收集循环，或给 frame 增加 idle deadline。

### 9. HTTP/2 和连接并发没有上限，body 捕获内存不受 buffer_budget 约束
`crates/warden-proxy/src/lib.rs:1168-1171,237-292`、`forward.rs:726,1134`、`body_store.rs:78-96`

h2 builder 没有 `max_concurrent_streams`/header 限制；连接 spawn 无全局 semaphore；每个请求在入队前就分配可增长到 8 MB 的 `BodyCapture`，`buffer_budget` 只约束队列。

修复：设置 h2 流/header 上限和全局连接/捕获预算；在分配捕获缓冲前获取预算 permit。

### 10. `bodies` 分区只创建不删除
`crates/warden-store/src/retention.rs:19-115`、`capture.rs:213-222`

`ensure_partitions` 为 `bodies` 建日分区，但 `drop_old_partitions` 没有 `bodies`；body 清理只 `DELETE` 行。

影响：一年后约 365 个空分区、约 1800 个永久索引，insert/查询计划持续变慢，空间无法归还。

修复：`delete_bodies_before` 同时 drop 完全早于 `body_cutoff` 的 `bodies_*` 分区；详情查询加 `ts` 条件。

### 11. inline body 与 metadata 保留期冲突会丢数据
`crates/warden-bin/src/main.rs:329`、`crates/warden-store/src/retention.rs:56-80`、`body.rs:132-147`

inline body 只存在 `transaction_details.inline_bodies`。若 `metadata_days=7, body_days=30`，第 7 天 transaction_details 被删，inline body 提前丢失，而 UI 声称保留 30 天。

修复：校验 `metadata_days >= body_days`，或 inline body 单独按 body_days 保留。

### 12. inline body 过期是每小时全分区 UPDATE
`crates/warden-store/src/body.rs:132-147`

`UPDATE transaction_details SET inline_bodies=NULL WHERE ts < cutoff` 无索引，默认会扫描 7–30 天的明细分区；每行产生死元组，依赖 autovacuum。

修复：给 `(ts) WHERE inline_bodies IS NOT NULL` 建部分索引，分批 UPDATE，或把 inline body 放到按 body_days 管理的独立分区。

### 13. 孤儿 body 行/文件
`crates/warden-store/migrations/0001_init.sql:220-252`、`body_store.rs:210-231,419-441`

transaction 与 body 走独立队列；transaction 被丢弃时 body 行可能仍写入；文件先写后插库，插库失败则文件永久泄漏。开发库曾清理出约 207 万条孤儿 body 行。

修复：定期 orphan sweep；body 写入与事务批次原子化；启动时扫描未引用对象。

### 14. 请求 body 完成与响应完成存在竞态
`forward.rs:1159-1240`

上游提前响应时，响应完成回调可能早于请求 body 回调，导致 `req_bytes` 偏小、请求 trailers/时间戳/inline body 缺失，随后 body 事件才到，审计视图不一致。

修复：用共享完成屏障，等请求/响应两个回调都完成后再 emit transaction。

### 15. 中途 body 错误被记录为成功完整响应
`body.rs:98-136`、`forward.rs:1159`

`CountingBody` 在 `Err`/idle timeout 时也调用 `finish()`，`on_complete` 没有错误通道；`truncated` 只按 `total > limit` 判断。

影响：上游 RST/超时被记录为 200 且 `truncated=false`，审计无法区分。

修复：把 body error 传给 transaction，设置 `error`/`truncated`。

### 16. `te: trailers` 被当作 hop-by-hop 删除
`forward.rs:1568-1582`

无条件删除 `te`，会破坏依赖 `TE: trailers` 的 gRPC over h2 请求。

修复：只在 HTTP/1.1 或非法值时删除。

## P2：性能与可维护性

- **规则候选每请求排序/解析**：`visit_normalized:611-632` 每请求分配并排序候选；`matches:791-857` 每个带 query/content-type 的规则重复 `parse_query`/lowercase；`rewrite_text:1700` 每请求重新编译正则。建议 bucket 预排序、每请求解析一次 query/content-type、规则加载时预编译正则。
- **DNS 策略每 5 秒全量重编译**：`warden-dns/src/lib.rs:1002-1021` 无 revision 检查，`regex:` 每次重新编译。加 `updated_at/revision`。
- **Body worker CPU 串行**：`body_store.rs:340-464` 在单个 Tokio 任务中做 SHA-256/解压/JSON，8 MB body 会阻塞 worker；用 `spawn_blocking` 或小 worker pool。
- **LiveHub**：`active()` 在持锁时克隆 5000 条完整结构；`publish_live` 在无订阅者时也构建数据。用 `Arc` 快照/仅在有订阅者时构建。
- **大 Body 路径**：1 MiB 实测 Warden 约 3.08 GB/s，Fluxzy 约 3.81 GB/s；正文文件写入/审计是主要成本。
- **Dashboard 轮询**：15 秒一次约 11 个 DB 查询，无请求序号/取消；live resync 一次拉 5000 行，慢客户端会形成反馈循环。
- **路由未拆包**：初始 JS 478 KB（gzip 137 KB）；heavy views 可动态 import。
- **角色未执行**：`SessionUser.role` 只回显，不参与授权；若创建 viewer/auditor 仍可改 CA/规则。
- **配置持久化未重新 validate**：UI 可写入 `capture_max_bytes < inspect_max_bytes` 等非法组合，重启后 proxy 运行在矛盾配置。
- **Cookie/代理默认值**：UI 默认 HTTP + `Secure=false`；`trusted_proxies` 包含所有 RFC1918，LAN 直连可伪造 `X-Forwarded-For`。
- **迁移/分区无 advisory lock**：多副本同时启动可能迁移/建分区竞争。

## 已验证无问题

- SQL 全部参数绑定；动态表名来自硬编码列表，partition 名经过 `[a-z0-9_]` 校验。
- `/metrics` 在认证 router 内；nginx 未暴露。
- keyset 分页的 `(ts,id)` 游标、方向、`n+1` 截断逻辑一致。
- 迁移文件与版本记录在单事务内，失败可回滚。
- 前端未发现 `v-html`/`innerHTML` XSS sink；Body 以 `application/octet-stream` + CSP sandbox 返回。

## 建议修复顺序

1. 登录锁恢复 + 用户名/密码长度 + 每 IP 限流。
2. Body 下载 `downloadable` + inline 8–64 KiB 404。
3. `match_all` 索引、状态多字节 panic、组引用保护。
4. Retention worker 启动/`metadata_days >= body_days`/bodies 分区 drop。
5. DNS TCP permit、body 收集超时、h2/连接/捕获预算。
6. 最后做规则候选缓存、正则预编译、body worker 并行、Dashboard/live 降载。

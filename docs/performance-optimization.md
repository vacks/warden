# 规则引擎性能优化与基准（2026-11-08）

## 结论

- 新增“客户端网段前缀树”索引：没有 host 条件的 `client_cidrs` / IP 对象组规则不再逐条线性扫描 CIDR。
- 10k 混合规则（含 100 条 IP 组规则 × 100 个 CIDR、200 条 `match_mode=any`、1500 条同 host 路径规则）在规则集确认加载后，透明代理中位吞吐约 **40.5k req/s**，显式代理约 **37.5k req/s**；同机直连基线约 **84k req/s**，透明基线约 **43.3k req/s**。
- 规则开销约 **6%–7%**，p50 从约 0.9 ms 增至约 1.0 ms，全部压测 0 错误、0 超时。
- 基准脚本修复了“规则尚未 reload 就开始压测”的竞态，并新增审计数据隔离开关。

## 索引改动

`crates/warden-rules/src/lib.rs`：

1. 新增 `NetTrie`（IPv4/IPv6 二进制前缀树）。正选的客户端网段规则按网段插入，查询时按客户端 IP 走 32/128 位路径，只收集路径上挂载的规则。
2. 仅对**全局规则桶**启用网段索引。host 精确/通配符桶中的规则已经有 host 这一必要判别条件，若再按 `0.0.0.0/0` 等宽网段索引，会让大量 host 规则进入每次请求的候选集，反而放大开销。
3. 索引前提是规则的所有 `client_cidrs` 均为正选（`invert=false`）；含反向 CIDR 或反向 IP 组的规则仍走 fallback，保证语义不变。
4. 兼容 IPv4-mapped IPv6 客户端地址；同一规则命中多个重叠网段时依赖既有候选排序去重。

新增/更新的测试：

- `client_net_index_matches_listed_sources_with_or_semantics`
- `client_net_index_does_not_expand_host_buckets`
- `inverted_client_net_rules_remain_in_fallback`
- `client_net_index_skips_nonmatching_ip_group_rules`（100 条规则 × 100 个网段，非命中客户端访问 0 条候选）

`cargo test -p warden-rules`：23 passed。

## 基准方法

`tests/perf/run.sh`：

- `wait_for_rules`：轮询 Warden 日志并剥离 ANSI 颜色码，等待实际出现目标规则数后再开始压测。此前固定 `sleep 8` 会在 10k 规则尚未加载时误测成基线。
- 新增 `tests/perf/reset-audit.sql`：只删除 `/perf` 基准流量及其 body metadata，并执行 `VACUUM ANALYZE`。
- `RESET_AUDIT=1`：整轮开始前清理；`RESET_AUDIT_EACH=1`：每个场景前清理，避免前序场景的审计写入影响后序结果。

压测参数：N=100000、C=50、ROUNDS=3、keepalive、Go loadgen 在独立容器内运行。

## 结果

主机空闲、数据库清空、规则集确认加载后：

| 场景 | 中位吞吐 | p50 | 说明 |
|---|---:|---:|---|
| 直连 nginx | 84.4k req/s | 148 µs | 同机基线 |
| 透明代理，无性能规则 | 43.3k req/s | 917 µs | 27 条用户规则 |
| 显式代理，无性能规则 | 40.4k req/s | 953 µs | 27 条用户规则 |
| 透明代理 + 10k 混合规则 | 40.5k req/s | 985 µs | 规则确认加载后 |
| 显式代理 + 10k 混合规则 | 37.5k req/s | 1.07 ms | 50k×2 轮 |

10k 规则相对无规则基线的吞吐损失约 6%–7%。全部场景 `ok` 计数完整、`bad=0`、`err=0`。

## 小 Body inline 到事务明细

已实现：文本类型、完整（未截断）、解码后长度 ≤ `min(preview_bytes, 8 KiB)` 的正文（gzip/deflate/br 会在限额内解码）：

- 不再创建 `bodies` 行；
- 不再创建内容寻址正文文件；
- 完整文本、方向、wire/decoded 大小、Content-Type/Encoding、charset 写入
  `transaction_details.inline_bodies`（JSONB）；压缩正文存的是解码后的预览，原始压缩字节不保存；
- API 详情把 `inline_bodies` 合并进 `bodies` 数组，UI 预览不变，但不显示下载按钮；
- `body_days` 到期时，保留任务会把对应 `transaction_details.inline_bodies` 清空（`body_days` 仍控制正文保留期）；`transaction_details` 本身仍按 `metadata_days` 删除/分区。

实测（主机负载较高，交替跑文本/二进制各两轮）：

- 文本 `/perf.txt`（确认 0 条 `bodies` 行、全部 inline）：47.3k / 43.5k req/s
- 二进制 `/perf`（仍走 `bodies` 行）：43.7k / 38.5k req/s

inline 路径约快 8%–10%，但没有达到空响应的 59k，因为 body tee、JSONB 明细和事务审计仍然存在。

数据库膨胀评估：

- 每个 inline body 最多 8 KiB 预览，每事务最多请求+响应 16 KiB。压缩响应的 **解码后文本** 可能大于 wire 大小，因此数据库增长按解码预览计，但有 8 KiB/方向上限。
- 少一条 `bodies` 行及其索引项、少一个正文文件；但 `transaction_details` 行会变大并可能 TOAST。
- 保留策略不会失效：body 到期通过 UPDATE 清空 `inline_bodies`，metadata 到期由分区删除/按 ts DELETE 处理。UPDATE 会产生死元组，依赖 autovacuum；这是该方案主要的数据库代价。
- 不再产生这类 body 的孤儿行/孤儿文件。

## 环境噪声与注意事项

- 同一轮连续压测累计约 90 万条审计数据后，透明/显式代理可降至约 28k/25k req/s；`RESET_AUDIT_EACH=1` 可消除这一影响。规则本身不是主要瓶颈，瓶颈在审计写入、PostgreSQL autovacuum 与主机磁盘 I/O。
- 主机存储扫描（`Storage.appex` / `ApplicationsStorageExtension`）或桌面应用高负载会显著拉低所有场景的绝对吞吐（包括直连），因此基准必须在空闲主机上运行，并同时记录直连基线。
- 本次开发库清理时发现约 207 万条孤儿 `bodies` 元数据（transaction 已被删除但 body 行仍在），`VACUUM FULL` 后数据库由 3.6 GB 降至 30 MB。生产环境按保留策略最终会清理这些行；若 body 保留天数明显长于 metadata 保留天数，建议后续增加“无对应 transaction 的 body”定期清理或把 body metadata 并入 capture batch。

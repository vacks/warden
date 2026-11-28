# 受控性能 A/B 与瓶颈诊断（2026-11-12）

状态：**性能优化已暂停**。本目录保存 2026-11-11 至 2026-11-12 的受控
A/B 原始日志，供后续优化时复查；结论已同步到
`docs/performance-comprehensive-2026-11-11.md` 的「受控 A/B 复测」和
「剩余优化方向验证」两节。

## 环境

- macOS / OrbStack，arm64。
- Warden release 镜像 `a401cd92a92c`；优化前镜像 `d0dbd32e64d6`。
- PostgreSQL 18.6，Docker Compose。
- Go loadgen（`tests/perf/loadgen`），独立容器，keepalive。
- 测试配置来自 `config/warden.toml`；变体只改以下三个字段：
  - `database.max_connections`：10 或 20
  - `proxy.capture_batch`：1000 或 2000
  - `proxy.audit_spool_queue_bytes`：256 MiB 或 512 MiB

## 关键方法：每轮重置状态

早期连续压测得到过 1.36 / 1.58 GB/s 的“回退”结果。根因不是代码，而是
测试状态污染：多轮 1 MiB 唯一 Body 压测累计留下 **24,729 个、约 25 GiB**
的孤儿对象（审计表已手工 truncate，对象文件仍在）。磁盘占用和写回竞争
会把吞吐压低 20%–40%。

之后的每组测试都执行：

1. 停止 Warden；
2. 删除 `/var/lib/warden/bodies/*` 和 `/var/lib/warden/audit-wal/*`；
3. `TRUNCATE` 全部审计表（stream_messages、streams、bodies、
   transaction_details、transactions、connections、dns_queries），
   `VACUUM ANALYZE`；
4. 用该变体配置启动新容器；
5. 先测直连，再测代理；结束等待 WAL gauge 归零；
6. 至少 3 轮，按回文顺序交错，降低主机漂移偏向某个变体。

所有轮次均为 `body_dropped_total=0`、`audit_spool_dropped_total=0`。

## 主要结果

### 代码优化 vs 优化前镜像

1 MiB 唯一 Body（直连 2.61–3.00 GB/s）：

| 版本 | 各轮 GB/s | 中位 | 相对直连 |
|---|---|---:|---:|
| 优化前镜像 | 1.52 / 2.04 / 1.79 | 1.79 | 62% |
| 当前代码 + 旧配置 | 2.26 / 2.18 / 2.51 | 2.26 | 78% |
| 当前代码 + 新配置 | 2.21 / 2.23 / 2.39 | 2.23 | 76% |

代码优化中位 **+26%**；配置调整没有额外收益，也没有回退。

| 场景 | 优化前镜像 | 当前代码旧配置 / 新配置 |
|---|---:|---:|
| 3 B 显式代理 | 44.5k req/s | 46.6k / 45.7k req/s |
| 文本 inline | 46.0k req/s | 47.0k / 48.6k req/s |
| 8 MiB 唯一 Body | 2.27 GB/s | 2.38 / 2.38 GB/s |

3 B / 文本 / 8 MiB 差异在噪声内。优化前镜像每次 40k 请求写入约 4.1 万条
`bodies` 行/对象；当前代码把 ≤8 KiB 二进制 inline，`bodies` 接近 0，吞吐
不变，收益是减少写放大和存储行数。

### 配置项单独与组合

1 MiB 唯一 Body，各 5 轮：

| 配置 | 中位 GB/s | 每 2,100 Body 转入 WAL 数 |
|---|---:|---:|
| 旧配置 pool10/batch1000/queue256 | 2.09 | 434–799 |
| ALL pool20/batch2000/queue512 | 2.01 | 590–805 |
| batch2000 | 2.14 | 500–798 |
| pool20 | 2.30 | 445–804 |
| queue512 | 2.09 | 621–789 |

中位差在 ±10% 内、范围大量重叠。`batch2000` 只观察到 Capture 队列满转
WAL 次数下降（约 79k 行中 2.5k–4.3k → 0.2k–2.9k），吞吐不变。

### 停库降级：3 B 瓶颈定位

每组先测直连，再测正常代理；降级组停止 PostgreSQL，触发 failed batch
进入 degraded，再跑同样的 40k 请求；结束后重启数据库并等待 WAL 重放。

| 轮次 | 直连 req/s | 正常代理 | 正常/直连 | 降级代理 | 降级/直连 |
|---|---:|---:|---:|---:|---:|
| 1 | 67.7k | 51.6k | 76.2% | 57.2k | 75.2% |
| 2 | 74.2k | 51.4k | 69.4% | 55.5k | 72.4% |
| 3 | 71.3k | 50.2k | 70.4% | 56.7k | 80.9% |
| 4 | 79.0k | 49.2k | 62.3% | 51.7k | 71.2% |

- 正常代理中位 50.8k，降级中位 56.1k，绝对提升约 9%；按直连归一化后只高
  约 5 个百分点（69.6% → 74.9%）。
- 4 次降级运行的 `transactions` 都是 **40,700**，正好等于 40,000 正式请求
  + 500 warmup + 200 触发请求；0 丢弃，WAL 最终清空。
- 即使完全移除 PostgreSQL 写入，代理也只有直连的 72%–81%。数据库/索引/
  并行 Capture 优化的上限约 5%–9%，剩余差距在代理热路径。

### Body buffer budget 256 vs 512 MiB

1 MiB 唯一 Body，3 轮交错，每轮 2,100 Body：

| buffer budget | 各轮 GB/s | 中位 | 转入 WAL 数 |
|---|---:|---:|---:|
| 256 MiB（默认） | 1.86 / 2.08 / 2.52 | 2.08 | 340–519 |
| 512 MiB | 1.73 / 2.07 / 2.50 | 2.07 | 497–751 |

没有收益，保持 256 MiB。预算只决定能积压多少未处理 Body，不改变后台
哈希/对象写入/DB 的处理速率；更大的积压最终仍会溢出，还多占内存。

## 决策记录

1. 保留全部代码优化；不因早期噪声回退。
2. 保留 pool20 / batch2000 / queue512，但不把它们视为吞吐收益；若 NAS
   内存紧张，pool/queue 可单独调回。
3. 保持 `buffer_budget_bytes=268435456`（256 MiB）。
4. 暂不再做 DB 索引、Capture 并行写等优化：停库诊断显示上限只有 5%–9%。
5. 若未来 3 B 成为硬指标，先做代理热路径 CPU profile；若大 Body 成为硬
   指标，优先评估“溢出时只 spool 已准备的元数据”。

## 日志文件

| 文件 | 内容 |
|---|---|
| `ab-old.log` | 优化前镜像 + 旧配置（早期，未重置状态） |
| `ab-code-oldcfg.log` | 当前代码 + 旧配置（早期） |
| `ab-all.log`、`ab-all2.log` | 全优化配置（早期 / 重复） |
| `ab-v2.log`、`ab-v3.log`、`ab-v4.log` | 单配置变体（早期） |
| `ab-matrix.log`、`ab-matrix2.log` | 重置状态后的 1 MiB 配置矩阵 |
| `ab-oldcfg-clean.log` | 重置状态后的旧配置基线 |
| `ab-small.log` | 3 B / 文本 inline 配置矩阵 |
| `ab-code.log` | 优化前镜像 vs 当前代码（3 B、文本、1 MiB 唯一） |
| `ab-8m.log` | 8 MiB 唯一 Body 代码对比 |
| `ab-diag.log`、`ab-diag2.log` | 正常 vs 停库降级诊断 |
| `ab-buffer.log` | buffer budget 256 vs 512 MiB |
| `e2e-final.log` | 最终 E2E（65 passed / 0 failed） |

## 复现要点

```bash
# 3 B / 文本 / 10k 规则
N=20000 C=50 ROUNDS=2 WARMUP=500 MODE=all tests/perf/run.sh

# 1 MiB 唯一 Body
docker run --rm --network warden_warden_net \
  -v "$PWD/tests/perf/loadgen:/bench" -w /bench golang:1.27 \
  go run main.go -n 1000 -c 50 -rounds 2 -warmup 100 \
  -url 'http://origin:8080/unique?size=1048576' \
  -proxy http://warden:8080
```

注意：运行前按上文重置对象目录和审计表；否则结论不可比。

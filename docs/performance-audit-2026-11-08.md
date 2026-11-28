# 修复后性能复审（2026-11-08）

## 原则

- 审计完整性优先：**任何请求的审计行和 Body 捕获都不能因为性能保护而被跳过**。
- 性能优化只能减少开销，不能减少审计内容。
- 只保留 admin 角色，不新增 viewer/auditor 授权功能。
- 所有热路径变更必须有计时数据。

## 无审计损失验证

本轮明确撤回了两个错误方案：

1. **撤回 capture slot 跳过捕获**：不再因为并发槽位不足而跳过 body。
2. **撤回 viewer/auditor 角色授权**：Warden 仍只有 admin。

当前 proxy 对每个请求仍执行：

- transaction + details 审计；
- request/response body tee；
- BodyStorage 入队/落库（允许 backpressure 丢弃时仍计 drop 指标，但不因新增的 capture slot 逻辑主动跳过）；
- Live/连接审计。

## 热路径变更审计

| 变更 | 热路径影响 | 结论 |
|---|---|---|
| 请求/响应完成屏障 | GET/HEAD 不分配 barrier；仅 POST/PUT 等可能有 body 的方法分配 | GET 基准无额外分配 |
| Body error 回调 | 不再为每个响应分配 `Arc<Mutex<Option<String>>>`；错误通过 `FnOnce(Option<String>)` 传递 | 净减少分配 |
| download 字段 | 仅详情 API 序列化时增加一个 bool | 非转发热路径 |
| `bodies_for_transaction` 加 ts | 详情查询改为单分区 | 提升 |
| retention 分批/advisory lock | 后台任务，不在请求路径 | 不影响转发 |
| orphan body 扫描 | 启动 + 每 6 小时后台任务 | 不影响转发 |
| DNS policy revision | 每 5 秒从全量编译降为一次 revision 查询 | 提升 |
| DNS cache generation | 未命中路径一次 atomic 读 | 可忽略 |
| inline quota CAS | 仅 inline body 路径一次 CAS | 可忽略 |
| h2 流/header 限制、连接 semaphore | 每连接一次 permit/atomic | 可忽略 |
| 前端动态 import | 首包 478 KB → ~258 KB | 提升 |
| Live resync 5000→1000 | 慢客户端重连少拉 80% | 提升 |

## 本轮基准

同一台 Mac / OrbStack，主机负载高且波动；只比较同轮直连/代理和修复前后趋势。

| 场景 | 结果 | 说明 |
|---|---:|---|
| GET 3 B，显式代理 | 46.6k req/s | p50 832 µs，0 错误 |
| GET 3 B，透明代理 | 41.6k req/s | p50 970 µs，0 错误 |
| POST 1 KiB，直连 origin | 24.2k req/s | Python aiohttp 基线 |
| POST 1 KiB，Warden | 27.7k req/s | 0 错误；请求完成屏障未造成下降 |
| 1 MiB，Warden | 3.16 GB/s | p50 4.23 ms |
| 10k 混合规则，透明 | 40.8k req/s | p50 949 µs，0 错误 |

说明：

- POST 代理高于同轮直连是 origin（Python aiohttp）成为瓶颈，不是代理加速。
- GET 3 B 在不同轮次约 39k–50k 波动，取决于主机负载；本轮 46.6k 与历史区间一致。
- 10k 规则约 40.8k，说明规则引擎和本次修复没有明显回退。

## 极端内存估算（第 5 项，待决策）

当前默认值：

- `capture_max_bytes`：8 MiB / 方向
- `stream_capture_max_bytes`：8 MiB / 方向
- 每事务最坏 request + response：16 MiB
- HTTP/2：`max_concurrent_streams=256` / 连接
- 全局连接上限：4096

理论最坏值：

| 场景 | 计算 | 内存 |
|---|---|---:|
| 1 条 HTTP/1.1 连接 | 1 × 16 MiB | 16 MiB |
| 4096 条 HTTP/1.1 连接 | 4096 × 16 MiB | **64 GiB** |
| 1 条 h2 连接 | 256 × 16 MiB | **4 GiB** |
| 16 条 h2 连接 | 16 × 4 GiB | **64 GiB** |
| 4096 条 h2 连接（理论上限） | 4096 × 256 × 16 MiB | **16 TiB** |

这里只算 body capture，不含 TLS/h2 帧、任务、审计队列、规则集；实际值取决于真实 body 大小，只有发送 8 MiB body 的并发流才会接近上限。`buffer_budget` 256 MiB 只限制已入队 body，不限制尚未完成的 active capture。

为什么要限制：NAS 常见 8–32 GiB 内存；几条并发 8 MiB body 的 h2 连接就能触发 OOM，审计网关被 OOM kill 比慢更严重。

不能用的方案：按 slot 跳过捕获（会丢审计）。可选方案：

1. **backpressure**：捕获预算耗尽时暂停读取 body，等预算释放；审计完整，但会降速/增加延迟。
2. **落盘 spool**：body 超过阈值后直接流式写临时正文文件，内存只保留预览；审计完整，增加磁盘 I/O，但也能改善大 Body 性能。
3. 降低 `capture_max_bytes`：实现最简单，但超过阈值的正文不再完整，不适合审计系统。

建议选 2（落盘 spool），它同时符合“不丢审计”和“大 Body 性能优化”。

## 仍需注意

- **大 Body**：1 MiB 仍受 `bodies` 行 + 正文文件写入限制；惰性解压移除后台整条 body 克隆后，本轮 1 MiB 代理达到同轮直连的 99%（3.29 vs 3.32 GB/s）。详见 `docs/performance-lazy-body-2026-11-09.md`。
- **解压**：捕获/落库阶段不再解压；只有打开事务详情时按上限解码预览。小 gzip 文本仍 inline 并即时解码，避免额外 `bodies` 行。
- **无 capture slot 跳过**已移除；高并发时内存仍由 h2 256 流、连接上限和每 body 8 MB 限制共同约束。若需要进一步限制内存，只能做 backpressure（会降速）或落盘 spool，不能丢审计。
- TLS RSA 改为后台 key pool，冷启动不再在常见 handshake 路径生成 RSA key；池空时仍有同步兜底。
- Dashboard 增加 2 秒短缓存，降低多标签页重复查询；请求侧 body 错误已接入 transaction error。
- 周期 orphan GC 每 6 小时执行一次。

## 复现

```bash
# GET / POST / 大 Body
docker run --rm --network warden_warden_net \
  -v "$PWD/tests/perf/loadgen:/bench" -w /bench golang:1.27 \
  go run main.go -n 50000 -c 50 -rounds 3 \
  -url http://static:80/perf -proxy http://warden:8080

docker run --rm --network warden_warden_net \
  -v "$PWD/tests/perf/loadgen:/bench" -w /bench golang:1.27 \
  go run main.go -n 20000 -c 50 -rounds 2 \
  -method POST -body 1024 -url http://origin:8080/echo-body \
  -proxy http://warden:8080
```

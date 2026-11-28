# Body 惰性解压（2026-11-09）

## 目标

- 捕获和落库阶段尽量不做解压、不做解密。
- 只有管理员打开某条记录的 Body 详情时才生成可读预览。
- 审计内容不减少：原始 wire bytes 仍然完整落盘（受 `capture_max_bytes` 约束），预览只是按需生成。

## TLS 解密不能惰性化

MITM 必须在连接建立时完成 TLS 握手并解密应用数据，否则无法解析 HTTP 请求/响应、执行规则和记录审计。所谓“查看时再解密”在代理网关里不可行：

- 不终止 TLS 就只能 relay，只有连接元数据，没有 HTTP body；
- 抓取 TLS 密钥日志再离线解密会引入密钥管理、客户端密钥协商和存储问题，且对 pinning/双向认证无效。

因此本次只把 **HTTP Content-Encoding 解压** 改为惰性；TLS 仍然在 MITM 路径实时解密。

## 实现

- `crates/warden-core/src/body.rs`：共享 gzip/deflate/br 解码器，统一上限与压缩比保护。
- `crates/warden-proxy/src/body_store.rs`：
  - `prepare_event` 不再解码，也不再把未压缩 body `clone()` 一份；
  - 原始字节按 SHA-256 内容寻址写入正文文件；
  - 未压缩 body 的 `decoded_size` 直接取捕获长度，压缩 body 暂为 `NULL`；
  - 只有 ≤ 8 KiB 的未压缩文本 inline 到 `transaction_details`（无解码）；
  - gzip/br/deflate 的小文本仍走原有 inline 预览，避免为小响应额外建 `bodies` 行。
- `crates/warden-api/src/lib.rs`：
  - 事务详情和 `/api/v1/bodies/{id}` 在 `preview IS NULL`、文本类型、有正文文件时读取原始对象；
  - 按 `min(inspect_max_bytes, max_decoded_bytes, wire_size × max_compression_ratio)` 解码；
  - 只返回前 `preview_bytes` 字符，解码被截断时返回 `truncated=true`；
  - 解码结果不写回数据库，避免查看行为产生额外写放大。
- 规则正文改写仍然在命中 rewrite 规则时同步解码，受 `rewrite_max_bytes` 限制；这与审计预览无关。

## 效果

同机 OrbStack、release 镜像、Go loadgen、keepalive、50 并发、3 轮：

| 场景 | 修复前 | 修复后 | 说明 |
|---|---:|---:|---|
| 1 MiB 响应，直连 | 3.96 GB/s（历史） | 3.32 GB/s（本轮） | 主机负载不同，不能直接比绝对值 |
| 1 MiB 响应，Warden | 3.08 GB/s（历史） | 3.29 GB/s（本轮） | 本轮达到同轮直连的 **99%** |
| 3 B 响应，直连 | 81.1k req/s（历史） | 70.6k req/s（本轮） | 主机负载不同 |
| 3 B 响应，Warden | 46.8k req/s（历史） | 44.8k req/s（本轮） | 同轮直连的 63% |

关键收益：

- 1 MiB 路径不再为每个 body 复制一份完整 `Vec`，对象写入与转发并行，代理/直连比从约 78%–80% 提升到接近 100%；
- 压缩响应不再在后台写入线程解压，节省 CPU，并让 body worker 更快排空队列；
- `bodies.preview` 不再为压缩/大 body 保存 64 KiB 文本，降低 PG 体积和写放大；
- 查看详情时最多解码 `inspect_max_bytes`（默认 2 MiB），不会因为用户打开一条记录而解压 8 MiB 或触发解压炸弹。

## 二进制正文捕获策略

新增三个系统设置（Web 设置页“系统设置 → Body”）：

| 设置 | 默认 | 说明 |
|---|---:|---|
| `binary_capture_max_bytes` | 0（关闭） | 二进制正文阈值；超过后按下方策略处理 |
| `binary_prefix_bytes` | 4096 | 超限后保留的文件头字节数；`0` 表示只存元数据，不写正文文件 |
| `binary_full_capture_types` | 空 | 始终完整捕获的 MIME，逗号分隔，支持 `application/zip*` 前缀通配 |

行为：

- 仅当 `Content-Type` 明确为非文本时生效；缺失/未知类型不截断；
- SSE、WebSocket、gRPC 使用各自的流式上限，不受此设置影响；
- 已知 `Content-Length` 超过阈值时直接只捕获前缀，避免先缓冲阈值；
- chunked/h2 未知长度时最多缓冲到阈值，确认超限后裁剪为前缀；
- 前缀为 `0`：写 `bodies` 元数据，`omitted=true`、`skip_reason=binary_size`，不写正文文件、不可下载；
- 前缀大于 `0`：写前缀对象，`truncated=true`、`skip_reason=binary_prefix`，UI 标记“仅保留文件头”，明确不是完整文件；
- 在 `binary_full_capture_types` 中的类型不受阈值影响，仍完整捕获（受 `capture_max_bytes` 限制）；
- 客户端始终收到完整文件，截断只发生在审计存储侧。

实测：`/binary` 返回 16 KiB `application/octet-stream`：
- 阈值 1 KiB、前缀 1 KiB：`wire_size=16384`、`truncated=true`，对象 1024 字节；
- 阈值 1 MiB、前缀 0：`omitted=true`、`skip_reason=binary_size`，无对象；
- MIME 加入 allowlist 后：8 MiB 对象完整保存（受 8 MiB 捕获上限）。

8 MiB `application/octet-stream` 单连接下载（本机高速链路，`c=1`）：

| 配置 | 吞吐 | 相对直连 |
|---|---:|---:|
| 直连 | 5.14 GB/s | 100% |
| 关闭（沿用 8 MiB 捕获） | 3.15 GB/s | 61% |
| 前缀 1 MiB | 3.93 GB/s | 76% |
| 前缀 256 KiB | 4.16 GB/s | 81% |

前缀 1 MiB 比关闭快约 24%，256 KiB 快约 32%。前缀为 0（元数据-only）会进一步接近直连；互联网/千兆链路下相对提升会小得多，但磁盘写入和内存占用仍按比例下降。

## 验证

- `cargo test --workspace`：65 passed / 0 failed。
- `cargo clippy --workspace --all-targets -- -D warnings`：通过。
- E2E：65 passed / 0 failed。
- 手工验证：
  - 1 MiB 未压缩文本：DB 中 `preview IS NULL`，详情 API 返回 65,536 字符预览；
  - 1 MiB 解码后的 gzip 文本：DB 中 `preview IS NULL`、`decoded_size IS NULL`，详情 API 按压缩比上限解码并返回 `truncated=true`；
  - 小 gzip 文本仍走 inline，详情预览正常。

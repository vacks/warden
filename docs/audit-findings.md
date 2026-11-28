# 全面审计问题清单

日期：2026-11-06
状态：**待逐项复核；确认仍存在后修复。**
范围：三份只读审计报告（数据面、API/UI、需求/部署）与本地静态核查。

> 说明：本文件记录的是审计发现，不代表已修复。规则模块与 DNS 模块将按新的产品要求优先重构，重构完成后需重新逐项核实。

## P0：阻断“全部完成”的问题

| # | 模块 | 问题 | 位置 | 复核状态 |
|---|---|---|---|---|
| 1 | 规则 | `stream` 阶段规则无任何运行时调用点，保存后永远不生效 | `crates/warden-rules/src/lib.rs` | 已修复：WS/SSE/gRPC 建立时执行 |
| 2 | 流审计 | gRPC/SSE 没有 `streams`/`stream_messages`、`grpc_status` 记录，只有 WebSocket 一条字节元数据 | `crates/warden-proxy/src/forward.rs` | 部分修复：streams 元数据、消息计数、grpc-status 已记录；`stream_messages` 逐条消息仍不落库 |
| 3 | 流审计 | HTTP/gRPC trailers 永远不落库（硬编码 `trailers: None`） | `forward.rs` | 已修复：请求/响应 trailers 均落库 |
| 4 | 规则 UI | 编辑规则固定基础模式，会静默丢弃 headers/CIDR/组/端口等字段；空 match 会变成全局规则 | `web/src/views/RulesView.vue` | 已修复 |
| 5 | 规则 API | 保存时只校验 phase/action，不校验 match；非法规则入库后被静默跳过 | `crates/warden-api/src/lib.rs` | 已修复 |
| 6 | Body | 内容寻址正文文件被多行共享，保留任务按过期行直接删文件，会误删未过期引用 | `crates/warden-store/src/body.rs`、`crates/warden-bin/src/main.rs` | 已修复：仅删除无引用正文文件 |
| 7 | Body | 正文文件非原子写入；去重只检查文件存在，崩溃后半截文件永久损坏 | `crates/warden-proxy/src/body_store.rs` | 已修复：临时文件 + rename，校验长度 |
| 8 | 代理 | 代理出站使用系统 DNS，不使用 Warden 的 direct/proxy 上下文、缓存、策略或 egress 绑定 | `crates/warden-proxy/src/lib.rs`、`forward.rs` | 已修复：代理/relay/WS 统一走共享 DnsResolver（上游、缓存、egress、single-flight、负缓存） |
| 9 | TLS | 任意 TLS 握手失败都全局 bypass 该 SNI 10 分钟，任意客户端可制造审计逃逸 | `crates/warden-proxy/src/lib.rs` | 已修复：bypass 按客户端 IP + SNI 隔离 |
| 10 | 规则 | 运行期 host 未规范化，大小写/末尾点可绕过规则；明文 80 不执行 connect 规则 | `crates/warden-rules/src/lib.rs`、`proxy` | 已修复：host 规范化；明文 80 也执行 connect 阶段 block/reset |
| 11 | DNS | Proxy 策略下 `ANY` 等类型会走上游并可能返回真实 IP；无客户端 ACL/限速/ANY 拒绝 | `crates/warden-dns/src/lib.rs`、`docker-compose.yml` | 部分修复：ANY/SVCB/HTTPS 已抑制；ACL/限速未做 |
| 12 | DNS | fail-closed 只覆盖客户端查询失败，没有代理健康信号，也没有 fail-open 配置 | `crates/warden-dns/src/lib.rs` | 部分修复：fail-open 开关、负缓存、单飞已实现；主动健康检查仍缺 |
| 13 | 部署 | `unified_egress` 没有在 Compose 中落地（无 macvlan/gw_priority/固定出口 IP），设置页也不能切换模式 | `docker-compose.yml`、`docs/nas-deployment.md` | 已修复：设置页可切换；新增 macvlan overlay 模板与示例 env |
| 14 | 证书 | 上传 intermediate CA 时，叶证书链缺少签发 intermediate | `crates/warden-tls/src/signer.rs` | 已确认：上传链会随叶证书下发 |
| 15 | 记账 | 所有连接 `server_port` 恒写 443，CONNECT/SOCKS5/非 443 端口记录错误 | `crates/warden-proxy/src/lib.rs` | 已修复 |
| 16 | Body | `inspect_max_bytes`/`rewrite_max_bytes`/解压相关配置未实现；压缩正文无预览，`decoded_size` 恒空 | `crates/warden-core`、`body_store.rs` | 已修复：gzip/deflate/br 解压预览、decoded_size、检查/改写上限、压缩比限制 |
| 17 | 连接 | WebSocket 升级后连接行在隧道结束前写入，`connections.bytes_*` 严重偏低 | `crates/warden-proxy/src/lib.rs`、`forward.rs` | 已修复：升级隧道结束后再快照字节 |
| 18 | UI | 会话过期后没有全局 401 处理，页面只报错不跳登录；下载链接会把 SPA 导航到 JSON 错误页 | `web/src/lib/api.ts`、router | 部分修复：全局 401 已跳登录；下载链接仍为直链 |
| 19 | 认证 | 登录锁定按用户名计数，匿名者可反复锁死唯一管理员；map 无上限 | `crates/warden-api/src/auth.rs` | 已修复：按 IP + 用户名，1 小时清理 |
| 20 | CI | 没有 buildx/QEMU 双架构构建；没有 PostgreSQL/Compose 集成测试 | `.github/workflows/ci.yml` | 已修复：buildx/QEMU + PostgreSQL 服务 + store 集成测试 |

## P1：正确性 / 安全 / 性能

- 规则 host 索引当前每次请求 clone + sort，1 万条 host 规则会产生不必要分配与排序。
- 规则 reload 每 5 秒无条件重新编译全部规则；规则数大时浪费 CPU。
- `reset` 实际返回 HTTP 错误响应，不是 TCP RST；gRPC 阻断不做 trailers-only 响应。
- `ip_groups` 被当作客户端 CIDR，语义与“目标 IP 组”混淆。
- connect 阶段没有目标 IP；request/response 没有 body 匹配。
- DNS 策略已索引；缓存已有 single-flight、负缓存、TTL 递减。
- DNS 上游已绑定 `egress_ip`；DoH/DoT 端点每 5 分钟重新解析；仍无主动健康检查。
- DNS 每个 UDP 包无界 spawn，缺少并发上限；ANY 未拒绝。
- Body 在途捕获没有全局限额；DB 批量写失败整批丢弃。
- 连接记录没有 client_ip/端口等字段的完整 UI 展示；流没有详情页。
- 规则/DNS 服务端错误原为英文文本；已由前端统一映射为中文，日期/数字仍不跟随界面语言。
- 弹窗已加焦点陷阱/滚动锁定/安全区；移动端输入 16px。
- `/metrics` 已认证；500 错误已脱敏；管理审计已带来源 IP。
- WebSocket 上游已使用域名证书 mTLS；h2 WebSocket（RFC8441）仍不支持。
- Alt-Svc 已在代理响应中剥离；Compose 端口可通过环境变量限制绑定地址。
- Compose web 没有 healthcheck；默认发布 53/443/80/8443 到所有接口。

## P2：文档 / 一致性

- 架构文档已改为实际使用的技术栈（Vue Router、自绘图表、自建 i18n）；仍保留部分“后续里程碑”说明。
- 架构/ADR 对“上游 mTLS”存在互相矛盾的描述。
- 规则/DNS DSL 文档的匹配结构、动作与实现不一致。
- 分页已改为 keyset 游标；文档同步。
- `docs/schema.sql` 仍是设计稿口吻，迁移才是事实源。
- 没有 LICENSE 文件（README 写 TBD）。

## 本轮重构必须满足的新要求

### 规则模块

1. UI 明确分区：匹配条件 / 执行动作，不再混排。
2. 按需添加匹配条件，支持至少：
   - 域名（equals / contains / starts / ends / regex / wildcard）
   - 主机:端口
   - URL 路径
   - 完整 URL
   - 查询参数（名称/值/存在/操作符）
   - 请求方法
   - 请求头
   - 响应头
   - 状态码（精确/范围/类别）
   - 内容类型
   - 客户端 IP/CIDR、scheme、目标端口
   - 域名组 / IP 组引用
3. Header 改写、动作参数使用键值行/选择框，不以 JSON 作为主配置方式。
4. 规则保存前严格校验；编辑不得丢失未展示字段。
5. host 规则索引化；1 万条以上 host 规则不应产生按请求的全局克隆/排序开销；规则未变化时跳过重编译。

### DNS 模块

1. UI 必须能查看、添加、删除、修改上游 DNS（system/UDP/TCP/DoH/DoT），运行时生效，无需重启。
2. 策略匹配使用便利的文本/选择控件，不使用 JSON：域名一行一个，支持 exact/wildcard/操作符；CIDR 一行一个；qtype 多选。
3. 策略 exact/suffix/global 索引化，避免逐条线性扫描；保持缓存、审计与 fail-closed 语义。
4. 高并发下不得无界 spawn/无界等待；需要有并发边界。

## 2026-11-06 规则/DNS 重构已处理

- 规则 UI 改为“匹配条件 / 执行动作”分区，按需添加条件，不再使用 JSON 作为主编辑方式；编辑不再丢弃未展示字段。
- 规则支持域名、host:port、path、完整 URL、query、method、request/response header、status、content-type、client CIDR、scheme、port、HTTP version、domain/IP 组。
- 文本操作符 equals/contains/prefix/suffix/regex；域名支持 wildcard；状态码支持 `4xx` 与 `500-599`。
- 规则保存前服务端编译校验，空 match（且无 `all:true`）拒绝；动作按阶段限制。
- 规则 host 精确/通配符索引，候选按 priority 合并，不再每请求 clone/sort 全量规则；新增 10k host 规则测试。
- 规则集版本未变化时跳过重编译。
- `stream` 阶段规则在 WebSocket/SSE/gRPC 流建立时执行（阻塞/允许），不再完全无调用点。
- DNS UI 新增上游 DNS 管理（system/UDP/TCP/DoH/DoT），保存后运行时热切换 resolver。
- DNS 策略 UI 改为域名文本（一行一个，支持 `*.`、`contains:`、`prefix:`、`suffix:`、`regex:`）、CIDR 文本、qtype 多选；动作参数使用输入框。
- DNS policy 保存时校验未知字段、非法 qtype/redirect 参数；exact/wildcard/global 索引与 priority 合并。
- DNS Proxy/Redirect 对 ANY/SVCB/HTTPS 返回 NODATA，避免绕过拿到真实地址。
- DNS UDP/TCP 查询加入并发上限；缓存命中递减 TTL。

**仍未处理（继续保留在清单中）**：代理出站使用系统解析器、Body 解压/检查改写、gRPC/SSE streams/trailers、WebSocket 升级字节记账、统一出口 Compose 模板、多架构 CI、下载链接 401、明文 80 的 connect 阶段动作等。

## 2026-11-06 第二轮复核与补充修复

已修复/改进：

- TLS 握手失败 bypass 从“全局 SNI”改为“客户端 IP + SNI”，避免任意客户端让所有设备绕过审计。
- Body 保留改为在删除过期行后，仅删除没有任何剩余行引用的内容对象；对象写入改为同目录临时文件 + rename，并校验已存在文件的长度。
- 连接审计的 `server_port` 不再恒为 443；TLS/relay/SOCKS/HTTP 路径传入实际目标端口。
- 登录失败锁定改为按 `客户端 IP + 用户名` 计数，并对 map 做定期清理，避免匿名者锁死唯一管理员或无限增长。
- 管理 UI 增加全局 401 处理：会话过期后跳转登录并保留 redirect。
- `/metrics` 从公开路由移入认证路由。
- 弹窗增加焦点陷阱、滚动锁定与移动端安全区；移动端输入框提升到 16px，避免 iOS 自动缩放。
- Compose 为 web 容器增加 healthcheck。
- 流量/连接/流/DNS 查询全部改为 keyset 游标分页；前端提供上一页/下一页与每页条数，自动刷新仅作用于第一页。
- DNS 上游新增 `parallel` / `load_balance` / `sequential` 三种策略，审计记录实际胜出上游。
- 系统设置新增数据库持久化与 Web 编辑：部署模式、代理应答 IP、出口 IP、捕获/预览/每日配额、会话有效期、Secure Cookie；保存后提示重启生效。
- 操作成功/失败统一使用 toast，不再在列表上方插入会撑高布局的横幅。
- SSE/gRPC 响应结束时写入 `streams` 元数据（协议、主机、路径、状态、字节数）；响应 trailers 落库；WebSocket 连接字节改为隧道结束后再记录。
- DNS 上游 socket 绑定 `egress_ip`。
- CI 增加 buildx/QEMU 的 amd64 + arm64 镜像构建。

复核结论：此前 P0/P1 大部分已修复。仍明确保留的限制：DNS 上游没有主动健康检查；`stream_messages` 不落逐条消息，只记录聚合；h2 WebSocket（RFC8441）不支持；规则不支持请求/响应正文匹配，connect 阶段没有目标 IP；HTTP request 阶段的 `reset` 只能返回错误响应，TCP RST 仅用于 TLS/SOCKS connect 阶段；服务端 API 原始错误文本仍为英文，前端已统一映射为中文。

## 2026-11-07 第三轮修复

- 代理出站、relay、SOCKS、TLS 透明转发统一使用共享 `DnsResolver`，走 Warden 配置的上游、缓存、egress、并行/轮询/顺序策略、single-flight 与负缓存。
- DNS 新增客户端 CIDR ACL、每客户端 QPS 限速、fail-open 系统解析回退、负缓存 TTL、DoH/DoT 端点定期重解析。
- Body 支持 gzip/deflate/br 解压预览、`decoded_size`、检查上限、改写响应正文上限、压缩比限制；Body 保留改为事务内二次引用检查（修复共享对象误删）。
- 请求/响应 trailers 均落库；SSE/gRPC 写 `streams` 元数据，记录消息计数与 `grpc-status`；gRPC 阻断返回 trailers-only。
- WebSocket 隧道结束后再写连接字节；WS 上游使用域名证书 mTLS；上游 DNS 使用共享解析器。
- 明文 80 执行 connect 阶段 block/reset；connect 的 reset 在 TLS/SOCKS 路径设置 SO_LINGER 发送 RST。
- 响应剥离 `Alt-Svc`，避免客户端绕到未审计的 HTTP/3。
- 管理审计通过 task-local 注入客户端 IP；下载接口改为 fetch blob，401 会跳登录。
- 流量 Body 显示 decoded size / decode 失败原因；连接列表增加客户端地址；流列表增加详情弹窗。
- 新增 `deploy/docker-compose.unified-egress.yml` 与示例 env；Compose 监听绑定地址可通过环境变量限制。
- 新增 PostgreSQL 集成测试（keyset 分页、共享 Body 文件保留）并接入 CI；CI 增加 buildx/QEMU 双架构镜像构建。

## 2026-11-07 第四轮交互修复

- 规则新增 `mock` 动作：request 阶段直接返回指定 status/body/headers。
- 规则改写新增 `request_body` / `response_body` 整体替换与 `request_body_replace` / `response_body_replace` 正则/字面替换；支持 gzip/deflate/br 解压后改写，受 `rewrite_max_bytes` 限制，流式正文跳过缓冲改写。
- CA 新增删除接口与 UI，删除激活 CA 后自动回退 relay 并立即刷新 signer。
- 证书页明确区分“向客户端出示的 Pinning 证书”和“向服务端出示的 mTLS 客户端证书”，并加入方向说明。
- 移除列表行 hover 背景色；新增条件默认未选择，未选条件时禁用“添加条件”；规则保存错误改为 toast + 底部内联提示。
- 捕获限制的单位换算移到字段标题右侧，减少页面高度。
- 概览移除“在线”大标题，压缩 hero 排版。
- 规则动作按类型设置默认提示：mock 状态码提示 200，block 403，redirect 302；切换动作会清空旧状态码。
- mock/block 与请求/响应正文改写支持直接选择或输入 `Content-Type`，无需手动添加 Header。
- 所有新增/编辑弹窗的保存/取消移到标题栏右侧；错误提示固定在标题栏下方，避免滚动后看不到。

## 2026-11-07 第五轮：错误提示中文化

- 新增 `web/src/lib/server-errors.ts`：在 `api()` / `downloadFile()` 抛出错误前统一翻译服务端消息；覆盖规则、对象组、DNS、证书、认证、系统设置、保留策略、分页与 Body 错误。
- 未知服务端错误不再直接显示英文，按 HTTP 状态回退为中文通用提示，并在控制台保留原始消息便于排查。
- 规则保存增加“条件行必须填写”和“构建后的 match 必须包含有效条件”校验，避免把空条件提交到后端。
- 出口检测、连接关闭原因、Body 跳过原因、DNS 动作与流详情字段改为中文标签。
- 证书 404 区分 CA 与域名证书（新增 `CaError::HostCertNotFound`），错误提示不再误报为 CA 不存在。
- 弹窗错误条在修改任意字段后自动清除，且不再同时弹出右下角 toast。
- 规则列表匹配摘要改为“条件类型 + 运算符 + 值”（如“路径 等于 /v1”“请求头 authorization 包含 Bearer”），并补全 URL、查询参数、Header、内容类型、状态码、客户端 CIDR、对象组、端口、HTTP 版本等条件；阶段、动作与运算符同步中文化。

## 2026-11-07 第六轮：全部条件支持反向匹配

- 规则 UI 为每种条件提供统一“反向匹配”开关；编辑已保存规则时会恢复各条件的 `invert`。
- 后端所有匹配器支持 `invert`：域名、域名:端口、URL/路径、查询参数、方法、请求/响应 Header、状态码、Content-Type、客户端 CIDR、域名组、IP 组、协议、端口、HTTP 版本。
- 纯值列表条件使用 `{value, invert:true}`，对象组使用 `{name, invert:true}`；旧格式字符串/数字保持兼容。
- 反向域名与域名组条件不参与主机索引，含反向条件的规则进入全局索引，避免漏匹配。
- 反向 Header/查询参数条件在值不存在时成立；反向 Content-Type/状态码条件在对应值缺失时成立。
- 列表摘要显示“不等于/不包含/开头不是/结尾不是/不匹配正则/不存在”等反向运算符。
- 新增单元测试覆盖全条件反向匹配、响应状态/响应头反向、反向对象组不匹配成员，共 10 个规则测试通过。

## 2026-11-07 第七轮：固定选项与条件关系

- 规则编辑器将固定值字段改为直接选择：HTTP 方法、状态类/常见状态码、协议、HTTP 版本、动作状态码、Content-Type；端口保留输入并增加 1–65535 校验。
- 明细流量筛选器的状态、方法改为下拉，动作筛选改为中文标签。
- 保留历史自定义值：编辑旧规则时，不在固定列表中的值仍作为可选项显示，不会丢失。
- 新增规则级条件关系 `match_mode`：`all`（默认，不同类型条件 AND）/ `any`（不同类型条件 OR）；同一类型内组合规则不变。UI 增加“条件关系”选择，条件卡片连接词随模式切换“并且/或者”，列表摘要显示“任一满足”。
- `any` 模式规则不做主机索引，进入全局索引，避免因主机条件不匹配而漏掉其他条件命中的流量。
- 新增 any 模式单元测试：OR 命中、全部不命中、索引回退；规则测试共 12 个通过。

## 2026-11-07 第八轮：对象组校验与域名通配语义

- 对象组仅保留“域名”和“IP 地址”两种类型，移除未使用的字符串组；迁移删除历史字符串组并收紧数据库约束。
- 域名组成员保存时校验：合法字符/标签长度、拒绝 IP、拒绝 `**` 与其他字符混用、校验通配符位置；规范化大小写与末尾点后去重。
- 域名通配符改为分级语义：`*.xxx.com` 仅一级子域名；`**.xxx.com` 含 `xxx.com` 自身及任意层级子域名；`file-*.xxx.com` 的 `*` 只匹配单个标签内字符。规则域名条件同步使用该语义，并保留安全的主机后缀索引。
- IP 组成员支持单个 IPv4/IPv6 地址与 CIDR；单个地址按 `/32` 或 `/128` 参与匹配；CIDR 规范化为网络地址，语义重复（如 `192.168.1.1` 与 `192.168.1.1/32`）会被拒绝。
- 对象组弹窗增加域名/IP 输入示例与校验说明；前端先做重复检测，后端返回违规成员的中文错误。
- 新增规则测试：通配符层级语义、域名/IP 成员规范化与非法值拒绝；规则测试共 14 个通过。

## 2026-11-07 第九轮：DNS 通配语义与弹窗模糊

- DNS 域名策略改用与规则/对象组一致的分级通配语义：`*.xxx.com` 仅一级、`**.xxx.com` 含 `xxx.com` 自身及任意层级、`file-*.xxx.com` 单标签内通配；`*`/`**` 仍表示全部；contains/prefix/suffix/regex 保持原行为。
- DNS 策略索引按通配规则的最长字面后缀建立，反向/无法索引的模式进入全局索引；运行时用 sslip.io 实测三种模式命中与不命中均符合预期。
- 弹窗遮罩不再做透明度过渡，背景 `backdrop-filter` 在弹窗插入时立即生效；只保留面板 140ms 的轻微位移动画，修复点击后背景模糊延迟。
- DNS 策略动作选择器下方增加即时说明：代理/直连/拦截/重定向各自的作用与流量路径。
- 更新 dns-policy 文档中的通配符表与动作语义。

## 2026-11-07 第十轮：`**` 包含 apex

- 统一调整所有域名解析/匹配模块：`**.example.com` 现在同时匹配 `example.com` 自身及任意层级子域名；`*.example.com` 仍只匹配一级子域名。
- 规则主机索引与 DNS 策略索引增加“完整主机名”通配桶查找，确保 `**` 规则在 apex 查询时不会被索引跳过。
- 更新 DNS 策略、规则/对象组提示与 dns-policy/rules-dsl 文档。
- 新增 DNS 策略 apex 索引测试；warden-dns 5 个、warden-rules 15 个测试通过。
- 运行时用 sslip.io 验证：`**.apex.sslip.io` 命中 apex、一级、二级；`*.single.sslip.io` 不命中 apex、命中一级。

## 2026-11-07 第十一轮：全量 E2E 功能/性能测试

- 新增 `tests/e2e/` 测试栈：Docker 内 `origin`（aiohttp）、`static`（nginx）、`client`（httpx/aiohttp/dnspython/websocket-client/curl）三类容器，经 Warden 代理、DNS、SOCKS5 实际发起流量；`run_e2e.sh` 支持 `RESET=1` 清理开发数据后重建环境。
- 功能覆盖：认证/审计/metrics；CA 生成/下载/删除；域名证书上传/启停/删除；规则 CRUD/校验；block/reset/mock/redirect/rewrite 全部动作；请求与响应 Header/正文整体替换及正则替换；gzip 解压改写；响应阶段阻断；`match_mode=any`；全条件反向匹配；域名对象组；规则级 `stop=false` 合并；三档通配符语义（含 `**` 命中 apex）；方法/查询参数/Header/Content-Type/客户端 CIDR/端口/协议/HTTP 版本条件；HTTPS MITM 放行/阻断/mock/改写；SSE/WebSocket/SOCKS5；请求/响应体抓取、gzip 解压、大 Body 上限、二进制分类；DNS block/redirect/proxy、`*`/`**`/`file-*`、客户端 CIDR、缓存命中、ACL；流量与 DNS 游标分页；系统/保留/DNS/逃生设置；metrics 鉴权与计数器。
- 测试过程中发现并修复：规则改写字段此前在 UI 中不区分阶段，request 阶段填写的 `response_*` 会被静默忽略。现在 `rewrite` 编辑器按阶段只显示/提交对应方向字段，并增加阶段提示；文档同步说明 request 阶段只应用 `request_*`、response 阶段只应用 `response_*`。
- 性能测试使用本地 nginx 做 HTTP 基线，HTTPS MITM 使用公网 `www.example.com`（apex `example.com` 在高并发下会被上游返回 403，已改用 `www`）。最终结果：HTTP 代理 397.2 req/s，为直连的 86%，p95 352ms、0 错误；DNS 缓存 7548 qps，p95 9.19ms、0 错误；HTTPS MITM 108.6 req/s，p95 287.8ms、0 错误。
- 最终报告：58 passed / 0 failed / 0 skipped，耗时 75.4s。报告保存于 `tests/e2e/results/report.md`、`docs/e2e-test-report.md`，原始数据 `tests/e2e/results/results.json`，容器资源采样 `tests/e2e/results/docker-stats.log`。测试栈与 Warden 环境保留运行，测试规则、对象组、CA、流量/DNS/流审计记录保留供检查。

## 2026-11-07 第十二轮：实时流量

- 新增 `warden-live` 进程内事件总线：代理在请求生命周期投递 received/upstream/responding/done/error 摘要，保存活动请求快照；事件投递非阻塞，不进入 Header/Body。
- 新增 `/api/v1/live` WebSocket（登录 Cookie + Origin 校验、100ms 批量、心跳、暂停/恢复、resync、会话到期关闭）与 `/api/v1/live/recent` 最近摘要接口。
- 新增 timings 阶段：`received_us`、`rules_us`、`upstream_start_us`、`request_body_done_us`、`ttfb_us`、`duration_us`，旧记录自动回退两段瀑布图。
- 前端导航改名：原“实时流量”改为“流量审计”；新增“实时流量” `/live`。实时页支持 HOST/路径/客户端 IP/状态码/方法/动作筛选、仅进行中、暂停/恢复、清空当前列表、重连、最近 5000 条窗口（首屏 1000 条 + 后台补齐）、虚拟滚动、内部滚动、呼吸灯、新流量提示。
- 详情改为右侧抽屉，含概览/请求/响应/时间线页签；进行中请求完成后自动拉取完整详情。
- nginx 为 `/api/v1/live` 增加 WebSocket Upgrade 与长超时；E2E 新增 recent 回填、WebSocket 生命周期、暂停/恢复、timings 校验用例。
- 浏览器实测移动端布局、内部滚动、筛选、暂停/恢复、清空后仅新流量出现、详情抽屉与时间线；WebSocket 经 web nginx 正常工作。
- 请求/响应头改为键值表格（新增 `HeadersTable`），支持搜索、复制全部、敏感 Header 默认隐藏与显示；实时页和流量审计详情统一使用，不再展示原始 JSON。
- 流量审计详情从旧弹窗改为与实时流量一致的右侧抽屉：概览/请求/响应/时间线页签、键值 Header、Body 预览与下载、URL 复制；两个页面共用 `TransactionDetailDrawer`。
- 实时列表行高压缩（桌面约 38px、手机约 46px），HOST 与路径合并为单个搜索框。
- 抽取共享 `TrafficRowsTable`：实时流量和流量审计共用虚拟列表；审计页默认筛选今天、显示完整日期+时间、整页高度、内部滚动，并保留 keyset 分页。
- 审计页移除重复的“观察/流量审计/副标题”页头，改为常驻单行筛选条（桌面一行、窄屏自动换行），不再使用折叠筛选面板；默认时间范围使用今天 00:00 到明天 00:00（后端 until 为排他上界），不显示额外“今天”标识以避免布局跳动。
- 日期范围改为自绘 `DateTimeRangePicker`：月历、开始/结束小时与分钟选择、今天/最近1小时/24小时/7天/全部快捷项、取消/应用；替换原生 datetime-local 控件，样式与主题一致。
- 输入框、下拉框、文本域统一最小高度 32px，与日期时间选择器一致；手机端保持 16px 输入字号避免 iOS 聚焦缩放。
- DNS 最近查询改用审计风格 `DnsQueryRowsTable`（完整日期+时间、类型、域名、动作、应答、客户端、上游、耗时）；筛选条新增类型、客户端 IP、日期时间范围，默认今天；后端 `/api/v1/dns/queries` 新增 `qtype`、`client_ip`、`since`、`until` 参数。
- 会话页移除重复页头，连接列表与 WebSocket/gRPC 流列表改用审计风格 `SessionRowsTable`，常驻 SNI 搜索、完整日期+时间、整页高度、内部滚动与分页；流详情弹窗保留。
- 导航与页内标签统一为“会话连接”；会话列表行高与流量审计一致（桌面 38px、手机 46px），桌面列改为弹性宽度，避免窄屏裁切。
- 会话 UUIDv7 的显示从固定前缀改为尾部 8 位差异段，悬停可查看完整 UUID。
- 会话连接筛选条新增客户端 IP、上游 IP 与日期时间范围（默认今天）；后端 `/api/v1/connections` 新增 `client_ip`、`server_ip`、`since`、`until` 参数，均支持与 SNI 组合筛选。
- 全量列表列宽与省略号审计：实时流量、流量审计、DNS、会话、规则/对象组、证书、审计日志、概览列表的超长内容统一使用省略号，并通过 `title` 显示完整文本；会话与 DNS 八列桌面布局改为 `xl` 断点 + 弹性列，窄屏切换为紧凑四列，避免右侧列被裁切。
- 流量审计“主机/路径”合并搜索框缩短至 200px，方法筛选加宽至 112px，占位文案改为“主机/路径”；实时流量占位同步。
- 列表筛选区的客户端/上游 IP 输入框统一使用 `.filter-ip` 标准类（132px 固定宽、不收缩），与实时流量客户端 IP 宽度一致。
- 表单控件标准统一为 32px 高：`.input`/`.select` 固定高度；修复实时流量 `py-2`、Header 搜索 `h-7`、顶栏搜索 `h-9` 以及移动端纵向 flex 中 `flex-1` 拉伸控件等不一致高度。
- 流量审计、会话连接、DNS 列表移除分页区顶部分隔线与上边距，分页信息直接接在列表下方。
- 修复 DNS 最近查询在桌面端重复显示“时间/类型/域名”表头的问题（移动表头内联 `display:grid` 覆盖了断点隐藏）。
- 规则列表与对象组列表改为流量审计风格：整页高度、固定表头、内部滚动；桌面 CSS Grid，窄屏卡片；规则行高自适应。
- 会话连接桌面列宽调整：缩小 SNI，加宽传输列；将“TLS / ALPN”表头更名为“传输 / ALPN”，准确涵盖 TCP 与 TLS。
- 会话页面按“连接 / 流”两层模型调整：连接标签增加传输类型筛选（全部/TLS/明文 TCP），第二个标签更名为“流会话”并增加协议筛选（全部/WebSocket/gRPC/SSE）；后端 `/connections` 新增 `transport`，`/streams` 新增 `protocol`。
- 规则页面移除大标题/说明，改为紧凑工具栏 + 筛选条 + 全高列表；规则筛选支持名称/匹配内容、阶段、动作、启停状态，对象组筛选支持名称/成员与类型。
- 规则/对象组列表项高度与流量审计一致（桌面 38px、手机 46px）；启用开关移动到操作列，与编辑/删除并列；规则名称不再显示版本和更新时间，字体与其他列一致。
- 重定向规则在列表动作列只显示“重定向”，不再拼接目标地址。
- 规则启用/关闭改用独立 `POST /api/v1/rules/{id}/enabled`，只更新 `enabled` 与 `updated_at`，不再增加 `version`，但仍会触发规则集重载。
- 规则与对象组分页：前端基于筛选结果分页，默认 50 条/页，支持 20/50/100/200 与上一页/下一页；筛选变化自动回到第 1 页。
- 规则/对象组名称列最大宽度 220px，匹配条件/成员列使用剩余宽度，超长内容仍以省略号 + title 展示。
- 左侧导航改名“会话审计”（涵盖连接与流），页面标签改为“连接会话 / 流会话”；两个标签都显示当前页活跃数。
- 流会话筛选补齐主机、状态码、日期时间范围（默认今天），后端 `/streams` 新增 `host`、`status`、`since`、`until`。
- 流会话列表新增客户端与上游列，并补齐对应筛选：后端 `recent_streams` 左连接 `connections`，返回 `client_ip/client_port/server_ip/server_port`，`/streams` 新增 `client_ip`、`server_ip`；客户端地址通常可用，上游地址仅在连接记录已捕获时显示，否则为“—”。流详情同步展示这两项。
- 新增独立“DNS审计”页面，挂在观察分组的会话审计之后；原 DNS 页的最近查询列表、筛选、分页、自动刷新整体迁移，DNS 配置页只保留解析策略与上游。
- DNS 查询列表桌面类型列宽度由 56px 调整为 112px，上游列由 1fr 收窄为 0.8fr。
- 控制分组导航统一改为“规则管理 / DNS管理 / 证书管理”；规则页面内标签仍保持“规则 / 对象组”，避免标题过长。
- 最终 E2E：60 passed / 0 failed；HTTP 代理 380.2 req/s（直连 429.8 的 88%）、DNS 6916.9 qps、HTTPS MITM 75.9 req/s，均 0 错误。

## 2026-11-08 规则候选索引与性能基准

- 为无 host 条件的 `client_cidrs` / IP 对象组规则新增客户端网段二进制前缀树索引；10k 语料中的 100 条 IP 组规则（每条 100 个 CIDR）不再逐请求做 1 万次 CIDR 判断。索引仅用于全局规则桶，避免宽网段把 host 桶规则放大为全量候选；反向 CIDR 仍走 fallback，IPv4-mapped IPv6 已兼容。
- `warden-rules` 新增 4 个网段索引测试，共 23 个测试通过；`cargo clippy --workspace --all-targets -D warnings` 通过。
- 基准脚本 `tests/perf/run.sh` 改为等待日志中实际出现目标规则数（剥离 ANSI）后再压测，避免规则未 reload 的假基线；新增 `reset-audit.sql`、`RESET_AUDIT`、`RESET_AUDIT_EACH`，用于隔离 benchmark 审计数据。
- 空闲主机、清空审计、确认规则加载后：直连 84.4k req/s，透明代理 43.3k，10k 混合规则透明 40.5k、显式 37.5k；10k 规则开销约 6%–7%，p50 0.99–1.07 ms，0 错误。详细方法与数据见 `docs/performance-optimization.md`。
- 连续压测累计约 90 万审计行后吞吐会降至约 28k/25k；规则不是主因，瓶颈在审计写入/autovacuum/主机 I/O。主机存储扫描会同时拉低直连基线，基准必须记录并比较直连。
- 清理开发库时发现约 207 万条孤儿 `bodies` 元数据（transaction 已删除、body 行仍在）；删除并 `VACUUM FULL` 后数据库 3.6 GB → 30 MB。生产按保留策略最终会清理；若 body 保留期长于 metadata，建议后续增加孤儿 body 定期清理或并入 capture batch。
- 新增 `docs/performance-comprehensive.md`（HTTP/1.1、HTTP/2、HTTPS、WS、大小 Body、DNS）与 `docs/performance-comparison.md`（对比 Fluxzy/mitmproxy/Squid 的公开数据；明确硬件/审计范围不可直接对比）。
- 小文本 Body（完整、文本类型、解码后 ≤8 KiB，含 gzip/deflate/br）改为 inline 到 `transaction_details.inline_bodies`；压缩正文在解码限额内保存解码后预览，原始压缩字节不保存，不再写 `bodies` 行和正文文件；API 合并回 `bodies` 列表，UI 预览不变、下载按钮隐藏。保留任务在 `body_days` 到期时清空 `inline_bodies`，避免正文保留期被 metadata 保留期延长。实测文本路径比二进制 body 路径快约 8%–10%，但仍低于空响应（body tee/JSONB/事务审计仍在）。迁移 `0005_inline_bodies.sql`；迁移后 E2E 65 passed。

## 2026-11-09 代理审计 Segment WAL

- 新增 `warden-wal` crate：自研追加式分段 WAL，24 字节记录头（magic/version/flags/len/CRC32/seq），段文件 `segment-%016x.wal`；支持轮转、活动段部分尾部恢复、大小上限、损坏检测。单测覆盖追加/恢复、轮转、截断尾部、超限/满、CRC 损坏、删段。
- proxy 新增 capture/body 两个 spool：独立阻塞写线程、条数与字节双重队列上限、500 ms fsync、5 秒轮转；capture 队列满、body 预算/队列满、数据库故障时落盘，DB 恢复后每秒重放已封口段并删除，重放使用 `ON CONFLICT DO NOTHING` 保证幂等。
- DB 故障后进入 5 秒探测的 degraded 模式，避免每批等待连接超时；`StreamCounts` 重放使用 `GREATEST`，重复重放不会回退计数。
- 新增配置 `proxy.audit_spool_max_bytes`（默认 1 GiB）、`audit_spool_segment_bytes`（64 MiB）、`audit_spool_queue_bytes`（256 MiB）、`audit_spool_fsync_ms`（500 ms）；Compose `stop_grace_period: 30s` 保证优雅关闭完成 flush/WAL 封口。
- aarch64 上 `sha2` 未启用 `asm`，SHA-256 走软件实现成为 body 单 worker 瓶颈；启用 `sha2/asm` 后使用 ARMv8 SHA-2 指令。Body 批次按 2 MiB 阈值在 blocking pool 并行哈希（最多 8 任务），批次上限 16 MiB → 64 MiB，减少 PostgreSQL 往返。
- 性能（1 MiB 响应、50 并发、3 轮）：仅硬件 SHA 1.91 GB/s 且仍有 WAL 丢弃；并行哈希 + 64 MiB 批后 3.04 GB/s，为同轮直连 3.28 GB/s 的 93%，6000/6000 Body 全量落库，WAL 丢弃为 0。3 B 响应 45.8k req/s（直连 63.0k 的 73%），61000/61000 全量落库。
- 故障注入：DB 停机期间 100 请求，优雅停止后恢复 100/100 事务、100/100 Body；`kill -9` 后恢复同样 100/100，WAL 残留为 0。
- 全量 `cargo test --workspace`、clippy `-D warnings`、E2E 65/0 通过。设计与限制见 `docs/audit-wal-2026-11-09.md`；DNS/管理审计不在 WAL 覆盖范围。

### WAL 实现审计修复（同日）

- WAL 容量改为共享原子计数：启动只统计一次、append 增加、重放删除/隔离段时扣减；修复累计写入超过上限后永久误判 Full，以及重启重复计算活动段。
- 关闭顺序改为：等待活动连接（最多 15 秒）→ 关闭 capture/body 入队并等待 worker 清空 → 最后 sync/shutdown WAL；用 `in_flight` 计数消除“事件在 shutdown 标记之后入队”的竞态。12 秒慢请求跨停止验证通过。
- Orphan body GC 在 `audit-wal` 存在非空段时暂停，避免删除尚未重放 `Rows` 引用的对象；`Rows` 重放前检查对象，缺失时标记 `omitted/object_missing`。
- degraded 时 body 仍以体积更小的 `Rows` 写 WAL；写 `Rows` 前对对象 `sync_all`，并由 Orphan GC 在 WAL 非空时暂停保护。
- capture 整批 spool 失败且 DB 已 degraded 时，按单条记录重试 WAL，不再逐行打不可用数据库。
- WAL payload 增加 `SPL1` 前缀和版本，兼容旧无前缀记录；未知版本保留段重试。
- 重放改为 8 MiB 有界读取、Body `Rows` 合并批量写库；CRC/解码损坏段隔离为 `*.corrupt` 并继续。
- 新增 `warden_audit_spool_bytes` gauge、quarantine、真实 drop、queue/budget 分离计数；配置校验 queue 字节和 `capture_max_bytes` 上限。
- 关闭 WAL 时仍启动仅重放任务清理旧积压；Compose `stop_grace_period` 30s → 60s。
- 验证：83 单测；DB 故障优雅停止 100/100、`kill -9` 100/100、12 秒慢请求 1/1；1 MiB 3.30 GB/s、3 B 51.0k req/s，WAL 最终清空；E2E 65/0。

## 2026-11-09 审计 WAL 性能优化

- 新增 `/unique` 基准端点，生成每次内容不同的 Body，避免内容寻址去重掩盖真实对象写入成本。
- Body 批次条数 256 → 1024；每行 `body_stored_total` 指标改为批内计数。
- 唯一正文文件按可用 CPU ×4（最多 32）并发预写；预写成功摘要跳过 `prepare_event` 的 `metadata`/重复写入。
- 迁移 0007 删除未使用索引 `bodies_sha256_idx`、`bodies_id_idx`、`bodies_expires_at_idx`。
- WAL 队列字节上限满时最多等待 50 ms 让 writer 排空，避免把瞬时背压当作审计丢失。
- 结果：1 MiB 唯一 Body 1.42 → 2.46 GB/s（直连 2.90，85%），2100/2100 落库、0 丢弃；1 MiB 相同内容 3.45 GB/s；3 B 51.0 → 52.7k req/s。

## 2026-11-11 综合性能与审计完整性复测

- 新增 `/unique` 基准与完整协议矩阵，详见 `docs/performance-comprehensive-2026-11-11.md`。
- 高并发 3 B 压测发现 WAL 队列**条数**满（4096 条）仍会立即丢弃；`try_append` 现在对字节和条数满都最多等待 100 ms 让 writer 排空，最终 Small Body 压测 15.1 万 Body、0 丢弃。
- Capture 重放从逐条事务改为最多 1000 行一个 capture batch；36k 条记录的 19.8 MB WAL 从约 30 秒降到约 6 秒清空。
- 结果摘要：HTTP/1.1 3 B 显式 46.2k req/s（直连 68.4k）、透明 47.4k；文本 inline 50.0k；10k 非匹配规则无明显下降；1 MiB 唯一 2.46 GB/s（直连 2.90）、8 MiB 唯一 1.71（直连 2.39）；HTTPS H1/H2 协议协商正常；WS 18.7k msg/s（直连 21.3k）；SSE 153 streams/s（直连 161）；DNS 7.7k–7.9k qps。

## 2026-11-11 按建议完成的优化

- Capture 批次默认 1000→2000（上限 3000），数据库连接池 10→20。
- 正常写库：Capture 全部表、Body ≥256 行使用 PostgreSQL text COPY；Body 少量大行仍用多行 INSERT（COPY 对小批次反而更慢）。
- 小二进制 Body（≤8 KiB）inline 为 `data:` URL，不创建 `bodies` 行/对象；UI 下载按钮支持 data URL。
- WAL 队列字节上限 256→512 MiB，字节/条数满等待 100→250 ms；最终 1 MiB 唯一 Body 0 丢弃。
- DNS 新增 Go UDP 压测：缓存路径 312k–325k qps，唯一域名 3.8k qps；确认此前 Python 7.4k 是客户端瓶颈。
- HTTPS 用 Baidu/Bing 复测：Baidu H1 MITM 610 req/s 与直连 610 持平；Bing 公网路由过慢，绝对值无参考意义。
- 1000 条真实匹配 allow 规则：约 35.5k req/s，对比非匹配约 44.5k，下降约 25%；规则候选扫描正常，瓶颈是大量同时命中的动作。
- 最终 E2E 65/0、全量 83 单测通过，所有压测场景审计丢弃为 0。

## 2026-11-12 受控 A/B 复测与性能问题定案

- 早期“优化后 1.36/1.58 GB/s”不是代码回退，而是测试状态污染：累计约 25 GiB、24,729 个孤儿 Body 文件未清理，写回竞争压低吞吐 20%–40%。之后每组都清空 `bodies/*`、`audit-wal/*` 并 truncate 审计表后再测。
- 代码优化 vs 优化前镜像（1 MiB 唯一 Body）：中位 1.79 → 2.26 GB/s（+26%），3 B/文本/8 MiB 无回退；小二进制 inline 让 40k 请求的 `bodies` 行从约 4.1 万降到接近 0，吞吐不变。
- 配置变体 pool20/batch2000/queue512 单独或组合：1 MiB 中位 2.01–2.30 GB/s，3 B/文本 ±4%，无可复现吞吐收益或损失；`batch2000` 仅减少 Capture 队列满转 WAL 次数。
- 停库降级诊断：正常代理中位 50.8k req/s、降级 56.1k（+9% 绝对），按直连归一化只高约 5 个百分点；即使完全移除 PostgreSQL，代理仍只有直连的 72%–81%。DB/索引/并行 Capture 优化上限约 5%–9%，剩余瓶颈在代理热路径。
- 降级期间 4 次 40k 请求最终 `transactions` 均为 40,700（40,000 + 500 warmup + 200 触发），0 丢弃，WAL 全部重放。
- `buffer_budget_bytes` 256 vs 512 MiB：中位 2.08 vs 2.07 GB/s，无收益；保持 256 MiB。预算只增加积压容量，不提高哈希/对象写入/DB 处理速率。
- 决策：性能优化暂停，不新增代码改动；若未来 3 B 成为硬指标，先做代理热路径 CPU profile；大 Body 优先评估“溢出时只 spool 已准备元数据”。
- 原始日志与复现说明：`tests/perf/results/2026-11-12/`；汇总：`docs/performance-comprehensive-2026-11-11.md`。

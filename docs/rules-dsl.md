# Warden 规则 DSL

状态：v2 已实现（规则 UI 不再以 JSON 作为主编辑方式）
适用：HTTP/1.1、HTTP/2、WebSocket、gRPC、SSE

## 0. 当前实现（2026-11）

规则 `match` 是一个对象。**不同字段之间是 AND；同一字段内的多个值是 OR。**

```json
{
  "hosts": [{"op": "equals", "value": "api.example.com"}],
  "host_ports": ["api.example.com:443"],
  "paths": [{"op": "prefix", "value": "/v1/"}],
  "urls": [{"op": "regex", "value": "^https://api\\.example\\.com/"}],
  "query": [{"name": "token", "op": "exists"}],
  "methods": ["GET", "POST"],
  "request_headers": [{"name": "authorization", "op": "contains", "value": "Bearer"}],
  "response_headers": [{"name": "server", "op": "prefix", "value": "nginx"}],
  "content_types": [{"op": "contains", "value": "application/json"}],
  "statuses": ["2xx", "500-599"],
  "client_cidrs": ["10.0.0.0/8"],
  "schemes": ["https"],
  "ports": [443, 8443],
  "http_versions": ["HTTP/2.0"],
  "domain_groups": ["internal"],
  "ip_groups": ["lan"]
}
```

文本操作符：`equals` / `contains` / `prefix` / `suffix` / `regex`；域名额外支持 `wildcard`。域名的 `wildcard` 采用分级语义：`*.example.com` 只匹配一级子域名；`**.example.com` 匹配 `example.com` 自身及其任意层级子域名；`file-*.example.com` 中 `*` 只匹配单个标签内的字符；Header/查询参数额外支持 `exists`。状态码支持 `200`、`4xx`、`500-599`。

**所有匹配器都支持反向匹配 `invert: true`**：

- 带操作符的对象直接加 `invert`：`{"op":"equals","value":"api.example.com","invert":true}`；
- 纯值列表字段可用对象包裹：`"methods":[{"value":"GET","invert":true}]`，`"statuses":[{"value":"2xx","invert":true}]`，`"ports":[{"value":443,"invert":true}]`，`"client_cidrs":[{"value":"10.0.0.0/8","invert":true}]`；
- 对象组用 `{"name":"internal","invert":true}`，表示“不属于该组”；
- 对 Header/查询参数，`invert` 仍表示“条件不成立”，包括 Header/参数不存在；
- 反向 Content-Type/状态码条件在对应值缺失时视为成立。
- 反向域名条件不参与主机索引，含反向条件的规则会进入全局索引，避免漏匹配。

`match_mode` 默认 `all`：不同条件类型之间是 AND；设为 `any` 时不同条件类型之间是 OR。无论哪种模式，同一类型内的多个值仍按原规则组合（Header/查询参数为 AND，其余为 OR）。`all: true` 表示显式匹配全部流量；API 会拒绝既没有条件也没有 `all: true` 的规则。对象组在编译期展开；规则按主机建立精确/通配符索引，10k 条 host 规则不会在每次请求时克隆/排序全量规则。无 host 条件的正选 `client_cidrs` / IP 对象组规则按客户端网段建立前缀树索引，避免逐条扫描所有 CIDR；反向网段规则仍进入 fallback。规则未变化时跳过重编译。

动作：`allow` / `block` / `reset` / `redirect` / `rewrite` / `relay` / `mock`。`block` 支持 `status`、`body`、`headers`；`redirect` 支持 `status`、`location`；`mock` 仅用于 request 阶段，直接返回 `status`（默认 200）、`body`、`headers`，不访问上游；`rewrite` 支持：

- `request_set` / `request_remove` / `response_set` / `response_remove`：Header 改写；
- `request_body` / `response_body`：整体替换正文；
- `request_body_replace` / `response_body_replace`：数组，每项 `{pattern, replacement, regex}`，对正文做局部替换；`regex=true` 时按正则替换；
- `content_type`：mock/block 响应直接设置 `Content-Type`，无需再手动加 Header；
- `request_content_type` / `response_content_type`：正文改写后设置对应方向的 `Content-Type`。

正文改写只处理 UTF-8 正文，gzip/deflate/br 会先解压再改写并以明文回写；受 `body.rewrite_max_bytes` 限制。gRPC/SSE 等流式正文不做缓冲改写。`rewrite` 字段按阶段生效：request 阶段只应用 `request_*`，response 阶段只应用 `response_*`；UI 会按阶段隐藏不适用的字段。

> 以下第 1 节起的 YAML/多动作/`all`/`any`/`not`/限速等是早期设计草案，**尚未全部实现**；当前以本节和 UI 为准。


---

## 1. 概念

一条规则由四部分组成：

- **阶段**：`connect` / `request` / `response` / `stream`
- **匹配表达式**：一个或多个匹配器，支持 `all` / `any` / `not`
- **动作列表**：按顺序执行
- **优先级与停止标志**：`priority` 越小越先执行；`stop` 决定命中后是否继续

规则可以引用**对象组**（域名组、IP 地址组），对象组在编译期展开进索引，运行时不遍历组成员。字符串组没有规则引擎用途，已移除。

---

## 2. 规则结构

```yaml
rules:
  - name: block-ads
    enabled: true
    priority: 100
    phase: request
    stop: true
    audit: true
    match:
      all:
        - domain: { suffix: doubleclick.net }
        - method: [GET, POST]
        - path: { prefix: /ads/ }
    actions:
      - block: { status: 403, body: "blocked" }
      - tag: ads
```

字段：

| 字段 | 说明 |
|---|---|
| `name` | 唯一名称 |
| `enabled` | 是否启用 |
| `priority` | 执行顺序，越小越先 |
| `phase` | 执行阶段 |
| `stop` | 命中后是否停止后续规则，默认 true |
| `audit` | 是否记录命中流量的审计，默认 true；关闭后不写连接/流量/正文/流审计。response 阶段关闭时无法撤回已采集的请求正文，需完全跳过正文审计时应在 connect/request 阶段设置 |
| `match` | 匹配表达式 |
| `actions` | 动作列表 |
| `description` | 可选说明 |

---

## 3. 匹配器

### 3.1 域名

域名组成员保存时会校验并去重，支持：`example.com`、`*.example.com`（一级子域名）、`**.example.com`（含 `example.com` 自身及任意层级子域名）、`file-*.example.com`（单个标签内通配）。IP 地址组成员支持单个 IP 或 CIDR，例如 `192.168.1.10`、`10.0.0.0/8`、`fd00::/8`，保存时会规范化为网络地址并去重。

```yaml
domain: { exact: example.com }
domain: { suffix: example.com }       # example.com 及其子域名
domain: { glob: "*.example.com" }     # 通配符
domain: { regex: "^ads\\d+\\.example\\.com$" }
domain: { group: 广告域名组 }
```

### 3.2 IP / 客户端

```yaml
ip: { cidr: 10.0.0.0/8 }
client_ip: { cidr: 192.168.1.0/24 }
port: 443
```

### 3.3 方法 / 路径 / URL

```yaml
method: [GET, POST, PUT]
path: { prefix: /api/ }
path: { glob: "/v1/*/users" }
path: { regex: "^/admin/" }
url: { regex: "^https://api\\.example\\.com/v1/" }
```

### 3.4 Header

```yaml
header:
  name: user-agent
  contains: curl
```

支持 `equals`、`contains`、`regex`、`exists`、`missing`；`name` 大小写不敏感。

### 3.5 Body

```yaml
body:
  text_contains: "password"
body:
  text_regex: "AKIA[0-9A-Z]{16}"
body:
  json_path: "$.user.role"
  equals: "admin"
```

- 仅对文本 body 生效；
- 完整检查，不做部分匹配；超过检查上限整条跳过并标记；
- `advanced: true` 时使用 fancy-regex（带回溯上限）。

### 3.6 响应

```yaml
status: [200, 301, 302]
status: { gte: 400 }
```

### 3.7 TLS / 连接

```yaml
tls:
  version: "1.3"
  alpn: h2
  ja3: "..."
sni: { suffix: example.com }
port: 443
```

`alpn` 支持单值或列表，也支持 `not_in`：

```yaml
alpn: { not_in: [h2, http/1.1] }
```

连接阶段可用 `passthrough` / `mitm` / `block`。非 HTTP TLS 默认透传，只审计连接元数据；需要拦截时用 `block`。

- `on_demand_proxy`：`passthrough` 表示客户端直连真实 IP；
- `unified_egress`：`passthrough` 表示 Warden 做 L4 转发（客户端仍连 Warden），因为客户端直连会被网关拒绝。

### 3.8 对象组

```yaml
group: { name: 广告域名组 }
```

### 3.9 时间

```yaml
time:
  days: [Mon, Tue, Wed, Thu, Fri]
  between: ["09:00", "18:00"]
  timezone: Asia/Shanghai
```

---

## 4. 组合

```yaml
match:
  all:
    - domain: { suffix: example.com }
    - any:
        - method: [POST]
        - header: { name: content-type, contains: json }
    - not:
        - path: { prefix: /public/ }
```

简写：如果 `match` 直接写字段，视为隐式 `all`：

```yaml
match:
  domain: { suffix: example.com }
  method: [POST]
```

---

## 5. 动作

| 动作 | 参数 | 说明 |
|---|---|---|
| `allow` | — | 放行并停止后续处置 |
| `block` | `status`, `body`, `headers`, `reset`, `grpc_status`, `grpc_message` | 返回自定义响应、RST 或 gRPC 错误 |
| `passthrough` | `audit` | 连接阶段跳过 MITM；`on_demand_proxy` 客户端直连，`unified_egress` 由 Warden L4 转发；只审计连接元数据 |
| `mitm` | — | 强制 MITM（连接阶段） |
| `redirect` | `url`, `status` | 重定向 |
| `rewrite_header` | `direction`, `name`, `value`, `mode` | `set`/`add`/`remove` |
| `replace_body` | `direction`, `regex`/`text`/`json_path`, `replacement` | 替换 body |
| `rate_limit` | `rps`, `burst` | 按客户端限速 |
| `delay` | `ms` | 人为延迟 |
| `tag` | `value` | 打标签，便于检索/统计 |
| `capture_body` | `direction`, `mode`, `max_bytes` | 强制抓取 preview/full |
| `close_connection` | `direction` | 关闭连接 |
| `log_only` | `note` | 只记录，不改变流量 |

动作按顺序执行。`block`、`redirect`、`close_connection` 默认是终态动作，执行后停止；可通过规则 `stop: false` 或动作 `terminal: false` 覆盖。connect 阶段的 `reset` 在 TLS/SOCKS 路径会设置 SO_LINGER 发送 TCP RST；HTTP request 阶段无法在 hyper 内直接发 RST，只能返回错误响应并关闭连接。

### 示例：替换响应体

```yaml
- name: mask-secret
  phase: response
  match:
    all:
      - domain: { suffix: example.com }
      - body: { text_regex: "AKIA[0-9A-Z]{16}" }
  actions:
    - replace_body:
        direction: response
        regex: "AKIA[0-9A-Z]{16}"
        replacement: "AKIA****************"
    - tag: secret-masked
```

### 示例：gRPC 方法阻断

```yaml
- name: block-grpc-admin
  phase: request
  match:
    all:
      - path: { exact: /admin.AdminService/DeleteUser }
      - header: { name: content-type, contains: application/grpc }
  actions:
    - block:
        grpc_status: 7
        grpc_message: "permission denied"
```

---

## 6. 执行语义

默认“分阶段有序管道 + 终态提前停止”：

1. `connect`：SNI/IP/端口/客户端 IP/TLS 信息；
2. `request`：method/host/path/headers/body；
3. `response`：status/headers/body；
4. `stream`：SSE 事件 / WS 消息 / gRPC 消息。

同一阶段内：

- 按 `priority` 升序执行；
- 非终态动作叠加；
- 终态动作执行后停止；
- `stop: false` 强制继续。

可选“纯首条命中”模式：同一阶段只执行第一条命中的规则。

UI 提供 dry-run：显示命中的规则、最终请求/响应、被跳过/覆盖的动作。

---

## 7. 索引约束

为了支撑 1 万条以上规则，每条规则至少应包含一个可索引选择器：

- `domain`
- `ip` / `client_ip` / `port`
- `path` / `url`
- `method`
- `status`
- `group`（组类型必须是域名/IP）

只有 Header 等无法建索引的规则称为“全局规则”，数量默认限制 100 条，超过时 UI 告警并拒绝保存。全局规则会在每个请求上执行，必须谨慎使用。正文不支持内容匹配。

对象组在编译期展开；域名组进入域名 Trie，IP 组当前用于匹配**客户端 CIDR**（connect 阶段尚未解析目标 IP）。

Header 匹配器在编译期按“header 名”和“文本/正则模式”合并为多模式自动机，避免 1 万条规则逐条扫描同一份 Header。正文不支持内容匹配，只支持整体替换/正则替换动作。

---

## 8. Body 改写

- 规则不支持按正文内容匹配，只支持整体替换与正则/字面替换；
- 只处理可判定为 UTF-8 的文本正文：`text/*`、`application/json`、`application/xml`、`application/javascript`、`application/x-www-form-urlencoded` 等；
- 替换前按 `body.rewrite_max_bytes` 限制收集，gzip/deflate/br 会先解压；
- 解压受 `max_decoded_bytes` 和压缩比限制；
- 二进制、SSE/WS/gRPC 流式正文不做缓冲改写；改写会丢弃该次 body 的 trailers。

---

## 9. 正则

- 默认使用 Rust `regex`：线性时间、抗 ReDoS；
- 高级模式 `advanced: true` 使用 `fancy-regex`，支持 lookaround/backreference；
- 高级模式必须设置：
  - 回溯步数上限（默认 1,000,000）
  - 单次匹配超时（默认 10 ms）
- 不支持 PCRE2；
- 编译期限制 pattern 长度、重复次数、捕获组数量。

lookaround / backreference 会影响最坏情况耗时，且 body 内容攻击者可控；高级规则必须限量并在 UI 标注风险。

---

## 10. 对象组

```yaml
groups:
  - name: 广告域名组
    kind: domain
    members:
      - doubleclick.net
      - "*.googlesyndication.com"
      - "**.ads.example.com"

  - name: 内网网段
    kind: ip
    members:
      - 10.0.0.0/8
      - 192.168.0.0/16
```

- 与 DNS 策略共享；
- 支持从文件导入（每行一个值）；
- 组成员变更后异步编译新规则快照，原子替换。

---

## 11. 规则命中追溯

- 不聚合命中次数、最近命中时间或平均匹配耗时；
- 每条事务记录命中的 `rule_ids`，可在流量详情中查看；
- 规则列表不显示命中统计，也没有零命中清理提示。

---

## 12. 完整示例

```yaml
groups:
  - name: 广告域名组
    kind: domain
    members: [doubleclick.net, "*.googlesyndication.com"]

  - name: 内网网段
    kind: ip
    members: [10.0.0.0/8, 192.168.0.0/16]

rules:
  - name: block-ads
    enabled: true
    priority: 100
    phase: request
    match:
      any:
        - group: { name: 广告域名组 }
        - domain: { regex: "^ads\\d+\\." }
    actions:
      - block: { status: 403, body: "blocked by warden" }
      - tag: ads

  - name: rewrite-json-api
    enabled: true
    priority: 500
    phase: response
    match:
      all:
        - domain: { suffix: api.example.com }
        - header: { name: content-type, contains: application/json }
        - body: { json_path: "$.debug" }
    actions:
      - replace_body:
          direction: response
          json_path: "$.debug"
          replacement: null
      - tag: debug-removed

  - name: rate-limit-login
    enabled: true
    priority: 600
    phase: request
    match:
      all:
        - path: { prefix: /login }
        - method: [POST]
    actions:
      - rate_limit: { rps: 2, burst: 5 }

  - name: block-grpc-delete
    enabled: true
    priority: 200
    phase: request
    match:
      all:
        - header: { name: content-type, contains: application/grpc }
        - path: { exact: /admin.AdminService/DeleteUser }
    actions:
      - block: { grpc_status: 7, grpc_message: "permission denied" }

  - name: passthrough-non-http-tls
    enabled: true
    priority: 10
    phase: connect
    match:
      all:
        - port: 443
        - alpn: { not_in: [h2, http/1.1] }
    actions:
      - passthrough: { audit: metadata }
```

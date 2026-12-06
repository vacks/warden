# Warden DNS 策略

状态：v2 已实现（UI 使用文本/选择控件，不要求 JSON）
适用：Warden 内置 DNS 服务（UDP/TCP）

## 0. 当前实现（2026-11）

### 上游配置

UI → DNS → 上游可添加/删除/修改上游，支持：

- 系统 DNS（留空）
- UDP：`1.1.1.1:53`
- TCP：`tcp://1.1.1.1:53`
- DoH：`https://dns.example.com/dns-query`
- DoT：`tls://dns.example.com:853`

保存时服务端校验并解析上游；DNS 服务每 5 秒检查设置，原子替换 resolver、清空缓存。上游、上游策略、缓存条数、最小/最大 TTL、代理应答 TTL 均可在运行时修改，无需重启。

DNS 上游 socket 会绑定 `deployment.egress_ip`（若配置），用于统一出口场景。代理与 relay 的域名解析也使用同一套上游/缓存/负缓存/single-flight。上游策略：

- `parallel`（默认）：同时向所有上游发起查询，采用最先成功的应答（类似 AdGuard 的并行请求）。
- `load_balance`：按轮询把查询分摊到各上游，失败时顺延到下一个。
- `sequential`：按配置顺序逐个尝试，前一个失败才用下一个。

安全与可用性选项：

- 客户端 CIDR 白名单：为空允许所有；可限制只有指定容器/NAS 网段能查询。
- 每客户端 QPS：0 为不限；超出直接丢弃 UDP/关闭 TCP 请求。
- 负缓存 TTL：缓存 NXDOMAIN/NODATA，避免重复穿透上游。
- fail-open：所有上游失败时回退系统 DNS；默认关闭，保持 fail-closed。

审计记录的 `upstream` 字段为实际胜出的上游。

### 策略匹配

`match` 当前支持 `domains`、`client_cidrs`、`qtypes`。域名一行一个：

```text
example.com
*.example.com
**.example.com
contains:tracker
prefix:ads.
suffix:.doubleclick.net
regex:^ads\.
```

动作：`proxy` / `direct` / `block` / `block_silent` / `redirect`；`redirect` 需要在 `params.ip` 指定目标 IP。匹配按 exact/wildcard/global 索引并按 priority 合并，不逐条线性扫描。

> 下文第 1 节起的 YAML 结构、`forward` 上游组、block 模式、时间条件等是早期设计草案，尚未全部实现；当前以本节和 UI 为准。


---

## 1. 角色

Warden DNS 同时承担两件事：

1. **客户端解析器**：决定哪些域名返回 Warden VIP（进入审计），哪些返回真实 IP（直连），哪些阻断；
2. **源站解析器**：代理出站时解析真实源站 IP，永远不经过客户端策略。

两套缓存隔离，避免环路和策略污染。

---

## 2. 默认策略（随部署模式）

| 模式 | 默认动作 | 说明 |
|---|---|---|
| `on_demand_proxy` | `direct` | 只有显式 proxy 组才返回 Warden IP |
| `unified_egress` | `proxy` | 所有被审计域名返回 Warden 客户端侧 IP |

- 两种模式都保留 `direct` / `proxy` / `block` / `block_silent` / `redirect` / `forward` 动作。
- `unified_egress` 下仍支持指定域名/组返回真实 IP（`direct`），但该域名必须由网关放行，否则客户端直连会被拒绝。
- 切换模式只改变默认动作，**不删除显式规则**。
- 支持在 UI/配置中随时切换，保留之前的功能。

### 2.1 NAS 内部使用（地址可配置）

- Warden 部署在 NAS 的专用 Docker bridge 网络中；bridge IP 由配置决定（文档中的地址只是示例）。
- 被审计容器通过 compose `dns: [<warden_bridge_ip>]` 使用 Warden DNS。
- NAS 主机应用修改系统 DNS 指向该地址。
- Warden 自身域名、CA 下载地址、上游 DoH/DoT 端点强制 `direct`，避免自代理。
- `on_demand_proxy`：未加入 proxy 组的域名默认直连。
- `unified_egress`：默认所有域名走 Warden；443 上的非 HTTP TLS 由 Warden L4 转发；非 80/443 端口需网关给客户端 IP 放行例外，或应用走 HTTP CONNECT 8080。SOCKS5 仅支持 TLS/HTTP，不能承载非 TLS 非 HTTP 明文 TCP。
- 客户端侧 DNS 返回 `proxy_answer_ip`，通常是 bridge IP，不是 macvlan 出口 IP。

### 2.2 IPv6

当前 NAS 已关闭 IPv6，Warden 默认 `ipv6.enabled = false`：

- 对 proxy 域名，AAAA 查询返回 NODATA（不是 NXDOMAIN），避免客户端尝试不可达的 IPv6；
- 不返回 IPv6 的 proxy 应答；
- 如果未来启用 IPv6，必须同时：
  - 配置 `proxy_answer_ipv6` 和网关放行；
  - 封锁 NAS 的 IPv6 出网，否则客户端会绕过 Warden；
  - 上游解析器支持 IPv6。

---

## 3. 策略结构

```yaml
dns:
  default_action: direct
  proxy_ttl: 30s
  policies:
    - name: proxy-web
      enabled: true
      priority: 100
      match:
        all:
          - domain: { group: 代理域名组 }
          - client_ip: { cidr: 192.168.0.0/16 }
      action: proxy

    - name: block-ads
      enabled: true
      priority: 200
      match:
        any:
          - domain: { suffix: doubleclick.net }
          - domain: { group: 广告域名组 }
      action: block
      params:
        mode: nxdomain

    - name: redirect-test
      enabled: true
      priority: 300
      match:
        domain: { exact: test.local }
      action: redirect
      params:
        a: 192.168.1.10
```

字段：

| 字段 | 说明 |
|---|---|
| `default_action` | `direct` / `proxy` / `block` |
| `proxy_ttl` | proxy 应答 TTL，默认 30s |
| `policies[].priority` | 越小越先；最长后缀优先 |
| `match` | 域名、客户端 CIDR、qtype、时间、对象组 |
| `action` | `proxy` / `direct` / `block` / `block_silent` / `redirect` / `forward` |
| `params` | 动作参数 |

---

## 4. 通配符语法

| 写法 | 含义 |
|---|---|
| `example.com` | 精确匹配 |
| `*.example.com` | 恰好一级子域名，如 `a.example.com`（不含 apex，不含 `a.b.example.com`） |
| `**.example.com` | `example.com` 自身及任意层级子域名，如 `example.com`、`a.example.com`、`a.b.example.com` |
| `file-*.example.com` | 单个标签内通配，如 `file-a.example.com`（不跨层级） |
| `*` / `**` | 全部域名 |
| `contains:tracker` | 包含匹配 |
| `prefix:ads.` | 前缀匹配 |
| `suffix:.doubleclick.net` | 后缀匹配 |
| `regex:^ads\d+\.example\.com$` | 正则匹配 |

匹配顺序：最长后缀优先，其次显式 `priority`。

---

## 5. 动作

### `proxy`（代理解析）

- 对 A 查询返回 `deployment.proxy_answer_ip`（未配置则 SERVFAIL），把客户端 HTTP(S) 流量引到 Warden 代理，进入 MITM、规则与审计。
- AAAA/HTTPS/SVCB/ANY 返回 NODATA，避免客户端绕过代理走 IPv6 或 h3。
- MX/TXT/SRV 等其他类型仍向上游解析。
- 适用于需要完整审计、拦截、改写的客户端。

### `direct`（直连解析）

- 正常向上游解析并返回真实 A/AAAA 等记录。
- 客户端拿到真实 IP 后直接访问目标，不经过 Warden 代理；DNS 查询本身仍会被审计。
- 适用于不需要代理的设备、内网服务，或明文/非 HTTP 流量。

### `block`（阻断解析）

- 直接返回 NXDOMAIN，不向上游查询。
- 客户端无法解析该域名，也就无法建立连接；DNS 审计记录为 `block`。
- 适用于广告、恶意域名或明确禁止访问的域名。

### `block_silent`（静默拦截）

- 与 `block` 一样直接返回 NXDOMAIN，不向上游查询。
- 不写入 `dns_queries` 审计记录，DNS 审计页看不到这类查询。
- 适用于不希望留下查询记录的拦截场景；其余策略和审计行为不变。

### `redirect`（重定向解析）

- 对 A/AAAA 返回策略中指定的 IP（`params.ip`），其他类型仍向上游解析。
- 客户端会连接指定 IP，而不是真实上游；适用于把域名指向 NAS/内网固定服务器，与 `proxy` 的“返回 Warden 代理地址”不同。
- 不会像 `block` 一样让解析失败。

---

## 6. 上游 DoH / DoT

```yaml
dns:
  upstreams:
    - name: cloudflare-doh
      type: doh
      url: https://cloudflare-dns.com/dns-query
      bootstrap: [1.1.1.1, 1.0.0.1]
      timeout: 2s

    - name: google-dot
      type: dot
      host: dns.google
      port: 853
      bootstrap: [8.8.8.8, 8.8.4.4]
      timeout: 2s

    - name: plain-fallback
      type: udp
      host: 223.5.5.5
      port: 53

  groups:
    - name: default
      strategy: failover       # failover | fastest | race
      members: [cloudflare-doh, google-dot, plain-fallback]
```

要点：

- DoH：HTTP/2 POST `application/dns-message`，连接池 + 多路复用；
- DoT：TLS 连接池 + 会话复用；
- 普通 UDP 仅作最后回退；
- 上游健康检查、熔断、主备/最快/对冲；
- 引导解析：DoH/DoT 端点用 IP 或独立普通 DNS 解析，避免自环；
- 默认不发送 ECS；
- 缓存：TTL 感知、负缓存、serve-stale、single-flight。

---

## 7. 失败策略

```yaml
dns:
  failure:
    proxy_unhealthy: servfail   # servfail | direct
    upstream_unavailable: servfail
    serve_stale: 1h

  escape:
    direct_mode: false          # true => 所有 proxy 域名立即解析真实 IP
```

- 默认 **fail-closed**：代理不健康时，proxy 域名返回 SERVFAIL；direct 域名不受影响；
- 可切换 fail-open：proxy 域名返回真实 IP，保业务但漏审计；
- **逃生开关**：
  - `--direct`：DNS 默认切 `direct`，清理 proxy 答案缓存；仅在 `on_demand_proxy` 且网关未封锁客户端 IP 时能恢复上网；
  - `--relay`：Warden 停止 MITM，proxy 域名全部 L4 转发；两种模式都有效（只要 Warden 还活着）；
  - UI 按钮 + CLI + 文件标志；API 不可用时也能触发；
  - 容器重启期间 DNS 不可用（已接受），恢复后自动回到配置策略；
- 健康信号：代理监听器存活、上游连通性、队列饱和度、最近错误率。

---

## 8. h3 / ECH 抑制

v1 不实现 HTTP/3，因此对 proxy 域名主动抑制 h3：

- HTTPS RR 只返回 `alpn=h2,http/1.1`；
- 不返回 `ech` 配置；
- HTTP 响应剥离 `Alt-Svc` 中的 h3 项。

direct 域名不抑制，客户端照常直连 h3。

残余风险：客户端缓存的 Alt-Svc/HTTPS RR 可能导致一次 QUIC 尝试后回退；`proxy_ttl` 30s 可快速收敛。

---

## 9. 审计

`dns_queries` 表字段：

- 时间、客户端 IP、qname、qtype；
- 动作（proxy/direct/block/redirect/forward/fail）；
- 应答、上游、延迟、缓存命中、策略 ID。

默认保留 7 天；高频下采样/聚合，避免写放大。

---

## 10. 安全

- 限制递归客户端 CIDR，防开放解析器与放大攻击；
- 每客户端限速；
- 禁用 ANY 查询；
- 控制响应大小，避免放大；
- DNS 是单点：restart policy + 健康检查；生产建议备用 DNS 实例；
- 客户端自带 DoH/DoT 会绕过 Warden DNS（边界）；
- DNSSEC 校验客户端会拒绝 proxy 域名的合成应答（边界）。

---

## 11. 完整示例

```yaml
dns:
  listen:
    udp: "<warden_bridge_ip>:53"
    tcp: "<warden_bridge_ip>:53"

  # on_demand_proxy -> direct；unified_egress -> proxy
  default_action: direct
  proxy_answer_ip: "<warden_bridge_ip>"
  proxy_ttl: 30s

  upstream:
    bind_ip: "<egress_ip>"    # 统一出口模式下绑定 macvlan 源地址

  ipv6:
    enabled: false            # NAS 已关闭 IPv6；proxy 域名 AAAA 返回 NODATA

  upstreams:
    - name: cloudflare-doh
      type: doh
      url: https://cloudflare-dns.com/dns-query
      bootstrap: [1.1.1.1]
    - name: google-dot
      type: dot
      host: dns.google
      port: 853
      bootstrap: [8.8.8.8]

  groups:
    - name: default
      strategy: failover
      members: [cloudflare-doh, google-dot]

  failure:
    proxy_unhealthy: servfail
    upstream_unavailable: servfail
    serve_stale: 1h

  policies:
    - name: proxy-web
      priority: 100
      match:
        all:
          - domain: { group: 代理域名组 }
          - client_ip: { cidr: 192.168.0.0/16 }
      action: proxy

    - name: block-ads
      priority: 200
      match:
        any:
          - domain: { suffix: doubleclick.net }
          - domain: { group: 广告域名组 }
      action: block
      params: { mode: nxdomain }

    - name: direct-bank
      priority: 50
      match:
        domain: { group: 银行域名组 }
      action: direct
```

# Warden E2E test report

- 时间: 2026-11-11 14:49:26
- 版本: 0.1.0
- 部署模式: on_demand_proxy
- 总耗时: 121.6s
- 结果: 65 passed / 0 failed / 0 skipped

## 功能测试

| 分类 | 用例 | 结果 | 耗时 | 说明 |
|---|---|---|---|---|
| api | admin login + /auth/me | PASS | 3ms | admin session active |
| api | wrong password rejected | PASS | 49ms | wrong password rejected |
| api | metrics requires auth | PASS | 7ms | metrics protected |
| api | metrics authenticated | PASS | 4ms | 693 bytes, proxy counter present |
| api | system info | PASS | 1ms | version 0.1.0 mode on_demand_proxy |
| api | admin audit entries | PASS | 5ms | 100 entries |
| certificates | CA DER download | PASS | 1ms | 419 bytes |
| certificates | secondary CA CRUD | PASS | 10ms | created and deleted inactive CA |
| certificates | host certificate upload/toggle/delete | PASS | 48ms | uploaded, listed, toggled, deleted |
| rules | rule CRUD | PASS | 12ms | create/update/delete |
| rules | invalid rules rejected | PASS | 1ms | empty match, bad regex, missing group rejected |
| rules | object group validation | PASS | 6ms | duplicate/invalid rejected, CIDR normalized |
| rules | block response | PASS | 6ms | 403 + configured body/content-type |
| rules | mock response | PASS | 4ms | 201 JSON mock |
| rules | redirect | PASS | 3ms | 302 location |
| rules | header rewrite | PASS | 4ms | request/response headers rewritten |
| rules | stop=false merge | PASS | 4ms | stop=false merges ordered rewrite actions |
| rules | request body rewrite | PASS | 3ms | whole request body replaced |
| rules | response body rewrite | PASS | 2ms | whole response body replaced |
| rules | literal request replacement | PASS | 3ms | literal request replacement |
| rules | regex response replacement | PASS | 3ms | regex response replacement |
| rules | gzip rewrite | PASS | 4ms | gzip decoded and rewritten |
| rules | response phase block | PASS | 2ms | response phase block |
| rules | any mode | PASS | 2ms | any mode OR match |
| rules | invert condition | PASS | 3ms | inverted header condition |
| rules | domain group | PASS | 1ms | domain group matched |
| rules | wildcard semantics | PASS | 9ms | one/deep/inline wildcard semantics |
| rules | other condition types | PASS | 11ms | method/query/header/content/client/port/scheme/version |
| mitm | HTTPS allow | PASS | 318ms | HTTP HTTP/2, 577 bytes |
| mitm | HTTPS block | PASS | 12ms | blocked after MITM |
| mitm | HTTPS mock | PASS | 4ms | mock without upstream |
| mitm | HTTPS response rewrite | PASS | 718ms | response body rewritten over TLS |
| streams | SSE streaming + audit | PASS | 498ms | 6 SSE events + stream audit row |
| streams | WebSocket echo | PASS | 8ms | WebSocket echo through CONNECT relay |
| streams | SOCKS5 HTTP proxy | PASS | 25ms | HTTP through SOCKS5 CONNECT |
| live | recent transaction backfill | PASS | 4ms | 5 recent rows |
| live | WebSocket lifecycle and pause/resume | PASS | 1344ms | received/upstream/responding/done, pause/resume, timings |
| body | request/response capture | PASS | 288ms | request/response bodies captured |
| body | gzip decode | PASS | 230ms | gzip preview decoded, decoded_size set |
| body | large body limits | PASS | 242ms | wire_size=3000000 preview=65536 chars truncated=False |
| body | binary body | PASS | 230ms | binary classified, no text preview |
| dns | block policy (wildcard apex+deep) | PASS | 6019ms | NXDOMAIN for apex and deep subdomain |
| dns | redirect policy | PASS | 6034ms | A -> 203.0.113.10 |
| dns | proxy policy | PASS | 6026ms | A -> 203.0.113.20, AAAA NODATA |
| dns | *. one-level wildcard | PASS | 6034ms | *. only one level |
| dns | **. apex+deep wildcard | PASS | 6022ms | **. matches apex and any depth |
| dns | file-* inline wildcard | PASS | 6035ms | file-*. matches inline prefix |
| dns | client CIDR condition | PASS | 6018ms | client CIDR matched |
| dns | cache hit + audit | PASS | 439ms | 2 audit rows, cache hit observed |
| dns | ACL drops disallowed client | PASS | 6838ms | non-allowed client dropped |
| filters | connection filters | PASS | 9ms | transport + partial IP filters |
| filters | stream filters | PASS | 10ms | stream protocol/host/status filters |
| filters | DNS audit filters | PASS | 7ms | DNS qtype/action/IP filters |
| pagination | traffic keyset pagination | PASS | 4ms | two keyset pages, no overlap |
| pagination | traffic newer pagination | PASS | 8ms | newer direction keeps adjacent row |
| pagination | DNS keyset pagination | PASS | 4ms | DNS keyset pagination |
| settings | system settings round-trip | PASS | 6ms | system settings round-trip |
| settings | retention round-trip | PASS | 5ms | retention round-trip |
| settings | DNS settings round-trip | PASS | 5ms | DNS settings round-trip |
| settings | escape mode round-trip | PASS | 6ms | relay and normal restored |
| settings | egress check endpoint | PASS | 1ms | ok=False error=no egress_ip configured |
| performance | HTTP proxy throughput | PASS | 0ms | 515.7 req/s vs direct 541.3 req/s (95%), p95 305.14ms, errors 0 |
| performance | HTTP transparent proxy throughput | PASS | 0ms | 537.9 req/s vs direct 541.3 req/s (99%), p95 279.45ms, errors 0 |
| performance | DNS query throughput | PASS | 84ms | 7164.0 qps, p95 9.94ms, errors 0 |
| performance | HTTPS MITM throughput | PASS | 0ms | 27.5 req/s, p95 1271.92ms, errors 0 |

## 性能测试

| 场景 | 总数 | 并发 | RPS/QPS | p50 | p95 | p99 | 错误 | 耗时 |
|---|---|---|---|---|---|---|---|---|
| HTTP direct (nginx) | 3000 | 50 | 541.3 | 55.26ms | 285.66ms | 425.24ms | 0 | 5.542s |
| HTTP via Warden proxy (nginx) | 3000 | 50 | 515.7 | 57.32ms | 305.14ms | 478.38ms | 0 | 5.817s |
| HTTP via Warden transparent proxy (nginx) | 3000 | 50 | 537.9 | 56.48ms | 279.45ms | 417.14ms | 0 | 5.578s |
| DNS cached lookup | 600 | 40 | 7164.0 | 2.47ms | 9.94ms | 15.2ms | 0 | 0.084s |
| HTTPS MITM via Warden | 120 | 12 | 27.5 | 268.72ms | 1271.92ms | 1276.1ms | 0 | 4.366s |

### 性能判定阈值

- HTTP 经 Warden 代理：0 错误、≥ max(200 req/s, 直连吞吐的 50%)、p95 ≤ max(100ms, 直连 p95 的 2 倍)。
- HTTP 透明代理：0 错误、吞吐 ≥ 直连的 90%。
- DNS 缓存查询：错误率 ≤ 1%、≥ 300 qps。
- HTTPS MITM：0 错误（仅在公网可用时执行）。

## 保留的测试数据

- 规则: e2e-rule-merge-a, e2e-rule-merge-b, e2e-rule-block, e2e-rule-mock, e2e-rule-redirect, e2e-rule-rewrite-headers, e2e-rule-rewrite-response-headers, e2e-rule-rewrite-request-body, e2e-rule-rewrite-response-body, e2e-rule-regex-request, e2e-rule-regex-response, e2e-rule-gzip, e2e-rule-response-block, e2e-rule-any, e2e-rule-invert, e2e-rule-group, e2e-rule-wildcard-one, e2e-rule-wildcard-deep, e2e-rule-wildcard-inline, e2e-rule-method, e2e-rule-query, e2e-rule-header, e2e-rule-content-type, e2e-rule-client-ip, e2e-rule-port, e2e-rule-scheme, e2e-rule-version
- 对象组: e2e-group-domain-origin
- DNS 策略: 无
- CA: Warden E2E CA

原始结果: `results.json`。测试容器与 Warden 环境保持运行，便于继续观察。
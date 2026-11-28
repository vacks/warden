# Warden comprehensive performance

- n=3000 c=50; large=100x20; dns=2000; ws=8x100

| Scene | RPS/QPS/msg-s | MB/s | p50 | p95 | p99 | errors | protocol |
|---|---:|---:|---:|---:|---:|---:|---|
| HTTP/1.1 small direct | 526.3 | 0.0 | 57.82 ms | 293.29 ms | 461.34 ms | 0 | HTTP/1.1 |
| HTTP/1.1 small explicit | 507.4 | 0.0 | 54.49 ms | 310.97 ms | 568.32 ms | 0 | HTTP/1.1 |
| HTTP/1.1 small transparent | 524.9 | 0.0 | 57.47 ms | 292.33 ms | 451.04 ms | 0 | HTTP/1.1 |
| HTTP/1.1 text inline | 508.7 | 0.0 | 56.59 ms | 322.4 ms | 494.73 ms | 0 | HTTP/1.1 |
| HTTP/1.1 JSON | 504.3 | 0.01 | 55.77 ms | 307.99 ms | 488.91 ms | 0 | HTTP/1.1 |
| HTTP/1.1 1 MiB direct | 418.7 | 418.73 | 42.6 ms | 73.37 ms | 108.55 ms | 0 | HTTP/1.1 |
| HTTP/1.1 1 MiB proxy | 473.4 | 473.38 | 39.93 ms | 53.23 ms | 76.49 ms | 0 | HTTP/1.1 |
| HTTPS MITM HTTP/1.1 | 51.7 | 0.03 | 290.2 ms | 1373.61 ms | 1386.32 ms | 0 | HTTP/1.1 |
| HTTPS MITM HTTP/2 | 70.6 | 0.04 | 275.44 ms | 417.8 ms | 465.52 ms | 0 | HTTP/2 |
| WebSocket direct | 14918.4 | 0 | 0.29 ms | 1.08 ms | 1.69 ms | 0 | direct |
| WebSocket proxy | 13009.5 | 0 | 0.36 ms | 1.05 ms | 1.54 ms | 0 | http://warden:8080 |
| DNS cached example.com | 7409.7 | 0 | 3.38 ms | 10.71 ms | 15.74 ms | 0 | direct UDP |
| DNS unique example.com | 7551.4 | 0 | 3.73 ms | 11.58 ms | 15.69 ms | 0 | direct UDP |

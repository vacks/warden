#!/usr/bin/env python3
"""Comprehensive Warden performance matrix.

Runs inside the E2E client image on the Warden Docker network:

    docker run --rm --network warden_warden_net \
      -v "$PWD/tests/perf:/perf" -w /perf warden-e2e-client:dev \
      python comprehensive.py

It exercises plain HTTP/1.1, HTTP/2 over MITM TLS, WebSocket, small/large
bodies and DNS. Python HTTP numbers are client-bound; use the Go loadgen for
absolute HTTP throughput. Results are printed and written next to this script.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import os
import re
import statistics
import sys
import threading
import time
from pathlib import Path
from typing import Any

import dns.message
import dns.query
import httpx
import websocket

API = "http://warden:8443"
PROXY = "http://warden:8080"
ORIGIN = "http://origin:8080"
STATIC = "http://static:80"
TRANSPARENT = "http://warden:80"
DNS_PORT = 5353
CA_PATH = Path("/tmp/warden-perf-ca.pem")
OUT_JSON = Path("/perf/comprehensive-results.json")
OUT_MD = Path("/perf/comprehensive-report.md")
N = int(os.environ.get("PERF_N", "3000"))
C = int(os.environ.get("PERF_C", "50"))
LARGE_N = int(os.environ.get("PERF_LARGE_N", "40"))
LARGE_C = int(os.environ.get("PERF_LARGE_C", "16"))
DNS_N = int(os.environ.get("PERF_DNS_N", "2000"))
WS_CONNS = int(os.environ.get("PERF_WS_CONNS", "8"))
WS_MSGS = int(os.environ.get("PERF_WS_MSGS", "100"))
RESULTS: list[dict[str, Any]] = []


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((pct / 100) * (len(ordered) - 1)))))
    return ordered[index]


def summarize(latencies: list[float], errors: int, elapsed: float, total: int) -> dict[str, Any]:
    return {
        "total": total,
        "elapsed_s": round(elapsed, 3),
        "rps": round(total / elapsed, 1) if elapsed else 0,
        "errors": errors,
        "p50_ms": round(percentile(latencies, 50), 2),
        "p95_ms": round(percentile(latencies, 95), 2),
        "p99_ms": round(percentile(latencies, 99), 2),
        "avg_ms": round(statistics.fmean(latencies), 2) if latencies else 0,
    }


def setup_auth() -> tuple[httpx.Client, str]:
    client = httpx.Client(trust_env=False, timeout=30)
    response = client.post(
        f"{API}/api/v1/auth/login",
        json={"username": "admin", "password": "admin"},
    )
    response.raise_for_status()
    cookie = "; ".join(f"{key}={value}" for key, value in client.cookies.items())
    ca = client.get(f"{API}/api/v1/ca/active/download?format=pem&chain=true")
    ca.raise_for_status()
    CA_PATH.write_bytes(ca.content)
    return client, cookie


METRIC_NAMES = [
    "warden_capture_rows_total",
    "warden_capture_dropped_total",
    "warden_capture_write_errors_total",
    "warden_body_stored_total",
    "warden_body_dropped_total",
]


def metrics_snapshot(client: httpx.Client) -> dict[str, float]:
    response = client.get(f"{API}/metrics")
    response.raise_for_status()
    out: dict[str, float] = {}
    for name in METRIC_NAMES:
        matches = re.findall(
            rf"^{re.escape(name)}(?:\{{[^}}]*\}})?\s+([0-9.eE+-]+)$",
            response.text,
            re.M,
        )
        out[name] = sum(float(value) for value in matches)
    return out


def metric_delta(before: dict[str, float], after: dict[str, float]) -> dict[str, float]:
    return {name: after.get(name, 0) - before.get(name, 0) for name in METRIC_NAMES}


async def bench_http(
    name: str,
    url: str,
    proxy: str | None,
    *,
    total: int = N,
    concurrency: int = C,
    http2: bool = False,
    headers: dict[str, str] | None = None,
    verify: str | None = None,
) -> dict[str, Any]:
    limits = httpx.Limits(
        max_connections=concurrency,
        max_keepalive_connections=concurrency,
    )
    latencies: list[float] = []
    errors = 0
    bytes_total = 0
    versions: set[str] = set()
    statuses: dict[int, int] = {}

    async with httpx.AsyncClient(
        proxy=proxy,
        verify=verify if verify else True,
        trust_env=False,
        timeout=120,
        limits=limits,
        http2=http2,
        headers=headers or {},
    ) as client:
        semaphore = asyncio.Semaphore(concurrency)

        async def one() -> None:
            nonlocal errors, bytes_total
            async with semaphore:
                started = time.perf_counter()
                try:
                    response = await client.get(url)
                    payload = await response.aread()
                    latency = (time.perf_counter() - started) * 1000
                    bytes_total += len(payload)
                    versions.add(response.http_version)
                    statuses[response.status_code] = statuses.get(response.status_code, 0) + 1
                    if response.status_code != 200:
                        errors += 1
                    else:
                        latencies.append(latency)
                except Exception:
                    errors += 1

        started = time.perf_counter()
        await asyncio.gather(*(one() for _ in range(total)))
        elapsed = time.perf_counter() - started

    result = {
        "name": name,
        "url": url,
        "proxy": proxy or "direct",
        "http2": http2,
        "versions": sorted(versions),
        "statuses": {str(key): value for key, value in statuses.items()},
        "bytes": bytes_total,
        "mbps": round((bytes_total / (1024 * 1024)) / elapsed, 2) if elapsed else 0,
        **summarize(latencies, errors, elapsed, total),
    }
    RESULTS.append(result)
    return result


def bench_websocket(name: str, proxy: bool) -> dict[str, Any]:
    conns = WS_CONNS
    messages = WS_MSGS
    latencies: list[float] = []
    errors = 0
    lock = threading.Lock()

    def worker(worker_id: int) -> None:
        nonlocal errors
        try:
            if proxy:
                ws = websocket.create_connection(
                    "ws://origin:8080/ws",
                    timeout=20,
                    http_proxy_host="warden",
                    http_proxy_port=8080,
                )
            else:
                ws = websocket.create_connection("ws://origin:8080/ws", timeout=20)
            try:
                for index in range(messages):
                    started = time.perf_counter()
                    ws.send(f"ping-{worker_id}-{index}")
                    reply = ws.recv()
                    elapsed = (time.perf_counter() - started) * 1000
                    if reply != f"echo:ping-{worker_id}-{index}":
                        raise RuntimeError(f"unexpected echo {reply!r}")
                    with lock:
                        latencies.append(elapsed)
            finally:
                ws.close()
        except Exception:
            with lock:
                errors += 1

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(conns)]
    started = time.perf_counter()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    elapsed = time.perf_counter() - started
    total = conns * messages
    result = {
        "name": name,
        "url": "ws://origin:8080/ws",
        "proxy": PROXY if proxy else "direct",
        "concurrency": conns,
        **summarize(latencies, errors, elapsed, total),
    }
    RESULTS.append(result)
    return result


def bench_dns(name: str, query_name: str, total: int = DNS_N) -> dict[str, Any]:
    import socket

    address = socket.gethostbyname("warden")
    workers = 40
    latencies: list[float] = []
    errors = 0
    lock = threading.Lock()

    def one() -> None:
        nonlocal errors
        started = time.perf_counter()
        try:
            query = dns.message.make_query(query_name, "A")
            response = dns.query.udp(query, address, port=DNS_PORT, timeout=3)
            elapsed = (time.perf_counter() - started) * 1000
            with lock:
                if response.rcode() == 0:
                    latencies.append(elapsed)
                else:
                    errors += 1
        except Exception:
            with lock:
                errors += 1

    for _ in range(100):
        one()
    latencies.clear()
    errors = 0
    started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(lambda _: one(), range(total)))
    elapsed = time.perf_counter() - started
    result = {
        "name": name,
        "url": f"{address}:{DNS_PORT} {query_name} A",
        "proxy": "direct UDP",
        "concurrency": workers,
        **summarize(latencies, errors, elapsed, total),
        "qps": round(total / elapsed, 1) if elapsed else 0,
    }
    RESULTS.append(result)
    return result


def main() -> int:
    client, cookie = setup_auth()
    print("Warden comprehensive performance matrix")
    print(f"n={N} c={C} large={LARGE_N}x{LARGE_C} dns={DNS_N} ws={WS_CONNS}x{WS_MSGS}")
    print(f"CA: {CA_PATH}")

    def run(label: str, coro: Any) -> None:
        before = metrics_snapshot(client)
        result = asyncio.run(coro)
        time.sleep(1)
        after = metrics_snapshot(client)
        result["audit"] = metric_delta(before, after)
        print(
            f"{label}: {result['rps']} rps p50={result['p50_ms']}ms "
            f"p95={result['p95_ms']}ms p99={result['p99_ms']}ms "
            f"err={result['errors']} versions={result.get('versions', 'dns/ws')} "
            f"mbps={result.get('mbps', 0)} audit={result['audit']}"
        )

    # HTTP/1.1 small bodies.
    run(
        "http1 small direct",
        bench_http("HTTP/1.1 small direct", f"{STATIC}/perf", None),
    )
    run(
        "http1 small explicit",
        bench_http("HTTP/1.1 small explicit", f"{STATIC}/perf", PROXY),
    )
    run(
        "http1 small transparent",
        bench_http(
            "HTTP/1.1 small transparent",
            f"{TRANSPARENT}/perf",
            None,
            headers={"Host": "static"},
        ),
    )
    run(
        "http1 text inline",
        bench_http("HTTP/1.1 text inline", f"{STATIC}/perf.txt", PROXY),
    )
    run(
        "http1 JSON",
        bench_http("HTTP/1.1 JSON", f"{ORIGIN}/json", PROXY),
    )

    # Large bodies.
    run(
        "http1 1MiB direct",
        bench_http(
            "HTTP/1.1 1 MiB direct",
            f"{ORIGIN}/large?size=1048576",
            None,
            total=LARGE_N,
            concurrency=LARGE_C,
        ),
    )
    run(
        "http1 1MiB proxy",
        bench_http(
            "HTTP/1.1 1 MiB proxy",
            f"{ORIGIN}/large?size=1048576",
            PROXY,
            total=LARGE_N,
            concurrency=LARGE_C,
        ),
    )

    # HTTPS MITM, HTTP/1.1 vs HTTP/2.
    for http2 in (False, True):
        version = "HTTP/2" if http2 else "HTTP/1.1"
        try:
            run(
                f"https {version}",
                bench_http(
                    f"HTTPS MITM {version}",
                    "https://www.example.com/",
                    PROXY,
                    total=min(N, 300),
                    concurrency=20,
                    http2=http2,
                    verify=str(CA_PATH),
                ),
            )
        except Exception as error:
            RESULTS.append(
                {
                    "name": f"HTTPS MITM {version}",
                    "errors": 1,
                    "detail": str(error),
                }
            )
            print(f"https {version}: ERROR {error}")

    # WebSocket echo.
    for label, proxied in (("direct", False), ("proxy", True)):
        try:
            before = metrics_snapshot(client)
            result = bench_websocket(f"WebSocket {label}", proxied)
            time.sleep(1)
            result["audit"] = metric_delta(before, metrics_snapshot(client))
            print(
                f"ws {label}: {result['rps']} msg/s p50={result['p50_ms']}ms "
                f"p95={result['p95_ms']}ms err={result['errors']} audit={result['audit']}"
            )
        except Exception as error:
            RESULTS.append({"name": f"WebSocket {label}", "errors": 1, "detail": str(error)})
            print(f"ws {label}: ERROR {error}")

    # DNS cached and uncached-ish.
    for label, query_name in (
        ("cached example.com", "example.com"),
        ("unique example.com", f"perf-{int(time.time())}.example.com"),
    ):
        try:
            result = bench_dns(f"DNS {label}", query_name)
            print(
                f"dns {label}: {result['qps']} qps p50={result['p50_ms']}ms "
                f"p95={result['p95_ms']}ms err={result['errors']}"
            )
        except Exception as error:
            RESULTS.append({"name": f"DNS {label}", "errors": 1, "detail": str(error)})
            print(f"dns {label}: ERROR {error}")

    OUT_JSON.write_text(json.dumps(RESULTS, indent=2, ensure_ascii=False))
    lines = [
        "# Warden comprehensive performance",
        "",
        f"- n={N} c={C}; large={LARGE_N}x{LARGE_C}; dns={DNS_N}; ws={WS_CONNS}x{WS_MSGS}",
        "",
        "| Scene | RPS/QPS/msg-s | MB/s | p50 | p95 | p99 | errors | protocol |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for item in RESULTS:
        if "rps" not in item:
            lines.append(f"| {item.get('name')} | - | - | - | - | - | {item.get('errors')} | {item.get('detail', '')} |")
            continue
        value = item.get("qps", item["rps"])
        lines.append(
            f"| {item['name']} | {value} | {item.get('mbps', 0)} | "
            f"{item['p50_ms']} ms | {item['p95_ms']} ms | {item['p99_ms']} ms | "
            f"{item['errors']} | {','.join(item.get('versions', [])) or item.get('proxy', '')} |"
        )
    OUT_MD.write_text("\n".join(lines) + "\n")
    print(f"wrote {OUT_JSON} and {OUT_MD}")
    return 0 if all(item.get("errors", 1) == 0 for item in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())

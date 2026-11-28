import asyncio
import gzip
import itertools
import json
import os
import random

from aiohttp import web

PORT = int(os.environ.get("PORT", "8080"))


def origin_headers() -> dict[str, str]:
    return {"X-Origin": "warden-e2e"}


async def healthz(_: web.Request) -> web.Response:
    return web.Response(text="ok", headers=origin_headers())


async def index(_: web.Request) -> web.Response:
    return web.Response(text="hello-origin", headers=origin_headers())


async def json_endpoint(_: web.Request) -> web.Response:
    return web.json_response({"ok": True, "origin": True}, headers=origin_headers())


async def token(_: web.Request) -> web.Response:
    return web.Response(text="token=abcdef", headers=origin_headers())


async def headers_endpoint(request: web.Request) -> web.Response:
    return web.json_response(
        {
            "method": request.method,
            "path": request.path,
            "query": dict(request.query),
            "headers": {key: value for key, value in request.headers.items()},
        },
        headers=origin_headers(),
    )


async def echo(request: web.Request) -> web.Response:
    body = await request.text()
    return web.json_response(
        {
            "method": request.method,
            "path": request.path,
            "query": dict(request.query),
            "headers": {key: value for key, value in request.headers.items()},
            "body": body,
        },
        headers=origin_headers(),
    )


async def echo_body(request: web.Request) -> web.Response:
    body = await request.text()
    return web.Response(text=body, headers=origin_headers())


async def gzip_endpoint(_: web.Request) -> web.Response:
    payload = gzip.compress(json.dumps({"gzip": True, "origin": True}).encode())
    return web.Response(
        body=payload,
        headers={
            **origin_headers(),
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
        },
    )


async def large(request: web.Request) -> web.Response:
    size = int(request.query.get("size", "1024"))
    size = max(0, min(size, 16 * 1024 * 1024))
    return web.Response(text="A" * size, headers=origin_headers())


UNIQUE_COUNTER = itertools.count()


async def unique_body(request: web.Request) -> web.Response:
    """Returns a differently sized/hashed body per request for benchmarks
    that must exercise unique content-addressed object writes."""
    size = int(request.query.get("size", "1048576"))
    size = max(1, min(size, 16 * 1024 * 1024))
    prefix = f"warden-unique-{next(UNIQUE_COUNTER):016x}-".encode()
    payload = (prefix + b"U" * size)[:size]
    return web.Response(
        body=payload,
        headers={**origin_headers(), "Content-Type": "application/octet-stream"},
    )


async def binary(_: web.Request) -> web.Response:
    payload = bytes(range(256)) * 64
    return web.Response(
        body=payload,
        headers={
            **origin_headers(),
            "Content-Type": "application/octet-stream",
        },
    )


async def status(request: web.Request) -> web.Response:
    code = int(request.match_info["code"])
    return web.Response(text=f"status-{code}", status=code, headers=origin_headers())


async def slow(request: web.Request) -> web.Response:
    ms = int(request.query.get("ms", "200"))
    await asyncio.sleep(ms / 1000)
    return web.Response(text="slow-ok", headers=origin_headers())


async def sse(request: web.Request) -> web.StreamResponse:
    response = web.StreamResponse(
        headers={
            **origin_headers(),
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
        }
    )
    await response.prepare(request)
    for index in range(5):
        await response.write(f"data: event-{index}\n\n".encode())
        await asyncio.sleep(0.05)
    await response.write(b"data: done\n\n")
    return response


async def websocket(request: web.Request) -> web.WebSocketResponse:
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    async for message in ws:
        if message.type == web.WSMsgType.TEXT:
            await ws.send_str(f"echo:{message.data}")
            if message.data == "close":
                break
        elif message.type == web.WSMsgType.ERROR:
            break
    return ws


async def fallback(_: web.Request) -> web.Response:
    return web.Response(text="fallback", headers=origin_headers())


async def random_bytes(_: web.Request) -> web.Response:
    payload = bytes(random.getrandbits(8) for _ in range(4096))
    return web.Response(
        body=payload,
        headers={**origin_headers(), "Content-Type": "application/octet-stream"},
    )


def build_app() -> web.Application:
    app = web.Application(client_max_size=32 * 1024 * 1024)
    app.router.add_get("/healthz", healthz)
    app.router.add_get("/", index)
    app.router.add_get("/json", json_endpoint)
    app.router.add_get("/token", token)
    app.router.add_get("/headers", headers_endpoint)
    app.router.add_get("/rewrite", headers_endpoint)
    app.router.add_route("*", "/rewrite-request", echo_body)
    app.router.add_route("*", "/regex-request", echo_body)
    app.router.add_get("/regex-response", token)
    app.router.add_get("/gzip-rewrite", gzip_endpoint)
    app.router.add_route("*", "/echo", echo)
    app.router.add_route("*", "/echo-body", echo_body)
    app.router.add_get("/gzip", gzip_endpoint)
    app.router.add_get("/large", large)
    app.router.add_get("/unique", unique_body)
    app.router.add_get("/binary", binary)
    app.router.add_get("/status/{code}", status)
    app.router.add_get("/slow", slow)
    app.router.add_get("/sse", sse)
    app.router.add_get("/ws", websocket)
    app.router.add_get("/random", random_bytes)
    app.router.add_get("/perf", index)
    app.router.add_get("/target", index)
    app.router.add_route("*", "/{tail:.*}", fallback)
    return app


if __name__ == "__main__":
    web.run_app(build_app(), host="0.0.0.0", port=PORT, access_log=None)

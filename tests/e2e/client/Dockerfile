FROM python:3.12-alpine

RUN apk add --no-cache curl bind-tools openssl ca-certificates bash \
    && pip install --no-cache-dir \
        "httpx[http2]" \
        aiohttp \
        dnspython \
        websocket-client

WORKDIR /tests

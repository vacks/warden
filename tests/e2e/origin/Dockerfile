FROM python:3.12-alpine

RUN apk add --no-cache curl ca-certificates \
    && pip install --no-cache-dir aiohttp

COPY server.py /app/server.py
WORKDIR /app

EXPOSE 8080
CMD ["python", "server.py"]

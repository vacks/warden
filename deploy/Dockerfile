ARG RUST_IMAGE=rust:bookworm
FROM ${RUST_IMAGE} AS builder

ARG CARGO_NET_OFFLINE=false
ENV CARGO_NET_OFFLINE=${CARGO_NET_OFFLINE}

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release -p warden-bin

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --system --uid 10001 --gid 0 --home-dir /var/lib/warden \
    --shell /usr/sbin/nologin warden

COPY --from=builder /app/target/release/warden /usr/local/bin/warden
COPY --from=builder /app/crates/warden-store/migrations /opt/warden/migrations

RUN mkdir -p /var/lib/warden /etc/warden /opt/warden/migrations \
    && chown -R 10001:0 /var/lib/warden /etc/warden /opt/warden/migrations

USER 10001

ENV WARDEN_CONFIG=/etc/warden/warden.toml \
    RUST_LOG=info

EXPOSE 8443 443 80 1080 8080
EXPOSE 53/udp
EXPOSE 53/tcp

ENTRYPOINT ["/usr/local/bin/warden"]
CMD ["all"]

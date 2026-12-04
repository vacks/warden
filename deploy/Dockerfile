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

COPY --from=builder /app/target/release/warden /usr/local/bin/warden
COPY --from=builder /app/crates/warden-store/migrations /opt/warden/migrations
COPY config/warden.toml /usr/local/share/warden/warden.toml
COPY deploy/docker-entrypoint.sh /usr/local/bin/warden-entrypoint.sh

RUN mkdir -p /var/lib/warden /etc/warden /opt/warden/migrations \
    && chmod +x /usr/local/bin/warden-entrypoint.sh

# Run as root so bind-mounted data directories work without host chown.
USER 0

ENV WARDEN_CONFIG=/etc/warden/warden.toml \
    RUST_LOG=info

EXPOSE 8443 443 80 1080 8080
EXPOSE 53/udp
EXPOSE 53/tcp

ENTRYPOINT ["/usr/local/bin/warden-entrypoint.sh"]
CMD ["all"]

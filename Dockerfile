# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM node:24-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20 AS web
WORKDIR /src/web
RUN npm install --global pnpm@11.22.0
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM rust:1.95.0-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS rust
ARG TARGETARCH
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
COPY tools/agent-dpop-client/ tools/agent-dpop-client/
# A changed COPY layer must invalidate Cargo artifacts from an earlier build.
RUN --mount=type=cache,id=veilway-cargo-registry-${TARGETARCH},target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=veilway-rust-${TARGETARCH},target=/src/target,sharing=locked \
    find crates tools/agent-dpop-client -type f -exec touch {} + \
    && cargo build --release --locked -p veilway-server \
    && cp /src/target/release/veilway-server /tmp/veilway-server

FROM debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587 AS runtime
LABEL org.opencontainers.image.title="Veilway" \
      org.opencontainers.image.description="Secretless access gateway for AI agents" \
      org.opencontainers.image.source="https://github.com/TheBlindM/Veilway" \
      org.opencontainers.image.url="https://github.com/TheBlindM/Veilway" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates curl openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 veilway \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin veilway \
    && install -d -o veilway -g veilway /data
WORKDIR /app
COPY --from=rust /tmp/veilway-server /usr/local/bin/veilway-server
COPY --from=web /src/web/dist /app/web/dist
COPY --chmod=755 scripts/docker-entrypoint.sh /usr/local/bin/veilway-entrypoint
ENV VEILWAY_LISTEN_ADDR=0.0.0.0:8080 \
    VEILWAY_WEB_DIST=/app/web/dist \
    VEILWAY_DATA_DIR=/data
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD curl --fail --silent --max-time 2 http://127.0.0.1:8080/readyz || exit 1
ENTRYPOINT ["/usr/local/bin/veilway-entrypoint"]

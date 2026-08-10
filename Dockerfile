# hermes-relay-connector — single static binary in a FROM-scratch image.
#
#   docker run -v hrc-data:/data \
#     -e HRC_ADMIN_TOKEN=... \
#     -e HRC_DISCORD_TOKEN=... \
#     -p 8420:8420 \
#     ghcr.io/nabi-allenby/hermes-relay-connector

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev ca-certificates
WORKDIR /src
# Dependency-only layer: build the full dep graph against a stub crate so
# this (slow) layer is cached until Cargo.{toml,lock} change. The stub's own
# fingerprints/artifacts are removed so the real source always recompiles —
# COPY can carry mtimes older than the stub build, which would otherwise let
# cargo ship the stub binary.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
    && echo '' > src/lib.rs \
    && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src \
       target/release/hrc \
       target/release/.fingerprint/hermes-relay-connector-* \
       target/release/.fingerprint/hrc-* \
       target/release/deps/hrc-* \
       target/release/deps/hermes_relay_connector-* \
       target/release/deps/libhermes_relay_connector-*
COPY src ./src
# /data is created (and owned) here because scratch has no shell to chown in;
# 65532 is the distroless "nonroot" convention.
RUN cargo build --release --locked && mkdir -p /data && chown 65532:65532 /data

FROM scratch
COPY --from=build /src/target/release/hrc /hrc
# Scratch has no filesystem — bring the state directory with us so the
# default HRC_DB=/data/hrc.db works even without a mounted volume.
COPY --from=build --chown=65532:65532 /data /data
# twilight/reqwest verify TLS via the platform trust store; scratch has none,
# so ship the Mozilla CA bundle and point the loaders at it.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    HRC_LISTEN=0.0.0.0:8420 \
    HRC_DB=/data/hrc.db
VOLUME /data
EXPOSE 8420
# Non-root (#9): numeric so Kubernetes `runAsNonRoot: true` can verify it.
# A mounted /data volume needs matching ownership (fsGroup: 65532).
USER 65532:65532
ENTRYPOINT ["/hrc"]

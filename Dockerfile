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
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked && mkdir -p /data

FROM scratch
COPY --from=build /src/target/release/hrc /hrc
# Scratch has no filesystem — bring the state directory with us so the
# default HRC_DB=/data/hrc.db works even without a mounted volume.
COPY --from=build /data /data
# twilight/reqwest verify TLS via the platform trust store; scratch has none,
# so ship the Mozilla CA bundle and point the loaders at it.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    HRC_LISTEN=0.0.0.0:8420 \
    HRC_DB=/data/hrc.db
VOLUME /data
EXPOSE 8420
ENTRYPOINT ["/hrc"]

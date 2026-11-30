# Rust relay image: a static musl binary in
# an otherwise empty image. Build from the repository root:
#   docker build -t gaius-relay-node-rs .
# The multi-architecture index of rust:1.99.0-alpine, pinned by digest.
FROM rust:1.99.0-alpine@sha256:0cce0a5e0e8ba67b455257a3a02a1d99005f382748789d6464460028810f1627 AS build
RUN apk add --no-cache musl-dev make
WORKDIR /src
COPY . .
RUN cargo build --release --locked \
 && mkdir -p /out/tmp \
 && cp target/release/relay-node-rs /out/relay-node-rs \
 && chown 65532:65532 /out/tmp \
 && chmod 0700 /out/tmp

FROM scratch
COPY --from=build /out/relay-node-rs /relay-node-rs
COPY --from=build --chown=65532:65532 /out/tmp /tmp
USER 65532:65532
ENV GAIUS_BRIDGE_HOST=0.0.0.0 GAIUS_BRIDGE_PORT=8080
EXPOSE 8080
CMD ["/relay-node-rs", "node"]

# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --bin openmft && mkdir -p /var/lib/openmft

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/openmft /usr/local/bin/openmft
COPY --from=builder --chown=65532:65532 /var/lib/openmft /var/lib/openmft
WORKDIR /var/lib/openmft
EXPOSE 2222 8080 8443
ENTRYPOINT ["/usr/local/bin/openmft"]
CMD ["serve", "--config", "/etc/openmft/openmft.yaml"]

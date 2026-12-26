# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --bin openmft

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/openmft /usr/local/bin/openmft
WORKDIR /var/lib/openmft
EXPOSE 2222 8080 8443
ENTRYPOINT ["/usr/local/bin/openmft"]
CMD ["serve", "--config", "/etc/openmft/openmft.yaml"]

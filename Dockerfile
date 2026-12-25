FROM rust:1.101-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY src ./src

RUN cargo build --release --locked --bin ot-mcp-gate

FROM gcr.io/distroless/static-debian12:nonroot

USER nonroot:nonroot
COPY --from=builder /src/target/release/ot-mcp-gate /usr/local/bin/ot-mcp-gate

EXPOSE 8787 8788
ENTRYPOINT ["/usr/local/bin/ot-mcp-gate"]

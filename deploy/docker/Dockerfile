FROM rust:1.87-bookworm@sha256:251cec8da4689d180f124ef00024c2f83f79d9bf984e43c180a598119e326b84 AS builder

WORKDIR /workspace

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY services ./services
COPY tests/fixtures ./tests/fixtures

RUN cargo build --locked --release \
    --package withhuman-collector \
    --package withhuman-decision \
    --package withhuman-generator \
    --package withhuman-mcp-fixture

ARG BINARY
RUN cp "/workspace/target/release/${BINARY}" /service

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /service /usr/local/bin/service

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/service"]

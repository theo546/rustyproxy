FROM rust:1.99-alpine AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY bench bench
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
    && cp target/release/rustyproxy /rustyproxy

FROM build AS check
# For the tests, such as --skip=NAME.
ARG TEST_ARGS=
RUN rustup component add clippy rustfmt
COPY tests tests
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo fmt --all --check \
    && cargo clippy --workspace --all-targets --locked -- -D warnings \
    && cargo test --workspace --locked -- $TEST_ARGS

FROM scratch
ARG GIT_COMMIT=unknown
LABEL org.opencontainers.image.revision=$GIT_COMMIT
COPY --from=build /rustyproxy /rustyproxy
ENTRYPOINT ["/rustyproxy"]
CMD ["/config/config.json"]

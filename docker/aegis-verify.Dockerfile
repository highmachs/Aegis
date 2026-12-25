FROM ghcr.io/foundry-rs/foundry:latest AS foundry
FROM rust:bookworm

COPY --from=foundry /usr/local/bin/forge /usr/local/bin/forge
COPY --from=foundry /usr/local/bin/cast /usr/local/bin/cast
COPY --from=foundry /usr/local/bin/anvil /usr/local/bin/anvil

RUN rustup toolchain install 1.99.1 --component rustfmt --component clippy \
    && rustup default 1.99.1 \
    && apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake ninja-build python3 python3-pip pkg-config libsqlite3-dev \
    && rm -rf /var/lib/apt/lists/* \
    && pip3 install --no-cache-dir --break-system-packages halmos slither-analyzer

WORKDIR /workspace
CMD ["bash"]

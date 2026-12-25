set shell := ["pwsh", "-NoLogo", "-Command"]

default:
    @just --list

build-oracle:
    cmake -S oracles/cpp -B oracles/cpp/build -G Ninja
    cmake --build oracles/cpp/build

build-contracts:
    cd contracts && forge build --sizes

build-rust:
    cargo build --workspace

check-rust:
    cargo check --workspace --all-targets
    cargo clippy --workspace --all-targets -- -D warnings

test-sol:
    cd contracts && forge test --isolate

test-rust:
    cargo test --workspace

test-all: build-oracle build-contracts test-sol test-rust ledger-check

ledger-check:
    cargo run -p aegis-cli -- ledger-check --path verification/status.toml

bench-gas:
    mkdir -Force bench/results | Out-Null
    cd contracts && forge test --match-path test/gas/GasBench.t.sol --isolate

bench-rust:
    cargo bench -p testkit --bench eval_bench -- --sample-size 20

doctor:
    cargo run -p aegis-cli -- doctor

anvil:
    anvil --hardfork osaka --block-time 1

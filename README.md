<div align="center">

<img src="docs/assets/aegis-banner.svg" alt="AEGIS Smart-Account Security, Recovery & Authorization Policy Engine" width="100%" />

<br/>

![Solidity](https://img.shields.io/badge/Solidity-0.8.33%20(Osaka)-363636?style=for-the-badge&logo=solidity&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-1.99.1%20no__std-000000?style=for-the-badge&logo=rust&logoColor=white)
![C++23](https://img.shields.io/badge/C%2B%2B-23%20Oracle-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)
![ERC-4337](https://img.shields.io/badge/ERC--4337-v0.9.0-22d3ee?style=for-the-badge)
![EIP-7702](https://img.shields.io/badge/EIP--7702-Mode%20B-34d399?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-60a5fa?style=for-the-badge)

**Bounded session policies · Guardian recovery & timelocks · Triple-language hash parity · REVM preflight**

[Architecture](#architecture) · [Security Hard Floors](#security-hard-floors) · [Benchmarks](#benchmarks) · [Verification](#verification) · [Quick Start](#quick-start)

</div>

---

## Why AEGIS

Most smart-wallet losses do not come from broken cryptography. They come from unlimited ERC-20 approvals, compromised hot or bot keys, phishing signatures, and single-key loss.

AEGIS separates **cold ownership** from **constrained execution**. Apps and automated agents receive revocable session keys bound to Merkle-tree call policies, per-window spend caps, sensitive-selector blocks, and balance post-conditions. If a primary key leaks, `t-of-n` guardians can lock the account immediately and rotate ownership after a mandatory timelock.

---

## Architecture

<div align="center">
  <img src="docs/assets/aegis-architecture.svg" alt="AEGIS System Architecture" width="100%" />
</div>

| Layer | Component | Responsibility |
| --- | --- | --- |
| **Smart Account** | `AegisAccount` (`22,081 B`) | ERC-4337 v0.9 & ERC-7821 execution core. Contains **zero `DELEGATECALL`**, `nonReentrantAegis` (`tstore`), ERC-7201 storage namespaces. |
| **EIP-7702 Mode B** | `AegisDelegate7702` (`22,081 B`) | Upgrades existing EOAs with identical bytecode hash (`0xd7e2...265f`) and slot-0 collision immunity via ERC-7201. |
| **Governance** | `AegisGovernance` (`19,387 B`) | Isolated admin queue (`>= 12h` floor), instant tightening / delayed loosening, guardian lock sub-machine, recovery state machine via `CALL`. |
| **Stateless Helper** | `AegisHelper` (`9,655 B`) | Pure/view `STATICCALL` verifier for `AegisInit`, `SessionConfig`, ERC-7739 nested typed data, and balance post-conditions. |
| **Signers** | `P256Verifier`, `WebAuthnVerifier`, `WeightedMultiSigner` | Passkey (P-256 / WebAuthn) and weighted multi-signer verification libraries. |
| **Policy Engine** | `policy-core` (Rust `#![no_std]`) | `#![forbid(unsafe_code)]` reference semantics for `evaluate` and `evaluate_static`. |
| **Oracle** | `aegis-oracle` (C++23) | Independent Keccak-256, EIP-712 `Rule` ABI encoding, and sorted-pair Merkle tree verifier. |
| **Daemon & Sim** | `aegisd` + `policy-sim` (`revm`) | Local IPC / bearer-authenticated HTTP JSON-RPC (`aegis_*`, ERC-5792 `wallet_*`), preflight trace inspection, risk scoring, RFC-8785 hash-chained verdict log. |

---

## Security Hard Floors

| Floor | Guarantee |
| --- | --- |
| **HF-1** | Session calls targeting `address(this)`, `EntryPoint`, or `address(0)` are rejected (`CODE_HARD_FLOOR_VIOLATION`). |
| **HF-2** | Zero `DELEGATECALL` instructions in `AegisAccount` (`CALL` to governance, `STATICCALL` to helper). |
| **HF-3** | `validateUserOp` performs zero `SSTORE` writes (verified via Slither and live Pimlico Alto ERC-7562 trace). |
| **HF-4 / HF-5** | ETH transfers accept empty calldata only; `FLAG_OPAQUE_TAIL` is mutually exclusive with `FLAG_ASSET_OUTFLOW`. |
| **HF-6** | Native ETH uses `address(0)` across unified budget tables; ERC-721/1155 transfers track `self` source only. |
| **HF-7 / HF-8** | 11 sensitive selectors (e.g. `setApprovalForAll`, `upgradeTo`) require explicit allow flags; `OP_ADDR_EQ` / `OP_ADDR_NEQ` reject dirty upper 96 bits. |

See [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md) for the full residual risk register (`R-01`–`R-07`).

---

## Benchmarks

All figures measured locally (`solc 0.8.33`, `evm_version = "osaka"`, `optimizer_runs = 1`, `via_ir = true`, `bytecode_hash = "none"`). Full table in [bench/REPORT.md](bench/REPORT.md).

### On-Chain Gas & Runtime Size

| Scenario | Measured | Notes |
| --- | ---: | --- |
| `AegisAccount` / `AegisDelegate7702` | **22,081 B** | Under 90% EIP-170 ceiling (`22,118 B`), 8/8 Windows ↔ WSL2 keccak256 match |
| `B-01` Owner ETH transfer | **130,343 gas** | vs SimpleAccount `152,672 gas` (**−22,329 gas**) |
| `B-04` Session (`FULL_STATIC`) | **184,129 gas** | +9,857 gas over `SIG_ONLY` (`174,272 gas`) |
| `B-06` Depth-10 / 1,024 rules | **229,126 gas** | `MerkleLib` verify: **121 gas** (`B-20`) |
| `B-10` Admin queue / exec / cancel | **123,027 / 66,030 / 45,264 gas** | Isolated `AegisGovernance` `CALL` |
| `B-11` Lock / init / exec recovery | **87,673 / 166,538 / 100,633 gas** | Guardian emergency freeze & timelock rotation |
| `B-12` EIP-7702 owner transfer | **130,349 gas** | Identical runtime code hash to Mode A |
| `B-13` Factory `createAccount` | **458,430 gas** | Minimal `45 B` EIP-1167 proxy clone |
| `B-15` Bundle amortization (1 / 4 / 16 ops) | **174,272 / 97,949 / 77,336 gas/op** | Per-op cost drops 55.6% at batch size 16 |

### Off-Chain Rust Evaluator (`Criterion`)

| Benchmark | Measured |
| --- | ---: |
| `eval_16rules/4` (policy evaluation) | **24.17 µs** |
| `compile_toml/1024` (1,024-rule Merkle compile) | **18.94 ms** |

---

## Verification

Every invariant in `verification/status.toml` (`56` invariants) maps strictly to empirically executed tools:

| Layer | Tooling | Outcome |
| --- | --- | --- |
| **Symbolic (Solidity)** | `halmos 0.3.3` (`AegisHalmos.t.sol`) | 9 real symbolic proofs covering `PolicyLib`, `MerkleLib`, `SpendLib`, `NonceLib`, `ECDSA` |
| **Symbolic (Rust)** | `kani -Z stubbing` (`kani_proofs.rs`) | 4 `BTreeMap`-free symbolic harnesses (`ruint` `U256::gt` hits upstream Kani `#4770`, covered by Halmos + `proptest`) |
| **Stateful Fuzzing** | Foundry invariant, `medusa 1.5.1`, `echidna 2.4.0` | Shared `AegisHandler.sol` / `AegisFuzzTarget.sol` with ghost provenance & epoch monotonicity |
| **Static & Model Check** | `slither 0.11.6`, `solc` SMTChecker CHC (Z3), `quint` | Zero High findings; admin/recovery state machine safety verified in `verification/admin_recovery.qnt` |
| **Mutation Testing** | `cargo-mutants` + parallel Solidity IR sweep | `policy-core`: **87.01%** (`308/354`); `M-05`–`M-15`: **11/11 killed** (4 real test gaps caught & fixed; see [m01_m15_report.md](verification/m01_m15_report.md)) |
| **Differential & Bundler** | Rust ↔ C++23 ↔ `revm`, live Pimlico Alto (`EntryPoint v0.9.0`) | Zero divergence; Mode A & Mode B bundling/mining + `AA24` rejection + zero-`SSTORE` ERC-7562 trace |

---

## Quick Start

### 1. Install Prerequisites (Windows)

```bat
setup.bat
```

Or install manually: Rust (`1.99.1`), Foundry (`forge`, `cast`, `anvil`), CMake + Ninja + C++23 compiler, and Python `3.12+` with `rich`.

### 2. Configure Environment

```bat
copy .env.example .env
```

All RPC endpoints, chain IDs, and DB URLs come from environment variables (see `.env.example`).

### 3. Build & Run

```bat
:: Build Rust CLI & daemon
cargo build -p aegis-cli --release

:: Build C++23 oracle
cmake -S oracles/cpp -B oracles/cpp/build -G Ninja && cmake --build oracles/cpp/build

:: Build Solidity contracts
cd contracts && forge build --sizes && cd ..

:: Compile & explain a policy
aegis policy compile policies/dex-trader.toml --account 0x1111111111111111111111111111111111111111

:: Check verification ledger
aegis ledger-check --path verification/status.toml

:: Launch interactive terminal walkthrough (starts local Anvil + aegisd automatically)
demo.bat
```

---

## Repository Layout

```text
.
├── contracts/          Solidity 0.8.33 smart account, governance, helper, verifiers & suites
├── crates/             Rust workspace (policy-core, codec, sim, risk, audit, chain, campaign, aegisd, cli)
├── oracles/cpp/        Independent C++23 Keccak-256 / EIP-712 / Merkle oracle
├── policies/           Sample declarative TOML policies
├── artifacts/          Deterministic bytecode size & keccak256 manifest
├── bench/              Gas benchmarks & REPORT.md
├── verification/       status.toml ledger, Quint model, m01_m15_report.md
├── docker/             Reproducible chain & verifier Dockerfiles
├── docs/               Architecture, threat model, ecosystem drift report, runbooks & animated SVGs
├── demo.bat / demo.py  Live terminal walkthrough against Anvil + aegisd + C++23 oracle
├── setup.bat           Windows prerequisite setup helper
├── my learnings.md     Personal engineering notes from building AEGIS
├── SECURITY.md         Hard floors & vulnerability reporting
└── LICENSE             MIT
```

---

<div align="center">
  <sub>Built by <a href="https://github.com/highmachs">highmachs</a> · MIT Licensed</sub>
</div>

# AEGIS Architecture

AEGIS combines an ERC-4337 v0.9 + EIP-7702 smart account suite with a zero-unsafe-Rust policy/simulation/audit sidecar and an independent C++23 oracle.

## On-Chain Separation (EIP-170 & Storage Isolation)
- **`AegisAccount`** (`22,081 B` runtime, `<= 22,118 B` 90% EIP-170 target): AA core (`validateUserOp`, `execute`, `executeSession`, `createSession`/`revoke*`, `isValidSignature`, `nonReentrantAegis`, `checkLayout`). Delegates ZERO calls (`DELEGATECALL` banned under HF-2).
- **`AegisGovernance`**: Separated admin queue, asymmetric timing delays (`>= 12h`), lock/unlock sub-machine, and guardian recovery state machine, invoked by `AegisAccount` via `CALL` with caller appended (`_origCaller()`), preserving event emission on `address(account)`.
- **`AegisHelper`**: Stateless `STATICCALL` verifier for `AegisInit` (Mode B EIP-7702), `SessionConfig` structural checks, and ERC-7739 nested typed data.
- **ERC-7201 Namespaced Storage**: `aegis.core`, `aegis.budget`, `aegis.sessions`, `aegis.admin`, `aegis.recovery` ensure slot-0 collision immunity during Mode B EOA delegation (`test_S14`).

## Off-Chain Engine & Differential Parity
- **`policy-core`**: `#![no_std]`, `#![forbid(unsafe_code)]` reference semantics for `evaluate` and `evaluate_static`.
- **`policy-codec`**: TOML DSL -> sorted-pair Merkle trees (`T-39` narrow `neq` ban).
- **`aegis-oracle` (C++23)**: Independent Keccak-256 + Rule ABI + sorted-pair Merkle engine (`INV-DIFF-3`).
- **`policy-sim` / `policy-risk` / `policy-audit` / `aegisd`**: `revm v43` pre-flight trace inspection, risk scoring, RFC-8785 JCS SHA-256 tamper-evident SQLite logs + Ed25519 checkpoints, and JSON-RPC (`aegis_*`, `wallet_*`).

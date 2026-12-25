# Security Policy

## Scope & Hard Floors

AEGIS enforces strict defense-in-depth invariants across its smart-account contracts and off-chain Rust policy engine:

- **HF-1 (Target Floor):** Session calls targeting `address(this)`, `ENTRY_POINT`, or `address(0)` are rejected (`CODE_HARD_FLOOR_VIOLATION`).
- **HF-2 (No Delegatecall):** `AegisAccount` contains zero `DELEGATECALL` instructions. Governance runs via `CALL` and stateless validation helpers run via `STATICCALL`.
- **HF-3 (ERC-7562 Validation Purity):** `validateUserOp` writes zero persistent storage slots (`SSTORE`).
- **HF-4 / HF-5 (Calldata Boundaries):** ETH transfer rules accept empty calldata only; `FLAG_OPAQUE_TAIL` is mutually exclusive with `FLAG_ASSET_OUTFLOW`.
- **HF-7 / HF-8 (Selectors & Dirty Bits):** Sensitive selectors require explicit allow flags; `OP_ADDR_EQ` and `OP_ADDR_NEQ` require zeroed upper 96 bits.
- **No `unsafe` Core:** `policy-core` is `#![no_std]` and `#![forbid(unsafe_code)]`.

## Deployment Notice

This repository is a solo engineering and verification build. Do not deploy contracts to mainnet with real user funds without conducting an independent third-party security review and configuring hardware-key governance.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories on this repository rather than opening a public issue. Include a minimal reproduction case (Foundry test, calldata payload, or Rust evaluator input), affected module, and impact assessment.

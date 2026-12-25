# Threat Model, Hard Floors & Residual Risk Register

## Hard Floors
- **HF-1**: Session calls to `address(this)`, `ENTRY_POINT`, or `address(0)` are rejected (`CODE_HARD_FLOOR_VIOLATION`, verified in `S-20` and `check_matches_complete_floor`).
- **HF-2**: `AegisAccount` contains zero `DELEGATECALL` instructions (`governance` via `CALL`, `helper` via `STATICCALL`).
- **HF-3**: `validateUserOp` writes zero persistent storage slots (`S-18`, Slither, live Pimlico Alto ERC-7562 `writes: {}` trace).
- **HF-4 / HF-5**: ETH transfers allow empty calldata only; `FLAG_OPAQUE_TAIL` is mutually exclusive with `FLAG_ASSET_OUTFLOW` (`validateRuleStructure`).
- **HF-6**: Native ETH uses `address(0)` across all budget tables; ERC-721/1155 transfers track `self` source only.
- **HF-7 / HF-8**: 11 sensitive approval/ownership/upgrade selectors require explicit `FLAG_ALLOW_SENSITIVE` + `hardCaps.allowSensitive`; `OP_ADDR_EQ` / `OP_ADDR_NEQ` enforce zero upper 96 bits (`S-09`, `M-15`).

## Residual Risks & Owner Decisions (R-01..R-07, AC-17)

| ID | Residual Risk | Control & Owner Decision | Status |
| --- | --- | --- | --- |
| R-01 | Mode B root EOA key theft is unrecoverable by contract logic | Accepted for Mode B (hardware/cold root EOA); mitigate with delegate daily key, real-time monitoring, and `aegis migrate` (`S-13`, `S-14`) | Accepted |
| R-02 | Threshold `t` colluding guardians | Mitigated via diverse guardian types, `t >= 2`, long `recoveryDelay >= 48h`, `owner`/`lock` cancel paths (`S-05`, `S-06`), and indexing alerts | Accepted |
| R-03 | Post-condition failure reverts and account pays gas | Mitigated via `maxOpCost`, mandatory `aegisd` `revm` simulation pre-check (`eval` + `wallet_sendCalls`), and explicit rule pins (`S-15`) | Accepted |
| R-04 | Malicious token lies about balances (`balanceOf` spoofing) | Mitigated by allowlisting audited ERC-20 tokens only in `watchedTokens` and pinning spender/recipient targets (`S-15`) | Accepted |
| R-05 | Fixed-window `2x` boundary burst across epoch edge | Documented invariant `INV-SPEND-8` (`S-11`); operator sets per-window caps at `<= 50%` peak tolerance | Accepted |
| R-06 | Single-bundler censorship or outage | Mitigated via ERC-4337 public mempool fallback and direct `EntryPoint.handleOps` submission CLI (`aegis` / foundry) | Mitigated |
| R-07 | Upstream `EntryPoint v0.9` vulnerability (A-1) | Mitigated via pinned bytecode hash in `artifacts/manifest.json` (`0x433709009B8330FDa32311DF1C2AFA402eD8D009`) and emergency `lock()` | Mitigated |

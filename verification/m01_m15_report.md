# Mandatory Mutant Verification Report (PRD 12.8 — Empirical)

Executed on Windows native (`forge 1.10.1`, `solc 0.8.33`, `via_ir = true`, `evm_version = osaka`) in isolated parallel worker copies (`C:\Temp\m_workers`, leaving `Project/contracts/src/` untouched).

| ID | Source File | Mutation | Targeted Test | Empirical Result | Notes |
| --- | --- | --- | --- | --- | --- |
| M-01 | `src/core/AegisAccount.sol` | Remove `lockedUntil` check in `executeSession` | `test_S04_OwnerKeyTheftTimeline` / `test_DirectEntryPoint_LockedAndRevokedEpoch` | **SURVIVED** on `S-04` (`155.2s`); single-layer test added (`PASS`, gas `587,489`) | `S-04` goes through `handleOps`; direct `vm.prank(ep)` test now covers `executeSession`. |
| M-02 | `src/core/AegisAccount.sol` | Change `block.timestamp > s.hot.validUntil` to `>=` | `test_S22_TimeBoundaryInclusive` | **KILLED** (`148.0s`) | Inclusive `validUntil` boundary enforced. |
| M-03 | `src/core/AegisAccount.sol` | Drop `s.hot.epoch != core.sessionEpoch` in `executeSession` | `test_S04_OwnerKeyTheftTimeline` / `test_DirectEntryPoint_LockedAndRevokedEpoch` | **SURVIVED** on `S-04` (`156.2s`); single-layer test added | Defense in depth: `validateUserOp` also enforces `s.hot.epoch != currentEpoch`. |
| M-04 | `src/core/AegisAccount.sol` | Skip early `s.hot.callsUsed += uint32(n)` before external calls | `test_S08_ReentrancyThroughHooks` | **SURVIVED** (`153.5s`) | Defense in depth: `nonReentrantAegis` (`tstore` transient lock) blocks reentrancy. |
| M-05 | `src/core/AegisAccount.sol` | Remove `core.ownerEpoch++` in `govApply` | `test_S04_OwnerKeyTheftTimeline` | **KILLED** (`136.1s`) | First-pass parallel sweep. |
| M-06 | `src/core/AegisGovernance.sol` | Remove strictly-increasing `gid <= prevId` check | `test_M06_M10_M12_GuardianOrderChainIdAndZeroExpiry` | **KILLED** (`133.1s`) | First-pass parallel sweep. |
| M-07 | `src/core/AegisGovernance.sol` | Remove `paramsHash != op.paramsHash` check | `test_AllCustomErrorsTriggered` | **KILLED** (`133.3s`) | First-pass parallel sweep. |
| M-08 | `src/core/AegisHelper.sol` | Remove `delta > declared` post-condition revert | `test_S15_LyingOrDrainingTokenRevertsPostCondition` | **KILLED** (`118.5s`) | First-pass parallel sweep. |
| M-09 | `src/libs/PolicyLib.sol` | Disable HF-1 target check (`if (false)`) | `test_S20_SelfCallAndDepositDrain` | **KILLED** (`75.0s`) | Initially masked by `FLAG_WILDCARD_SELECTOR`; killed after adding exact-selector `ep.withdrawTo` rule. |
| M-10 | `src/core/AegisGovernance.sol` | Replace `domSep` with `bytes32(0)` in `initiateRecovery` | `test_M06_M10_M12_GuardianOrderChainIdAndZeroExpiry` | **KILLED** (`72.0s`) | Initially survived without positive control; killed after adding valid-`domSep` recovery assertion. |
| M-11 | `src/core/AegisGovernance.sol` | Allow `KIND_LOOSEN_DELAY` as instant | `test_S07_DelayShorteningFixedReadyAt` | **KILLED** (`86.7s`) | First-pass parallel sweep. |
| M-12 | `src/core/AegisHelper.sol` | Remove `cfg.validUntil == 0` guard | `test_M06_M10_M12_GuardianOrderChainIdAndZeroExpiry` | **KILLED** (`82.6s`) | First-pass parallel sweep. |
| M-13 | `src/core/AegisAccount.sol` | Remove `laneType != LANE_OWNER` check for `sigType 0x00` | `test_S18_FieldTamperMatrix` | **KILLED** (`56.3s`) | Initially survived without cross-lane test; killed after submitting owner sig on `LANE_SESSION`. |
| M-14 | `src/libs/SpendLib.sol` | `sWinIdx == tb.windowIndex` → `>=` (`M-14-ge`, never resets); `<=` is equivalent under monotonic `block.timestamp` | `test_S11_WindowBoundary2xBound` | **KILLED** (`117.9s`, `M-14-ge`) | `<=` survived (`71.3s`) because `block.timestamp >= anchor` never decreases; non-equivalent `>=` killed. |
| M-15 | `src/libs/PolicyLib.sol` | Drop `(uint256(word) >> 160) == 0` in `OP_ADDR_NEQ` | `test_S09_DirtyBitDenylistBypass` | **KILLED** (`121.0s`) | Initially survived with dirty-bit `forbidden` only; killed after adding dirty-bit `allowed` assertion. |

## Summary
- **`M-05`–`M-15`:** **11/11 killed** (`M-14` non-equivalent `>=` killed; `<=` equivalent under monotonic EVM time).
- **Strengthened unmutated tests:** `test_M06_M10_M12_GuardianOrderChainIdAndZeroExpiry`, `test_S09_DirtyBitDenylistBypass`, `test_S18_FieldTamperMatrix`, `test_S20_SelfCallAndDepositDrain` — **4/4 `PASS`** (`11.59ms`, `CLEAN_EXIT=0`).

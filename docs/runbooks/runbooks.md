# AEGIS Operational Runbooks

## 1. Suspected Owner-Key Compromise (Mode A)
1. A guardian immediately calls `account.lock()`.
2. If still accessible, revoke active sessions (`revokeAllSessions`).
3. Threshold `t` guardians sign EIP-712 `RecoveryApproval` for the new safe owner signer.
4. Submit `initiateRecovery(req, sigs)` (AM-03 keeps the account locked until `expiresAt`).
5. Wait `recoveryDelay` (default 72h), then execute `executeRecovery()`.
6. Verify `ownerEpoch` and `sessionEpoch` incremented, rotate dependent credentials, and audit `aegis audit verify`.

## 2. Mode B Root EOA Key Compromise
1. **Severity Critical**: Lock cannot block a direct EOA EIP-7702 redelegation (`R-01`).
2. Immediately sweep assets via `aegis migrate` to a fresh Mode A account or new EOA.
3. Clear delegation (`address(0)` authorization) if the EOA is still reachable, and treat the old EOA as permanently burned.

## 3. Lost Guardian
1. Queue `ADD_GUARDIAN` for the replacement guardian and `REMOVE_GUARDIAN` for the lost one (`adminDelay` applies).
2. Ensure threshold `t` remains satisfiable (`t <= n` and `t > n/2` for `n >= 3`) at every step.

## 4. Bundler Outage
1. Switch `bundler_url` in `aegis.toml` to a backup ERC-4337 bundler.
2. Fallback to public mempool or direct `EntryPoint.handleOps([op], beneficiary)` submission via `aegis`.

## 5. EntryPoint Advisory
1. Immediately lower hard caps to zero (`LOWER_HARDCAP` is instant tightening) and call `revokeAllSessions()`.
2. Monitor upstream EntryPoint security advisories and migrate to a new EntryPoint release via Mode A replacement or Mode B redelegation.

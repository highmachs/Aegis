#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use alloy::primitives::{Address, B256, U256, keccak256};
use alloy::providers::{Provider, ProviderBuilder};
use alloy::sol;
use alloy::sol_types::SolEvent;
use policy_audit::{Alert, AlertSeverity, AuditKind, AuditRecordInput, AuditSource, AuditStore};
use serde::{Deserialize, Serialize};
use thiserror::Error;

sol! {
    #[sol(rpc)]
    interface IAegisAccountChain {
        function getCoreState() external view returns (
            bytes memory ownerSigner,
            uint64 ownerEpoch,
            uint64 sessionEpoch,
            uint64 adminEpoch,
            uint48 lockedUntil,
            uint8 mode,
            uint8 layoutVersion,
            bool initialized
        );
        function domainSeparator() external view returns (bytes32);
    }

    #[sol(rpc)]
    interface IAegisFactoryChain {
        function getAddress(bytes calldata cfg, bytes32 userSalt) external view returns (address);
    }

    event OwnerExecuted(bytes32 indexed userOpHash, bytes32 callsHash, uint32 callCount);
    event SessionExecuted(uint184 indexed sessionId, bytes32 indexed userOpHash, bytes32 callsHash, uint32 callCount, uint256 nativeSpent);
    event SessionCreated(
        uint184 indexed sessionId,
        bytes32 indexed signerHash,
        bytes32 policyRoot,
        uint48 validAfter,
        uint48 validUntil,
        uint64 sessionEpoch,
        uint32 callLimit,
        uint8 flags,
        bytes policyBlob
    );
    event SessionStrike(uint184 indexed sessionId, uint8 reasonCode, uint8 strikes, bytes32 indexed userOpHash);
    event SessionSuspended(uint184 indexed sessionId);
    event AdminExecuted(bytes32 indexed opId, uint8 kind, bytes32 paramsHash);
    event RecoveryExecuted(uint64 indexed recoveryNonce, bytes32 indexed newOwnerHash);
    event Locked(bytes32 indexed guardianHash, uint48 until);
    event RecoveryInitiated(uint64 indexed recoveryNonce, bytes32 indexed newOwnerHash, uint48 executeAfter, uint48 expiresAt, uint8 approvals, bool lockedAtInit);
    event OwnerRotated(bytes32 indexed oldSignerHash, bytes32 indexed newSignerHash, uint64 ownerEpoch, uint64 sessionEpoch);
}

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("EIP-7702 authorization refused: chain_id == 0 is forbidden (T-23)")]
    ZeroChainIdAuth,
    #[error("EIP-7702 delegate {0:#x} not in release allowlist")]
    UnallowlistedDelegate(Address),
    #[error("EIP-7702 authorization nonce mismatch: expected {expected}, got {got}")]
    AuthNonceMismatch { expected: u64, got: u64 },
    #[error("RPC error: {0}")]
    Rpc(String),
    #[error("audit error: {0}")]
    Audit(#[from] policy_audit::AuditError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Eip7702AuthInput {
    pub chain_id: u64,
    pub delegate: Address,
    pub nonce: u64,
    pub self_sponsored: bool,
    pub expected_eoa_nonce: u64,
}

/// Validates EIP-7702 authorization parameters per PRD 1.5, 9.4, NONCE-R5, S-13, T-23.
///
/// # Errors
/// Returns `ChainError` on zero chain ID, unallowlisted delegate, or nonce mismatch.
pub fn validate_7702_authorization(
    auth: &Eip7702AuthInput,
    allowlisted_delegates: &BTreeSet<Address>,
) -> Result<(), ChainError> {
    if auth.chain_id == 0 {
        return Err(ChainError::ZeroChainIdAuth);
    }
    if !allowlisted_delegates.contains(&auth.delegate) {
        return Err(ChainError::UnallowlistedDelegate(auth.delegate));
    }
    let expected = if auth.self_sponsored {
        auth.expected_eoa_nonce.saturating_add(1)
    } else {
        auth.expected_eoa_nonce
    };
    if auth.nonce != expected {
        return Err(ChainError::AuthNonceMismatch {
            expected,
            got: auth.nonce,
        });
    }
    Ok(())
}

/// Checks EIP-7702 delegation designator `0xef0100 || delegate` on an EOA address.
#[must_use]
pub fn parse_7702_designator(code: &[u8]) -> Option<Address> {
    if code.len() == 23 && code.get(..3) == Some(&[0xef, 0x01, 0x00]) {
        code.get(3..23).map(Address::from_slice)
    } else {
        None
    }
}

/// Verifies runtime INV-AUTH-1 provenance: every external CALL from `account` in a tx trace
/// must correspond to an authorized call in an emitted OwnerExecuted/SessionExecuted event.
#[must_use]
pub fn verify_tx_provenance(
    emitted_authorized_call_count: usize,
    observed_account_external_calls: usize,
) -> bool {
    emitted_authorized_call_count == observed_account_external_calls
}

/// Polls account bytecode on RPC and raises a Critical alert if EIP-7702 delegation unexpectedly changes (T-24).
///
/// # Errors
/// Returns `ChainError` if the RPC URL is invalid, provider fetch fails, or audit append fails.
pub async fn check_code_change(
    rpc_url: &str,
    account: Address,
    expected_delegate: Option<Address>,
    audit: &mut AuditStore,
    chain_id: u64,
) -> Result<Option<Alert>, ChainError> {
    let url = rpc_url
        .parse()
        .map_err(|e| ChainError::Rpc(format!("bad rpc url: {e}")))?;
    let provider = ProviderBuilder::new().connect_http(url);
    let code = provider
        .get_code_at(account)
        .await
        .map_err(|e| ChainError::Rpc(e.to_string()))?;
    let actual_delegate = parse_7702_designator(code.as_ref());

    if actual_delegate != expected_delegate {
        let msg = format!(
            "Account {account:#x} code changed: expected_delegate={expected_delegate:?}, actual={actual_delegate:?}, len={}",
            code.len()
        );
        let _ = audit
            .append(AuditRecordInput {
                chain_id,
                account,
                source: AuditSource::Indexer,
                kind: AuditKind::ProvenanceViolation,
                user_op_hash: None,
                session_id: None,
                verdict: None,
                reason_codes: None,
                policy_hash: None,
                evaluator_version: env!("CARGO_PKG_VERSION").to_string(),
                trace_digest: Some(keccak256(code.as_ref())),
                payload: serde_json::json!({
                    "event": "delegation_change",
                    "expected": expected_delegate.map(|a| format!("{a:#x}")),
                    "actual": actual_delegate.map(|a| format!("{a:#x}")),
                }),
            })
            .await?;
        return Ok(audit.emit_alert_dedup(
            AlertSeverity::Critical,
            "delegation_change",
            account,
            msg,
        ));
    }
    Ok(None)
}

#[must_use]
pub fn encode_user_op_lane_nonce(lane_type: u8, lane_id_low_184: u128, sequence: u64) -> U256 {
    let mut bytes = [0u8; 32];
    bytes[0] = lane_type;
    let id_bytes = lane_id_low_184.to_be_bytes();
    bytes[8..24].copy_from_slice(&id_bytes);
    bytes[24..32].copy_from_slice(&sequence.to_be_bytes());
    U256::from_be_bytes(bytes)
}

/// Submits a JSON-encoded ERC-4337 `UserOperation` to a bundler via `eth_sendUserOperation`.
///
/// # Errors
/// Returns `ChainError` if the bundler RPC fails or does not return a valid hash.
pub async fn send_user_op_to_bundler(
    bundler_url: &str,
    user_op_json: serde_json::Value,
    entry_point: Address,
) -> Result<B256, ChainError> {
    let client = reqwest_json_rpc(bundler_url, "eth_sendUserOperation", serde_json::json!([user_op_json, format!("{entry_point:#x}")])).await?;
    let hash_str = client
        .as_str()
        .ok_or_else(|| ChainError::Rpc("bundler did not return userOpHash string".into()))?;
    hash_str
        .parse::<B256>()
        .map_err(|e| ChainError::Rpc(format!("invalid userOpHash: {e}")))
}

async fn reqwest_json_rpc(
    url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, ChainError> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let resp = alloy::transports::http::reqwest::Client::new()
        .post(url)
        .json(&body)
        .send()
        .await
        .map_err(|e| ChainError::Rpc(e.to_string()))?;
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| ChainError::Rpc(e.to_string()))?;
    if let Some(err) = val.get("error") {
        return Err(ChainError::Rpc(err.to_string()));
    }
    Ok(val.get("result").cloned().unwrap_or(serde_json::Value::Null))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceReport {
    pub tx_hash: B256,
    pub authorized_calls: usize,
    pub observed_calls: usize,
    pub valid: bool,
    pub alert: Option<Alert>,
}

fn count_account_calls_in_trace(
    node: &serde_json::Value,
    account: Address,
    entry_point: Address,
    governance: Option<Address>,
    depth: usize,
) -> usize {
    let mut total = 0usize;
    let from = node.get("from").and_then(|v| v.as_str()).and_then(|s| s.parse::<Address>().ok());
    let to = node.get("to").and_then(|v| v.as_str()).and_then(|s| s.parse::<Address>().ok());
    let kind = node.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let input = node.get("input").and_then(|v| v.as_str()).unwrap_or("0x");

    let is_self_entry = depth == 0 && to == Some(account);
    if from == Some(account) && kind.eq_ignore_ascii_case("CALL") && !is_self_entry {
        let is_prefund_ep = to == Some(entry_point) && input == "0x";
        let is_internal_gov = governance.is_some_and(|g| to == Some(g));
        if !is_prefund_ep && !is_internal_gov {
            total += 1;
        }
    }
    if let Some(sub) = node.get("calls").and_then(|v| v.as_array()) {
        for child in sub {
            total += count_account_calls_in_trace(child, account, entry_point, governance, depth + 1);
        }
    }
    total
}

/// Fetches tx receipt + `debug_traceTransaction` (`callTracer`) from RPC and verifies `INV-AUTH-1`
/// provenance (`authorized_calls == observed_calls`), logging & alerting on any mismatch (PRD 14.5).
///
/// # Errors
/// Returns `ChainError` if the RPC URL is invalid, receipt/trace is missing, or tracing fails.
pub async fn monitor_tx_provenance(
    rpc_url: &str,
    tx_hash: B256,
    account: Address,
    entry_point: Address,
    governance: Option<Address>,
    audit: &mut AuditStore,
    chain_id: u64,
) -> Result<ProvenanceReport, ChainError> {
    let url = rpc_url
        .parse()
        .map_err(|e| ChainError::Rpc(format!("bad rpc url: {e}")))?;
    let provider = ProviderBuilder::new().connect_http(url);
    let receipt = provider
        .get_transaction_receipt(tx_hash)
        .await
        .map_err(|e| ChainError::Rpc(e.to_string()))?
        .ok_or_else(|| ChainError::Rpc(format!("missing receipt for {tx_hash:#x}")))?;

    let mut authorized_calls = 0usize;
    for log in receipt.inner.logs() {
        if log.address() != account {
            continue;
        }
        let raw = &log.inner;
        if let Ok(ev) = OwnerExecuted::decode_raw_log(raw.topics(), &raw.data.data) {
            authorized_calls += usize::try_from(ev.callCount).unwrap_or(0);
        } else if let Ok(ev) = SessionExecuted::decode_raw_log(raw.topics(), &raw.data.data) {
            authorized_calls += usize::try_from(ev.callCount).unwrap_or(0);
        } else if AdminExecuted::decode_raw_log(raw.topics(), &raw.data.data).is_ok()
            || RecoveryExecuted::decode_raw_log(raw.topics(), &raw.data.data).is_ok()
        {
            authorized_calls += 1;
        }
    }

    let trace = reqwest_json_rpc(
        rpc_url,
        "debug_traceTransaction",
        serde_json::json!([format!("{tx_hash:#x}"), { "tracer": "callTracer" }]),
    )
    .await?;
    let observed_calls = count_account_calls_in_trace(&trace, account, entry_point, governance, 0);
    let valid = verify_tx_provenance(authorized_calls, observed_calls);

    let alert = if valid {
        None
    } else {
        let msg = format!(
            "INV-AUTH-1 provenance violation in tx {tx_hash:#x}: authorized={authorized_calls}, observed={observed_calls}"
        );
        let _ = audit
            .append(AuditRecordInput {
                chain_id,
                account,
                source: AuditSource::Indexer,
                kind: AuditKind::ProvenanceViolation,
                user_op_hash: None,
                session_id: None,
                verdict: None,
                reason_codes: None,
                policy_hash: None,
                evaluator_version: env!("CARGO_PKG_VERSION").to_string(),
                trace_digest: Some(keccak256(trace.to_string().as_bytes())),
                payload: serde_json::json!({
                    "tx_hash": format!("{tx_hash:#x}"),
                    "authorized_calls": authorized_calls,
                    "observed_calls": observed_calls,
                }),
            })
            .await?;
        audit.emit_alert_dedup(AlertSeverity::Critical, "provenance_violation", account, msg)
    };

    Ok(ProvenanceReport {
        tx_hash,
        authorized_calls,
        observed_calls,
        valid,
        alert,
    })
}

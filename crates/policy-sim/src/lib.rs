#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use alloy::primitives::{Address, B256, Bytes, U256, keccak256};
use alloy::sol;
use alloy::sol_types::{SolCall, SolEvent};
use policy_audit::{AuditKind, AuditRecordInput, AuditSource, AuditStore, VerdictKind};
use policy_core::{Call, CallAuth, DenyReason, Env, SessionCfg, SessionState, evaluate_static};
use policy_risk::{RiskContext, TraceSignals, score_risk};
use revm::{
    Context, InspectEvm, Inspector, MainBuilder, MainContext,
    context::{BlockEnv, CfgEnv, ContextTr, TxEnv},
    context_interface::result::ExecutionResult,
    database::InMemoryDB,
    interpreter::{CallInputs, CallOutcome, CallScheme, CreateInputs, CreateOutcome, InterpreterTypes},
    primitives::{TxKind, hardfork::SpecId},
    state::Bytecode,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

sol! {
    struct PackedUserOperation {
        address sender;
        uint256 nonce;
        bytes initCode;
        bytes callData;
        bytes32 accountGasLimits;
        uint256 preVerificationGas;
        bytes32 gasFees;
        bytes paymasterAndData;
        bytes signature;
    }

    interface IEntryPointSim {
        function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
        function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
    }

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
}

#[derive(Debug, Error)]
pub enum SimError {
    #[error("EVM simulation failure: {0}")]
    Evm(String),
    #[error("audit log error: {0}")]
    Audit(#[from] policy_audit::AuditError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimRequest {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_timestamp: u64,
    pub account: Address,
    pub entry_point: Address,
    pub beneficiary: Address,
    pub user_op_calldata: Bytes,
    pub nonce: U256,
    pub account_gas_limits: B256,
    pub pre_verification_gas: U256,
    pub gas_fees: B256,
    pub signature: Bytes,
    pub merkle_root: B256,
    pub calls: Vec<Call>,
    pub auths: Vec<CallAuth>,
    pub session_state: Option<SessionState>,
    pub session_cfg: Option<SessionCfg>,
    pub env: Env,
    pub watched_assets: Vec<Address>,
    pub expected_namespaces: BTreeSet<B256>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimResult {
    pub verdict: VerdictKind,
    pub reason_codes: Vec<u8>,
    pub risk_score: u8,
    pub risk_factors: Vec<String>,
    pub gas_used: u64,
    pub trace_digest: B256,
    pub temporal_flip: bool,
    pub declared_native: U256,
    pub observed_native_delta: U256,
    pub unexpected_approval: bool,
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
struct AegisTracer {
    account: Address,
    account_calls: Vec<(Address, Option<[u8; 4]>, U256)>,
    has_delegatecall_below: bool,
    has_selfdestruct_below: bool,
    has_create_below: bool,
    unexpected_sstore_in_account: bool,
    logs: Vec<revm::primitives::Log>,
    depth_in_account: usize,
}

impl<CTX: ContextTr, INTR: InterpreterTypes> Inspector<CTX, INTR> for AegisTracer {
    fn call(&mut self, context: &mut CTX, inputs: &mut CallInputs) -> Option<CallOutcome> {
        if inputs.caller == self.account {
            let input_bytes = inputs.input.bytes(context);
            let sel = input_bytes.get(..4).and_then(|s| <[u8; 4]>::try_from(s).ok());
            self.account_calls.push((inputs.target_address, sel, inputs.call_value()));
            self.depth_in_account += 1;
        } else if self.depth_in_account > 0 {
            if matches!(inputs.scheme, CallScheme::DelegateCall | CallScheme::CallCode) {
                self.has_delegatecall_below = true;
            }
            self.depth_in_account += 1;
        }
        None
    }

    fn call_end(&mut self, _context: &mut CTX, inputs: &CallInputs, _outcome: &mut CallOutcome) {
        if inputs.caller == self.account || self.depth_in_account > 0 {
            self.depth_in_account = self.depth_in_account.saturating_sub(1);
        }
    }

    fn create(&mut self, _context: &mut CTX, _inputs: &mut CreateInputs) -> Option<CreateOutcome> {
        if self.depth_in_account > 0 {
            self.has_create_below = true;
        }
        None
    }

    fn selfdestruct(&mut self, _contract: Address, _target: Address, _value: U256) {
        if self.depth_in_account > 0 {
            self.has_selfdestruct_below = true;
        }
    }

    fn log(&mut self, _context: &mut CTX, log: revm::primitives::Log) {
        self.logs.push(log);
    }
}

/// Simulates an ERC-4337 `UserOperation` in `revm` (including static check, dual-block temporal check, and risk scoring).
///
/// # Errors
/// Returns `SimError` if EVM execution or call encoding fails.
#[allow(clippy::too_many_lines)]
pub fn simulate_user_op(
    db: &InMemoryDB,
    req: &SimRequest,
    risk_ctx: &RiskContext,
) -> Result<SimResult, SimError> {
    // Step 2: Static evaluation short-circuit
    if let Err(reason) = evaluate_static(
        req.merkle_root,
        req.env.hard_caps.allow_wildcard_target,
        req.env.hard_caps.allow_wildcard_selector,
        req.env.hard_caps.allow_sensitive,
        req.account,
        req.entry_point,
        &req.calls,
        &req.auths,
    ) {
        return Ok(SimResult {
            verdict: VerdictKind::Deny,
            reason_codes: vec![reason as u8],
            risk_score: 95,
            risk_factors: vec![format!("static_deny:{reason:?}")],
            gas_used: 0,
            trace_digest: B256::ZERO,
            temporal_flip: false,
            declared_native: U256::ZERO,
            observed_native_delta: U256::ZERO,
            unexpected_approval: false,
        });
    }

    let op = PackedUserOperation {
        sender: req.account,
        nonce: req.nonce,
        initCode: Bytes::new(),
        callData: req.user_op_calldata.clone(),
        accountGasLimits: req.account_gas_limits,
        preVerificationGas: req.pre_verification_gas,
        gasFees: req.gas_fees,
        paymasterAndData: Bytes::new(),
        signature: req.signature.clone(),
    };
    let handle_ops_call = IEntryPointSim::handleOpsCall {
        ops: vec![op],
        beneficiary: req.beneficiary,
    };
    let calldata = Bytes::from(handle_ops_call.abi_encode());

    // Step 4 & 5: Simulate at (N+1, t+12s) and temporal check at (N+2, t+30m)
    let r1 = run_single_sim(
        db.clone(),
        req.chain_id,
        req.block_number + 1,
        req.block_timestamp + 12,
        req.entry_point,
        req.beneficiary,
        calldata.clone(),
        req.account,
    )?;
    let r2 = run_single_sim(
        db.clone(),
        req.chain_id,
        req.block_number + 2,
        req.block_timestamp + 1800,
        req.entry_point,
        req.beneficiary,
        calldata,
        req.account,
    )?;
    let temporal_flip = r1.succeeded != r2.succeeded;

    // Step 6 & 7: Extract effects from logs and trace
    let mut unexpected_approval = false;
    let mut destinations = Vec::new();
    let mut recipients = Vec::new();
    for (target, _sel, _val) in &r1.tracer.account_calls {
        destinations.push(*target);
    }

    let mut transfer_out_by_token: BTreeMap<Address, U256> = BTreeMap::new();
    let allowed_rule_targets: BTreeSet<Address> = req.calls.iter().map(|c| c.target).collect();
    for lg in &r1.tracer.logs {
        if let Ok(ev) = Transfer::decode_raw_log(lg.topics(), &lg.data.data)
            && ev.from == req.account
        {
            recipients.push(ev.to);
            let cur = transfer_out_by_token.get(&lg.address).copied().unwrap_or(U256::ZERO);
            transfer_out_by_token.insert(lg.address, cur.saturating_add(ev.value));
        }
        if let Ok(ev) = Approval::decode_raw_log(lg.topics(), &lg.data.data)
            && ev.owner == req.account
            && !allowed_rule_targets.contains(&lg.address)
        {
            unexpected_approval = true;
        }
    }

    let declared_native = req
        .calls
        .iter()
        .fold(U256::ZERO, |acc, c| acc.saturating_add(c.value));
    let observed_native_delta = r1.native_before.saturating_sub(r1.native_after);

    let mut reason_codes = Vec::new();
    if !r1.succeeded {
        if let Some(code) = extract_aegis_deny_code(&r1.output) {
            reason_codes.push(code);
        } else {
            reason_codes.push(DenyReason::PostConditionViolated as u8);
        }
    }
    if observed_native_delta > declared_native || unexpected_approval {
        reason_codes.push(DenyReason::PostConditionViolated as u8);
    }

    // Step 8: Risk scoring
    let trace_signals = TraceSignals {
        destinations,
        recipients,
        total_native_out: observed_native_delta,
        has_delegatecall_below: r1.tracer.has_delegatecall_below,
        has_selfdestruct_below: r1.tracer.has_selfdestruct_below,
        has_create_below: r1.tracer.has_create_below,
        unexpected_sstore_in_account: r1.tracer.unexpected_sstore_in_account,
        unexpected_approval,
        unknown_code_age_targets: Vec::new(),
        unverified_proxy_targets: Vec::new(),
        temporal_flip,
    };
    let risk = score_risk(risk_ctx, &trace_signals);

    // Step 9: Verdict
    let verdict = if !r1.succeeded || !reason_codes.is_empty() || unexpected_approval {
        VerdictKind::Deny
    } else if temporal_flip || risk.score >= 50 {
        VerdictKind::AllowWithWarnings
    } else {
        VerdictKind::Allow
    };

    Ok(SimResult {
        verdict,
        reason_codes,
        risk_score: risk.score,
        risk_factors: risk.factors,
        gas_used: r1.gas_used,
        trace_digest: r1.trace_digest,
        temporal_flip,
        declared_native,
        observed_native_delta,
        unexpected_approval,
    })
}

/// Runs [`simulate_user_op`] and records the resulting verdict in the audit store.
///
/// # Errors
/// Returns `SimError` if simulation or audit persistence fails.
pub async fn simulate_and_log(
    db: &InMemoryDB,
    req: &SimRequest,
    risk_ctx: &RiskContext,
    audit: &AuditStore,
    user_op_hash: Option<B256>,
) -> Result<SimResult, SimError> {
    let res = simulate_user_op(db, req, risk_ctx)?;
    let _ = audit
        .append(AuditRecordInput {
            chain_id: req.chain_id,
            account: req.account,
            source: AuditSource::Sim,
            kind: AuditKind::SimulationVerdict,
            user_op_hash,
            session_id: None,
            verdict: Some(res.verdict),
            reason_codes: Some(res.reason_codes.clone()),
            policy_hash: Some(req.merkle_root),
            evaluator_version: env!("CARGO_PKG_VERSION").to_string(),
            trace_digest: Some(res.trace_digest),
            payload: serde_json::json!({
                "risk_score": res.risk_score,
                "risk_factors": res.risk_factors,
                "gas_used": res.gas_used,
                "temporal_flip": res.temporal_flip,
            }),
        })
        .await?;
    Ok(res)
}

struct SingleSimOut {
    succeeded: bool,
    gas_used: u64,
    output: Bytes,
    tracer: AegisTracer,
    native_before: U256,
    native_after: U256,
    trace_digest: B256,
}

#[allow(clippy::too_many_arguments)]
fn run_single_sim(
    mut db: InMemoryDB,
    chain_id: u64,
    block_number: u64,
    block_timestamp: u64,
    entry_point: Address,
    caller: Address,
    calldata: Bytes,
    account: Address,
) -> Result<SingleSimOut, SimError> {
    let native_before = db
        .cache
        .accounts
        .get(&account)
        .map_or(U256::ZERO, |a| a.info.balance);
    if caller != account
        && db
            .cache
            .accounts
            .get(&caller)
            .is_none_or(|a| a.info.balance < U256::from(1_000_000_000_000_000_000u128))
    {
        db.insert_account_info(
            caller,
            revm::state::AccountInfo {
                balance: U256::from(10_000_000_000_000_000_000u128),
                ..Default::default()
            },
        );
    }

    let mut cfg = CfgEnv::<SpecId>::default();
    cfg.chain_id = chain_id;

    let block = BlockEnv {
        number: U256::from(block_number),
        timestamp: U256::from(block_timestamp),
        beneficiary: caller,
        ..Default::default()
    };

    let tx = TxEnv {
        caller,
        kind: TxKind::Call(entry_point),
        data: calldata,
        gas_limit: 5_000_000,
        gas_price: 1_000_000_000,
        chain_id: Some(chain_id),
        ..Default::default()
    };

    let tracer = AegisTracer {
        account,
        ..Default::default()
    };
    let mut evm = Context::mainnet()
        .with_db(db)
        .with_cfg(cfg)
        .with_block(block)
        .build_mainnet_with_inspector(tracer);

    let res = evm
        .inspect_tx(tx)
        .map_err(|e| SimError::Evm(format!("{e:?}")))?;

    let (succeeded, gas_used, output) = match res.result {
        ExecutionResult::Success { gas, output, .. } => (true, gas.tx_gas_used(), output.into_data()),
        ExecutionResult::Revert { gas, output, .. } => (false, gas.tx_gas_used(), output),
        ExecutionResult::Halt { gas, reason, .. } => {
            return Err(SimError::Evm(format!("halted: {reason:?} gas={}", gas.tx_gas_used())));
        }
    };

    let native_after = res
        .state
        .get(&account)
        .map_or(native_before, |a| a.info.balance);

    let mut digest_input = Vec::with_capacity(64);
    digest_input.extend_from_slice(output.as_ref());
    digest_input.extend_from_slice(&gas_used.to_be_bytes());
    let trace_digest = keccak256(&digest_input);

    Ok(SingleSimOut {
        succeeded,
        gas_used,
        output,
        tracer: evm.inspector,
        native_before,
        native_after,
        trace_digest,
    })
}

fn extract_aegis_deny_code(output: &[u8]) -> Option<u8> {
    // AegisDeny(uint8): 4-byte selector + 32-byte uint8
    let sel = keccak256(b"AegisDeny(uint8)");
    if output.len() == 36 && output.get(..4) == sel.get(..4) {
        return output.get(35).copied();
    }
    None
}

pub fn deploy_code_into_db(db: &mut InMemoryDB, addr: Address, runtime_bytecode: Bytes, balance: U256) {
    let bc = Bytecode::new_raw(runtime_bytecode);
    let info = revm::state::AccountInfo {
        balance,
        nonce: 1,
        code_hash: bc.hash_slow(),
        code: Some(bc),
        ..Default::default()
    };
    db.insert_account_info(addr, info);
}

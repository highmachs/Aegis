#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use alloy::primitives::{Address, B256, Bytes, U256};
use alloy::sol;
use alloy::sol_types::SolCall;
use policy_codec::compile_rules;
use policy_core::{
    ArgConstraint, Asset, Call, CallAuth, Decision, DenyReason, Env, FLAG_ASSET_OUTFLOW,
    FLAG_ETH_TRANSFER, FLAG_OPAQUE_TAIL, HardCaps, OP_ADDR_EQ, OP_ADDR_NEQ, OP_EQ, OP_GTE,
    OP_LTE, OP_MASK_EQ, OP_NEQ, OUTFLOW_ERC20_APPROVE, OUTFLOW_ERC20_TRANSFER, OUTFLOW_NONE,
    POLICY_VERSION, Rule, Selector, SessionCfg, SessionState, Status, TokenBudgetCfg, evaluate,
    evaluate_static, hash_leaf, hash_rule,
};
use proptest::prelude::*;
use revm::{
    Context, ExecuteEvm, MainBuilder, MainContext,
    context::TxEnv,
    context_interface::result::ExecutionResult,
    database::InMemoryDB,
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
};
use thiserror::Error;

sol! {
    struct HArgConstraint {
        uint8 index;
        uint8 op;
        bytes32 operand;
        bytes32 operand2;
    }
    struct HRule {
        address target;
        bytes4 selector;
        uint128 maxValue;
        uint16 flags;
        uint8 words;
        uint8 outflowKind;
        uint8 amountArg;
        HArgConstraint[] args;
    }
    struct HCall {
        address target;
        uint256 value;
        bytes data;
    }
    struct HCallAuth {
        HRule rule;
        bytes32[] proof;
        bytes32[][] argSetProofs;
    }

    interface IPolicyHarness {
        function evalCheckCall(
            bytes32 merkleRoot,
            HCall calldata c,
            HCallAuth calldata auth,
            address entryPoint,
            uint8 hcFlags
        ) external view returns (uint8 reasonCode, address outflowAsset, uint256 outflowAmount);

        function evalHashRule(HRule calldata r) external pure returns (bytes32);
    }
}

#[derive(Debug, Error)]
pub enum TestkitError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("oracle error: {0}")]
    Oracle(String),
    #[error("harness revert: {0}")]
    Harness(String),
}

pub type OraclePolicyOutput = (B256, B256, Vec<B256>, Vec<B256>, Vec<Vec<B256>>);

pub struct CppOracle {
    child: Child,
}

impl CppOracle {
    /// Spawns the C++23 reference oracle executable over stdin/stdout JSON lines.
    ///
    /// # Errors
    /// Returns `TestkitError` if spawning fails.
    pub fn spawn(exe_path: &Path) -> Result<Self, TestkitError> {
        let child = Command::new(exe_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        Ok(Self { child })
    }

    /// Computes policy hashes, leaves, and Merkle proofs using the C++23 oracle.
    ///
    /// # Errors
    /// Returns `TestkitError` if serialization, IPC, or JSON decoding fails.
    pub fn compute_policy(
        &mut self,
        rules: &[Rule],
        version: u8,
    ) -> Result<OraclePolicyOutput, TestkitError> {
        let rules_json: Vec<serde_json::Value> = rules
            .iter()
            .map(|r| {
                let args: Vec<serde_json::Value> = r
                    .args
                    .iter()
                    .map(|a| {
                        serde_json::json!({
                            "index": a.index,
                            "op": a.op,
                            "operand": format!("{:#x}", a.operand),
                            "operand2": format!("{:#x}", a.operand2),
                        })
                    })
                    .collect();
                serde_json::json!({
                    "target": format!("{:#x}", r.target),
                    "selector": format!("{:#x}", r.selector),
                    "max_value": r.max_value.to_string(),
                    "flags": r.flags,
                    "words": r.words,
                    "outflow_kind": r.outflow_kind,
                    "amount_arg": r.amount_arg,
                    "args": args,
                })
            })
            .collect();

        let req = serde_json::json!({
            "version": version,
            "rules": rules_json,
        });
        let stdin = self
            .child
            .stdin
            .as_mut()
            .ok_or_else(|| TestkitError::Oracle("stdin missing".into()))?;
        writeln!(stdin, "{}", serde_json::to_string(&req)?)?;
        stdin.flush()?;

        let stdout = self
            .child
            .stdout
            .as_mut()
            .ok_or_else(|| TestkitError::Oracle("stdout missing".into()))?;
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let _ = reader.read_line(&mut line)?;
        let resp: serde_json::Value = serde_json::from_str(&line)?;
        if let Some(err) = resp.get("error") {
            return Err(TestkitError::Oracle(err.to_string()));
        }

        let merkle_root: B256 = resp
            .get("merkle_root")
            .and_then(|v| v.as_str())
            .ok_or_else(|| TestkitError::Oracle("missing merkle_root".into()))?
            .parse()
            .map_err(|e| TestkitError::Oracle(format!("{e}")))?;
        let policy_root: B256 = resp
            .get("policy_root")
            .and_then(|v| v.as_str())
            .ok_or_else(|| TestkitError::Oracle("missing policy_root".into()))?
            .parse()
            .map_err(|e| TestkitError::Oracle(format!("{e}")))?;

        let parse_b256_arr = |v: &serde_json::Value| -> Result<Vec<B256>, TestkitError> {
            v.as_array()
                .ok_or_else(|| TestkitError::Oracle("expected array".into()))?
                .iter()
                .map(|x| {
                    x.as_str()
                        .ok_or_else(|| TestkitError::Oracle("expected str".into()))?
                        .parse()
                        .map_err(|e| TestkitError::Oracle(format!("{e}")))
                })
                .collect()
        };

        let rule_hashes = parse_b256_arr(
            resp.get("rule_hashes")
                .ok_or_else(|| TestkitError::Oracle("missing rule_hashes".into()))?,
        )?;
        let leaves = parse_b256_arr(
            resp.get("leaves")
                .ok_or_else(|| TestkitError::Oracle("missing leaves".into()))?,
        )?;
        let proofs = resp
            .get("proofs")
            .and_then(|v| v.as_array())
            .ok_or_else(|| TestkitError::Oracle("expected proofs array".into()))?
            .iter()
            .map(parse_b256_arr)
            .collect::<Result<Vec<_>, _>>()?;

        Ok((merkle_root, policy_root, rule_hashes, leaves, proofs))
    }
}

/// Runs Solidity `PolicyHarness.evalCheckCall` inside in-process `revm` for INV-DIFF-1 / INV-DIFF-3.
///
/// # Errors
/// Returns `TestkitError` if EVM execution reverts, halts, or fails ABI decoding.
pub fn run_solidity_check_call(
    harness_runtime_bytecode: Bytes,
    merkle_root: B256,
    call: &Call,
    auth: &CallAuth,
    account: Address,
    entry_point: Address,
    hc_flags: u8,
) -> Result<(u8, Address, U256), TestkitError> {
    let mut db = InMemoryDB::default();
    let bc = Bytecode::new_raw(harness_runtime_bytecode);
    db.insert_account_info(
        account,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(20u64)),
            nonce: 1,
            code_hash: bc.hash_slow(),
            code: Some(bc),
            ..Default::default()
        },
    );

    let calldata = IPolicyHarness::evalCheckCallCall {
        merkleRoot: merkle_root,
        c: HCall {
            target: call.target,
            value: call.value,
            data: call.data.clone(),
        },
        auth: HCallAuth {
            rule: HRule {
                target: auth.rule.target,
                selector: auth.rule.selector,
                maxValue: auth.rule.max_value,
                flags: auth.rule.flags,
                words: auth.rule.words,
                outflowKind: auth.rule.outflow_kind,
                amountArg: auth.rule.amount_arg,
                args: auth
                    .rule
                    .args
                    .iter()
                    .map(|a| HArgConstraint {
                        index: a.index,
                        op: a.op,
                        operand: a.operand,
                        operand2: a.operand2,
                    })
                    .collect(),
            },
            proof: auth.proof.clone(),
            argSetProofs: auth.arg_set_proofs.clone(),
        },
        entryPoint: entry_point,
        hcFlags: hc_flags,
    }
    .abi_encode();

    let tx = TxEnv {
        caller: Address::repeat_byte(0xEE),
        kind: TxKind::Call(account),
        data: Bytes::from(calldata),
        gas_limit: 5_000_000,
        ..Default::default()
    };

    let mut evm = Context::mainnet().with_db(db).build_mainnet();
    let res = evm
        .transact(tx)
        .map_err(|e| TestkitError::Harness(format!("{e:?}")))?;

    match res.result {
        ExecutionResult::Success { output, .. } => {
            let decoded = IPolicyHarness::evalCheckCallCall::abi_decode_returns(output.data())
                .map_err(|e| TestkitError::Harness(format!("{e}")))?;
            Ok((decoded.reasonCode, decoded.outflowAsset, decoded.outflowAmount))
        }
        ExecutionResult::Revert { output, .. } => Err(TestkitError::Harness(format!("reverted: {output:?}"))),
        ExecutionResult::Halt { reason, .. } => Err(TestkitError::Harness(format!("halted: {reason:?}"))),
    }
}

/// Checks INV-DIFF-3 between Rust `policy-codec`/`policy-core` and C++23 oracle for generated rules.
///
/// # Errors
/// Returns `TestkitError` if compiling, querying the oracle, or parity comparison fails.
pub fn assert_rust_cpp_parity(oracle: &mut CppOracle, rules: &[Rule]) -> Result<(), TestkitError> {
    let rust = compile_rules(rules, POLICY_VERSION).map_err(|e| TestkitError::Oracle(e.to_string()))?;
    let (cpp_merkle, cpp_policy, cpp_rh, cpp_leaves, cpp_proofs) =
        oracle.compute_policy(rules, POLICY_VERSION)?;
    if rust.merkle_root != cpp_merkle
        || rust.policy_root != cpp_policy
        || rust.rule_hashes != cpp_rh
        || rust.leaves != cpp_leaves
        || rust.proofs != cpp_proofs
    {
        return Err(TestkitError::Oracle(format!(
            "Rust vs C++ divergence: rust_root={:#x}, cpp_root={:#x}",
            rust.policy_root, cpp_policy
        )));
    }
    Ok(())
}

pub fn arb_address() -> impl Strategy<Value = Address> {
    prop_oneof![
        Just(Address::repeat_byte(0x11)),
        Just(Address::repeat_byte(0x22)),
        Just(Address::repeat_byte(0x33)),
        Just(Address::ZERO),
        any::<[u8; 20]>().prop_map(Address::from),
    ]
}

pub fn arb_valid_rule() -> impl Strategy<Value = Rule> {
    (
        arb_address(),
        any::<[u8; 4]>(),
        0u128..=10_000_000_000_000_000_000u128,
        0u8..=4u8,
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_flat_map(|(target, sel, max_value, words, eth, opaque, outflow)| {
            let actual_words = if eth { 0 } else { words.max(1) };
            let actual_sel = if eth { Selector::ZERO } else { Selector::from(sel) };
            let mut flags = 0u16;
            if eth {
                flags |= FLAG_ETH_TRANSFER;
            } else if opaque {
                flags |= FLAG_OPAQUE_TAIL;
            } else if outflow {
                flags |= FLAG_ASSET_OUTFLOW;
            }
            let (outflow_kind, amount_arg) = if (flags & FLAG_ASSET_OUTFLOW) != 0 {
                (OUTFLOW_ERC20_TRANSFER, 0u8)
            } else {
                (OUTFLOW_NONE, 0u8)
            };
            let max_args = if eth { 0 } else { 2 };
            let arg_strat = prop::collection::vec(
                (
                    0u8..actual_words.max(1),
                    prop_oneof![
                        Just(OP_EQ),
                        Just(OP_NEQ),
                        Just(OP_LTE),
                        Just(OP_GTE),
                        Just(OP_MASK_EQ),
                        Just(OP_ADDR_EQ),
                        Just(OP_ADDR_NEQ),
                    ],
                    any::<[u8; 32]>(),
                    any::<[u8; 32]>(),
                ),
                0..=max_args,
            );
            arg_strat.prop_map(move |raw_args| {
                let args = raw_args
                    .into_iter()
                    .map(|(index, op, op1, op2)| ArgConstraint {
                        index,
                        op,
                        operand: B256::from(op1),
                        operand2: if op == OP_MASK_EQ { B256::from(op2) } else { B256::ZERO },
                    })
                    .collect();
                Rule {
                    target,
                    selector: actual_sel,
                    max_value,
                    flags,
                    words: actual_words,
                    outflow_kind,
                    amount_arg,
                    args,
                }
            })
        })
}

#[must_use]
pub fn make_test_env(account: Address, entry_point: Address, now: u64) -> Env {
    Env {
        now,
        chain_id: 31337,
        account,
        entry_point,
        session_epoch: 1,
        locked_until: 0,
        account_anchor: 1000,
        account_window_seconds: 3600,
        hard_caps: HardCaps {
            native_per_window: 10_000_000_000_000_000_000,
            native_lifetime_per_session: 50_000_000_000_000_000_000,
            default_token_per_window: 10_000_000_000,
            default_token_lifetime_per_session: 50_000_000_000,
            token_caps: BTreeMap::new(),
            allow_wildcard_target: false,
            allow_wildcard_selector: false,
            allow_sensitive: false,
        },
    }
}

#[must_use]
pub fn make_test_session(valid_after: u64, valid_until: u64) -> (SessionState, SessionCfg) {
    let st = SessionState {
        status: Status::Active,
        epoch: 1,
        valid_after,
        valid_until,
        calls_used: 0,
        call_limit: 100,
        strikes: 0,
        max_strikes: 3,
        anchor: valid_after,
        window_seconds: 3600,
        native_window_index: 0,
        native_window_spent: 0,
        native_lifetime_spent: 0,
        token_spent: BTreeMap::new(),
        account_window_spent: BTreeMap::new(),
    };
    let mut token_budgets = BTreeMap::new();
    token_budgets.insert(
        Address::repeat_byte(0xAA),
        TokenBudgetCfg {
            per_window: 1_000_000_000,
            lifetime: 5_000_000_000,
        },
    );
    let cfg = SessionCfg {
        native_per_window: 2_000_000_000_000_000_000,
        native_lifetime: 10_000_000_000_000_000_000,
        token_budgets,
    };
    (st, cfg)
}

pub fn eval_static_and_full_agree(
    merkle_root: B256,
    st: &SessionState,
    env: &Env,
    cfg: &SessionCfg,
    calls: &[Call],
    auths: &[CallAuth],
) -> bool {
    let stat = evaluate_static(
        merkle_root,
        env.hard_caps.allow_wildcard_target,
        env.hard_caps.allow_wildcard_selector,
        env.hard_caps.allow_sensitive,
        env.account,
        env.entry_point,
        calls,
        auths,
    );
    let full = evaluate(merkle_root, st, env, cfg, calls, auths);
    if stat.is_err() {
        !matches!(full, Decision::Allow(_))
    } else {
        true
    }
}

#[must_use]
pub fn _unused_imports_anchor() -> (DenyReason, Asset, u8) {
    let r = Rule {
        target: Address::ZERO,
        selector: Selector::ZERO,
        max_value: 0,
        flags: 0,
        words: 0,
        outflow_kind: OUTFLOW_ERC20_APPROVE,
        amount_arg: 0,
        args: Vec::new(),
    };
    let _ = hash_leaf(hash_rule(&r));
    (DenyReason::Locked, Asset::Native, POLICY_VERSION)
}

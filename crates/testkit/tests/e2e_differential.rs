#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use aegisd::{AegisDaemonState, start_http_server};
use alloy::hex;
use alloy::primitives::{Address, B256, Bytes, U256};
use campaign::validate_verification_ledger;
use policy_audit::{AuditKind, AuditRecordInput, AuditSource, AuditStore, VerdictKind};
use policy_chain::{Eip7702AuthInput, monitor_tx_provenance, parse_7702_designator, validate_7702_authorization, verify_tx_provenance};
use policy_codec::{compile_rules, compile_toml, decode_policy_blob, encode_policy_blob, explain_policy};
use policy_core::{
    ArgConstraint, Asset, Call, CallAuth, Decision, Env, FLAG_ETH_TRANSFER, HardCaps, OP_ADDR_EQ,
    OP_ADDR_NEQ, OP_GTE, OP_LTE, POLICY_VERSION, PolicySpec, Rule, Selector, SessionCfg,
    SessionState, Status, TokenBudgetCfg, evaluate, evaluate_static, hash_leaf, hash_rule,
    subsumes, verify_merkle,
};
use policy_risk::{RiskContext, TraceSignals, score_risk};
use proptest::prelude::*;
use revm::database::InMemoryDB;
use testkit::{CppOracle, arb_address, arb_valid_rule, assert_rust_cpp_parity, run_solidity_check_call};

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn load_policy_harness_runtime_bytecode() -> Bytes {
    let artifact = project_root().join("contracts/out/PolicyHarness.sol/PolicyHarness.json");
    let raw = std::fs::read_to_string(&artifact).expect("failed reading PolicyHarness artifact");
    let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let hex_str = json["deployedBytecode"]["object"]
        .as_str()
        .unwrap()
        .trim_start_matches("0x");
    Bytes::from(hex::decode(hex_str).unwrap())
}

fn cpp_oracle_path() -> PathBuf {
    let win = project_root().join("oracles/cpp/build/aegis-oracle.exe");
    if win.exists() {
        return win;
    }
    project_root().join("oracles/cpp/build/aegis-oracle")
}

fn make_hard_caps() -> HardCaps {
    HardCaps {
        native_per_window: u128::MAX,
        native_lifetime_per_session: u128::MAX,
        default_token_per_window: u128::MAX,
        default_token_lifetime_per_session: u128::MAX,
        token_caps: BTreeMap::new(),
        allow_wildcard_target: false,
        allow_wildcard_selector: false,
        allow_sensitive: false,
    }
}

#[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
#[test]
fn test_diff_rust_solidity_cpp_10k_cases() {
    let harness_bc = load_policy_harness_runtime_bytecode();
    let mut oracle = CppOracle::spawn(&cpp_oracle_path()).expect("spawn C++23 aegis-oracle");

    let account = Address::repeat_byte(0xAA);
    let entry_point = Address::repeat_byte(0x43);
    let router = Address::repeat_byte(0x11);
    let token = Address::repeat_byte(0x22);
    let forbidden = Address::repeat_byte(0xDE);
    let good = Address::repeat_byte(0x77);
    let sel_transfer = Selector::from([0xa9, 0x05, 0x9c, 0xbb]);
    let sel_approve = Selector::from([0x09, 0x5e, 0xa7, 0xb3]);
    let sel_permit = Selector::from([0xd5, 0x05, 0xac, 0xcf]);

    let rules = vec![
        Rule {
            target: router,
            selector: Selector::ZERO,
            max_value: 1_000_000_000_000_000_000,
            flags: FLAG_ETH_TRANSFER,
            words: 0,
            outflow_kind: 0,
            amount_arg: 0,
            args: vec![],
        },
        Rule {
            target: token,
            selector: sel_transfer,
            max_value: 0,
            flags: policy_core::FLAG_ASSET_OUTFLOW,
            words: 2,
            outflow_kind: policy_core::OUTFLOW_ERC20_TRANSFER,
            amount_arg: 1,
            args: vec![
                ArgConstraint {
                    index: 0,
                    op: OP_ADDR_NEQ,
                    operand: B256::left_padding_from(forbidden.as_slice()),
                    operand2: B256::ZERO,
                },
                ArgConstraint {
                    index: 1,
                    op: OP_LTE,
                    operand: U256::from(500_000u64).into(),
                    operand2: B256::ZERO,
                },
            ],
        },
        Rule {
            target: token,
            selector: sel_approve,
            max_value: 0,
            flags: policy_core::FLAG_ASSET_OUTFLOW,
            words: 2,
            outflow_kind: policy_core::OUTFLOW_ERC20_APPROVE,
            amount_arg: 1,
            args: vec![
                ArgConstraint {
                    index: 0,
                    op: OP_ADDR_EQ,
                    operand: B256::left_padding_from(router.as_slice()),
                    operand2: B256::ZERO,
                },
                ArgConstraint {
                    index: 1,
                    op: OP_GTE,
                    operand: U256::from(10u64).into(),
                    operand2: B256::ZERO,
                },
            ],
        },
        Rule {
            target: token,
            selector: sel_permit,
            max_value: 0,
            flags: 0,
            words: 1,
            outflow_kind: 0,
            amount_arg: 0,
            args: vec![],
        },
    ];

    assert_rust_cpp_parity(&mut oracle, &rules).expect("INV-DIFF-3 Rust vs C++23 rule/merkle parity");
    let compiled = compile_rules(&rules, POLICY_VERSION).unwrap();

    let cfg = SessionCfg {
        native_per_window: u128::MAX,
        native_lifetime: u128::MAX,
        token_budgets: BTreeMap::from([(
            token,
            TokenBudgetCfg {
                per_window: u128::MAX,
                lifetime: u128::MAX,
            },
        )]),
    };

    let st = SessionState {
        status: Status::Active,
        epoch: 1,
        valid_after: 100,
        valid_until: 1_000_000,
        calls_used: 0,
        call_limit: 50_000,
        strikes: 0,
        max_strikes: 3,
        anchor: 0,
        window_seconds: 3600,
        native_window_index: 0,
        native_window_spent: 0,
        native_lifetime_spent: 0,
        token_spent: BTreeMap::new(),
        account_window_spent: BTreeMap::new(),
    };
    let env = Env {
        now: 500,
        chain_id: 1,
        account,
        entry_point,
        session_epoch: 1,
        locked_until: 0,
        account_anchor: 0,
        account_window_seconds: 86400,
        hard_caps: make_hard_caps(),
    };

    let mut seed: u64 = 0x5EED_AE61_5123_4567;
    let mut next_u64 = || -> u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for case_idx in 0..10_000usize {
        let r_idx = (next_u64() as usize) % rules.len();
        let rule = rules[r_idx].clone();
        let proof = compiled.proofs[r_idx].clone();

        let target = match next_u64() % 6 {
            0 => router,
            1 => token,
            2 => account,
            3 => entry_point,
            4 => Address::ZERO,
            _ => good,
        };
        let mut call_val = U256::ZERO;
        let data = if r_idx == 0 {
            call_val = U256::from((next_u64() % 2_000_000) * 1_000_000_000_000u64);
            if next_u64() % 5 == 0 {
                Bytes::from(vec![0x11, 0x22, 0x33, 0x44])
            } else {
                Bytes::new()
            }
        } else {
            let sel = match next_u64() % 4 {
                0 => sel_transfer,
                1 => sel_approve,
                2 => sel_permit,
                _ => Selector::from([0x12, 0x34, 0x56, 0x78]),
            };
            let recipient = match next_u64() % 4 {
                0 => forbidden,
                1 => router,
                _ => good,
            };
            let dirty_upper = next_u64() % 5 == 0;
            let amt = next_u64() % 1_000_000;
            let mut buf = Vec::with_capacity(68);
            buf.extend_from_slice(sel.as_slice());
            let mut w0 = [0u8; 32];
            if dirty_upper {
                w0[0] = 0xFF;
            }
            w0[12..32].copy_from_slice(recipient.as_slice());
            buf.extend_from_slice(&w0);
            if r_idx != 3 {
                let w1: [u8; 32] = U256::from(amt).to_be_bytes();
                buf.extend_from_slice(&w1);
            }
            Bytes::from(buf)
        };

        let call = Call {
            target,
            value: call_val,
            data,
        };
        let auth = CallAuth {
            rule,
            proof,
            arg_set_proofs: vec![],
        };

        let rust_dec = evaluate(
            compiled.merkle_root,
            &st,
            &env,
            &cfg,
            std::slice::from_ref(&call),
            std::slice::from_ref(&auth),
        );
        let (sol_rc, sol_asset, sol_amt) = run_solidity_check_call(
            harness_bc.clone(),
            compiled.merkle_root,
            &call,
            &auth,
            account,
            entry_point,
            0,
        )
        .expect("solidity harness check_call failed");

        match rust_dec {
            Decision::Allow(effects) => {
                assert_eq!(sol_rc, 0, "case {case_idx}: Rust Allow but Solidity denied {sol_rc}");
                let rust_asset_amt = effects
                    .declared_spend
                    .get(&Asset::Token(token))
                    .copied()
                    .unwrap_or(U256::ZERO);
                if sol_asset != Address::ZERO {
                    assert_eq!(rust_asset_amt, sol_amt, "case {case_idx}: outflow amount divergence");
                }
            }
            Decision::Deny(reason) | Decision::SoftFail(reason) => {
                assert_eq!(
                    reason as u8, sol_rc,
                    "case {case_idx}: reason code mismatch rust={reason:?} vs sol={sol_rc}"
                );
            }
        }
    }

    assert_rust_cpp_parity(&mut oracle, &rules[..2]).unwrap();
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_static_deny_implies_not_allow_and_rule_hash_total(
        rule in arb_valid_rule(),
        target in arb_address(),
        val in 0u128..1_000_000_000_000u128,
        data in prop::collection::vec(any::<u8>(), 0..96),
    ) {
        let mroot = hash_leaf(hash_rule(&rule));
        let cfg = SessionCfg {
            native_per_window: 100_000,
            native_lifetime: 500_000,
            token_budgets: BTreeMap::new(),
        };
        let st = SessionState {
            status: Status::Active,
            epoch: 1,
            valid_after: 10,
            valid_until: 1000,
            calls_used: 0,
            call_limit: 50,
            strikes: 0,
            max_strikes: 3,
            anchor: 0,
            window_seconds: 3600,
            native_window_index: 0,
            native_window_spent: 0,
            native_lifetime_spent: 0,
            token_spent: BTreeMap::new(),
            account_window_spent: BTreeMap::new(),
        };
        let env = Env {
            now: 50,
            chain_id: 1,
            account: Address::repeat_byte(0xAA),
            entry_point: Address::repeat_byte(0x43),
            session_epoch: 1,
            locked_until: 0,
            account_anchor: 0,
            account_window_seconds: 86400,
            hard_caps: make_hard_caps(),
        };
        let call = Call { target, value: U256::from(val), data: Bytes::from(data) };
        let auth = CallAuth { rule: rule.clone(), proof: vec![], arg_set_proofs: vec![] };

        let _ = verify_merkle(mroot, mroot, &[]);
        if evaluate_static(
            mroot,
            false,
            false,
            false,
            env.account,
            env.entry_point,
            std::slice::from_ref(&call),
            std::slice::from_ref(&auth),
        )
        .is_err()
        {
            let dec = evaluate(mroot, &st, &env, &cfg, &[call], &[auth]);
            prop_assert!(!matches!(dec, Decision::Allow(_)));
        }
    }
}

#[test]
fn test_codec_compile_explain_and_t39_narrow_neq_ban() {
    let toml_path = project_root().join("policies/dex-trader.toml");
    let raw = std::fs::read_to_string(toml_path).unwrap();
    let compiled = compile_toml(&raw, Address::ZERO, None).expect("compile dex-trader.toml");
    assert_eq!(compiled.rules.len(), 2);

    let expl = explain_policy(&compiled);
    assert!(expl.contains("policyRoot:"));

    let blob = encode_policy_blob(&compiled.rules);
    let decoded = decode_policy_blob(&blob).unwrap();
    assert_eq!(decoded.len(), compiled.rules.len());

    let bad_toml = r"
[policy]
name = 'bad-t39'
version = 1
[budget]
window_seconds = 3600
native_per_window = '1000000000000000000'
native_lifetime = '2000000000000000000'
call_limit = 10
valid_for = '1h'
[[rule]]
target = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48'
selector = 'transfer(address,uint256)'
words = 2
args = [{ index = 0, op = 'neq', value = '0x000000000000000000000000000000000000dead' }]
";
    assert!(
        compile_toml(bad_toml, Address::ZERO, None).is_err(),
        "T-39 neq on address must fail"
    );

    let base_cfg = SessionCfg {
        native_per_window: 1000,
        native_lifetime: 5000,
        token_budgets: BTreeMap::new(),
    };
    let broad = PolicySpec {
        rules: compiled.rules.clone(),
        cfg: base_cfg.clone(),
    };
    let mut narrow_cfg = base_cfg;
    narrow_cfg.native_per_window = 500;
    let narrow = PolicySpec {
        rules: vec![compiled.rules[0].clone()],
        cfg: narrow_cfg,
    };
    assert!(subsumes(&broad, &narrow));
    assert!(!subsumes(&narrow, &broad));
}

#[tokio::test]
async fn test_audit_hash_chain_tamper_detection_and_7702_guards() {
    let store = AuditStore::open_sqlite("sqlite::memory:", 5).await.unwrap();

    for i in 0..5 {
        store
            .append(AuditRecordInput {
                chain_id: 1,
                account: Address::repeat_byte(0xAA),
                source: AuditSource::Daemon,
                kind: AuditKind::SimulationVerdict,
                user_op_hash: Some(B256::repeat_byte(u8::try_from(i + 1).unwrap())),
                session_id: Some("1".into()),
                verdict: Some(VerdictKind::Allow),
                reason_codes: Some(vec![]),
                policy_hash: Some(B256::ZERO),
                evaluator_version: "0.1.0-test".into(),
                trace_digest: Some(B256::ZERO),
                payload: serde_json::json!({ "step": i, "sig": "ok" }),
            })
            .await
            .unwrap();
    }
    // 5 records + automatic checkpoint #6
    let count = store.verify_chain().await.unwrap();
    assert_eq!(count, 6);

    sqlx::query("UPDATE audit_log SET payload = '{\"tampered\":true}' WHERE seq = 3")
        .execute(store.sqlite_pool().unwrap())
        .await
        .unwrap();
    assert!(store.verify_chain().await.is_err());

    // EIP-7702 chain_id == 0 rejection, nonce rules, & delegation designator check (S-13, T-23, T-24)
    let del = Address::repeat_byte(0x77);
    let allowlist = BTreeSet::from([del]);
    assert!(validate_7702_authorization(
        &Eip7702AuthInput { chain_id: 0, delegate: del, nonce: 5, self_sponsored: false, expected_eoa_nonce: 5 },
        &allowlist,
    ).is_err());
    assert!(validate_7702_authorization(
        &Eip7702AuthInput { chain_id: 1, delegate: del, nonce: 5, self_sponsored: false, expected_eoa_nonce: 5 },
        &allowlist,
    ).is_ok());
    assert!(validate_7702_authorization(
        &Eip7702AuthInput { chain_id: 1, delegate: del, nonce: 5, self_sponsored: true, expected_eoa_nonce: 5 },
        &allowlist,
    ).is_err());
    assert!(validate_7702_authorization(
        &Eip7702AuthInput { chain_id: 1, delegate: del, nonce: 6, self_sponsored: true, expected_eoa_nonce: 5 },
        &allowlist,
    ).is_ok());

    let mut code = vec![0xef, 0x01, 0x00];
    code.extend_from_slice(del.as_slice());
    assert_eq!(parse_7702_designator(&code), Some(del));
    assert!(verify_tx_provenance(3, 3));
    assert!(!verify_tx_provenance(2, 3));

    // Risk scoring sanity
    let risk_ctx = RiskContext {
        known_destinations: BTreeSet::new(),
        denylisted_addresses: BTreeSet::from([Address::repeat_byte(0xDE)]),
        trailing_30d_median_wei: U256::from(100u64),
        recent_ops_last_minute: 0,
        max_ops_per_minute: 5,
        gas_estimate: 100_000,
        requested_gas_limit: 120_000,
    };
    let report = score_risk(&risk_ctx, &TraceSignals {
        destinations: vec![Address::repeat_byte(0xDE)],
        recipients: vec![],
        total_native_out: U256::ZERO,
        has_delegatecall_below: true,
        has_selfdestruct_below: false,
        has_create_below: false,
        unexpected_sstore_in_account: false,
        unexpected_approval: false,
        unknown_code_age_targets: vec![],
        unverified_proxy_targets: vec![],
        temporal_flip: true,
    });
    assert_eq!(report.score, 100);
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn test_aegisd_rpc_roundtrip_and_verification_ledger() {
    let ledger_path = project_root().join("verification/status.toml");
    let inv_count = validate_verification_ledger(&ledger_path).unwrap();
    assert!(inv_count >= 40, "expected >= 40 invariants, found {inv_count}");

    let audit = AuditStore::open_sqlite("sqlite::memory:", 1000).await.unwrap();
    let toml_raw = std::fs::read_to_string(project_root().join("policies/dex-trader.toml")).unwrap();
    let risk_ctx = RiskContext {
        known_destinations: BTreeSet::new(),
        denylisted_addresses: BTreeSet::new(),
        trailing_30d_median_wei: U256::ZERO,
        recent_ops_last_minute: 0,
        max_ops_per_minute: 10,
        gas_estimate: 100_000,
        requested_gas_limit: 150_000,
    };
    let state = std::sync::Arc::new(AegisDaemonState::new(
        audit,
        InMemoryDB::default(),
        risk_ctx,
        "test-bearer".into(),
    ));
    let (addr, handle) = start_http_server("127.0.0.1:0", std::sync::Arc::clone(&state)).await.unwrap();

    let client = reqwest::Client::new();
    let url = format!("http://{addr}");

    // Missing bearer token MUST fail with 401 Unauthorized (PRD 7.7)
    let unauth = client
        .post(&url)
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "aegis_health",
            "params": []
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    let health_resp: serde_json::Value = client
        .post(&url)
        .bearer_auth("test-bearer")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "aegis_health",
            "params": []
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health_resp["result"]["status"], "ok");

    let compile_resp: serde_json::Value = client
        .post(&url)
        .bearer_auth("test-bearer")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "aegis_compilePolicy",
            "params": [{
                "toml": toml_raw,
                "account": "0x1111111111111111111111111111111111111111",
                "hard_caps": null
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(compile_resp["result"]["policy_root"].as_str().unwrap().starts_with("0x"));

    // ERC-5792 wallet_sendCalls -> risk-scored audit record & status lookup
    let send_resp: serde_json::Value = client
        .post(&url)
        .bearer_auth("test-bearer")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "wallet_sendCalls",
            "params": [{
                "version": "1.0",
                "chain_id": "0x7a69",
                "from": "0x1111111111111111111111111111111111111111",
                "calls": [{ "to": "0x2222222222222222222222222222222222222222", "value": null, "data": null }]
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let batch_id = send_resp["result"].as_str().unwrap().to_string();
    let status_resp: serde_json::Value = client
        .post(&url)
        .bearer_auth("test-bearer")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "wallet_getCallsStatus",
            "params": [batch_id]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status_resp["result"]["status"], "SIMULATED_STATIC_ONLY");
    assert_eq!(status_resp["result"]["bundlerSubmitted"], false);

    handle.stop().unwrap();
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn test_s13_live_anvil_7702_type04_nonce_semantics() {
    use alloy::consensus::{SignableTransaction, TxEip7702, TxEnvelope};
    use alloy::eips::eip2718::Encodable2718;
    use alloy::eips::eip7702::Authorization;
    use alloy::network::TxSignerSync;
    use alloy::providers::{Provider, ProviderBuilder};
    use alloy::signers::SignerSync;
    use alloy::signers::local::PrivateKeySigner;

    let anvil = alloy::node_bindings::Anvil::new().arg("--hardfork").arg("osaka").spawn();
    let provider = ProviderBuilder::new().connect_http(anvil.endpoint_url());
    let signer: PrivateKeySigner = anvil.keys()[0].clone().into();
    let eoa = signer.address();
    let delegate = Address::repeat_byte(0x77);
    let chain_id = provider.get_chain_id().await.unwrap();

    // 1. Self-sponsored type-0x04 tx with auth nonce == sender nonce n -> skipped (EOA code remains empty)
    let n0 = provider.get_transaction_count(eoa).await.unwrap();
    let auth_stale = Authorization {
        chain_id: U256::from(chain_id),
        address: delegate,
        nonce: n0,
    };
    let sig_stale = signer.sign_hash_sync(&auth_stale.signature_hash()).unwrap();
    let mut tx0 = TxEip7702 {
        chain_id,
        nonce: n0,
        gas_limit: 100_000,
        max_fee_per_gas: 20_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: eoa,
        value: U256::ZERO,
        access_list: alloy::rpc::types::AccessList::default(),
        authorization_list: vec![auth_stale.into_signed(sig_stale)],
        input: Bytes::new(),
    };
    let tx_sig0 = signer.sign_transaction_sync(&mut tx0).unwrap();
    let raw0 = TxEnvelope::Eip7702(tx0.into_signed(tx_sig0)).encoded_2718();
    let receipt0 = provider.send_raw_transaction(&raw0).await.unwrap().get_receipt().await.unwrap();
    assert!(receipt0.status());
    let code_after_stale = provider.get_code_at(eoa).await.unwrap();
    assert!(code_after_stale.is_empty(), "nonce n auth in self-sponsored tx must be skipped");

    // 2. Self-sponsored type-0x04 tx with auth nonce == n + 1 -> sets 0xef0100 || delegate on EOA
    let n1 = provider.get_transaction_count(eoa).await.unwrap();
    assert_eq!(n1, n0 + 1);
    let auth_valid = Authorization {
        chain_id: U256::from(chain_id),
        address: delegate,
        nonce: n1 + 1,
    };
    let sig_valid = signer.sign_hash_sync(&auth_valid.signature_hash()).unwrap();
    let mut tx1 = TxEip7702 {
        chain_id,
        nonce: n1,
        gas_limit: 100_000,
        max_fee_per_gas: 20_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: eoa,
        value: U256::ZERO,
        access_list: alloy::rpc::types::AccessList::default(),
        authorization_list: vec![auth_valid.into_signed(sig_valid)],
        input: Bytes::new(),
    };
    let tx_sig1 = signer.sign_transaction_sync(&mut tx1).unwrap();
    let raw1 = TxEnvelope::Eip7702(tx1.into_signed(tx_sig1)).encoded_2718();
    let receipt1 = provider.send_raw_transaction(&raw1).await.unwrap().get_receipt().await.unwrap();
    assert!(receipt1.status());
    let code_after_valid = provider.get_code_at(eoa).await.unwrap();
    assert_eq!(parse_7702_designator(&code_after_valid), Some(delegate));

    // 3. Replaying consumed authorization against another delegate fails to switch code
    let n2 = provider.get_transaction_count(eoa).await.unwrap();
    let rogue = Address::repeat_byte(0x99);
    let auth_replay = Authorization {
        chain_id: U256::from(chain_id),
        address: rogue,
        nonce: n1 + 1,
    };
    let sig_replay = signer.sign_hash_sync(&auth_replay.signature_hash()).unwrap();
    let mut tx2 = TxEip7702 {
        chain_id,
        nonce: n2,
        gas_limit: 100_000,
        max_fee_per_gas: 20_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: eoa,
        value: U256::ZERO,
        access_list: alloy::rpc::types::AccessList::default(),
        authorization_list: vec![auth_replay.into_signed(sig_replay)],
        input: Bytes::new(),
    };
    let tx_sig2 = signer.sign_transaction_sync(&mut tx2).unwrap();
    let raw2 = TxEnvelope::Eip7702(tx2.into_signed(tx_sig2)).encoded_2718();
    let receipt2 = provider.send_raw_transaction(&raw2).await.unwrap().get_receipt().await.unwrap();
    assert!(receipt2.status());
    let code_after_replay = provider.get_code_at(eoa).await.unwrap();
    assert_eq!(parse_7702_designator(&code_after_replay), Some(delegate));

    // Also verify debug_traceTransaction provenance monitor & reconciliation on live Anvil (PRD 14.5)
    let mut mem_audit = AuditStore::open("sqlite::memory:", 100).await.unwrap();
    let prov = monitor_tx_provenance(
        &anvil.endpoint(),
        receipt2.transaction_hash,
        eoa,
        Address::repeat_byte(0x43),
        None,
        &mut mem_audit,
        chain_id,
    )
    .await
    .unwrap();
    assert!(prov.valid);
    assert_eq!(prov.observed_calls, 0);

    // Reconciliation mismatch check: DENY simulated verdict vs UseropIncluded chain record
    let op_h = B256::repeat_byte(0x77);
    mem_audit
        .append(AuditRecordInput {
            chain_id,
            account: eoa,
            source: AuditSource::Sim,
            kind: AuditKind::SimulationVerdict,
            user_op_hash: Some(op_h),
            session_id: None,
            verdict: Some(VerdictKind::Deny),
            reason_codes: Some(vec![0x20]),
            policy_hash: None,
            evaluator_version: "1".into(),
            trace_digest: None,
            payload: serde_json::json!({"test": true}),
        })
        .await
        .unwrap();
    mem_audit
        .append(AuditRecordInput {
            chain_id,
            account: eoa,
            source: AuditSource::Chain,
            kind: AuditKind::UseropIncluded,
            user_op_hash: Some(op_h),
            session_id: None,
            verdict: None,
            reason_codes: None,
            policy_hash: None,
            evaluator_version: "1".into(),
            trace_digest: None,
            payload: serde_json::json!({"tx": "0x01"}),
        })
        .await
        .unwrap();
    let mismatches = mem_audit.reconcile_verdicts().await.unwrap();
    assert_eq!(mismatches.len(), 1);
    assert_eq!(mismatches[0].1, "SIM_DENY_CHAIN_EXECUTED");
}

#[tokio::test]
async fn test_postgres_audit_hash_chain_and_tamper() {
    let pg_url = std::env::var("AEGIS_TEST_PG_URL")
        .unwrap_or_else(|_| "postgres://postgres:aegis@127.0.0.1:5432/aegis_audit".to_string());
    let store = AuditStore::open(&pg_url, 5).await.expect("connect live PostgreSQL");
    let pg = store.postgres_pool().expect("postgres pool");
    sqlx::query("TRUNCATE TABLE audit_log").execute(pg).await.unwrap();

    for i in 0..5u64 {
        store
            .append(AuditRecordInput {
                chain_id: 31337,
                account: Address::repeat_byte(0xAA),
                source: AuditSource::Daemon,
                kind: AuditKind::SimulationVerdict,
                user_op_hash: Some(B256::repeat_byte(u8::try_from(i + 1).unwrap())),
                session_id: Some("pg-sess-1".into()),
                verdict: Some(VerdictKind::Allow),
                reason_codes: Some(vec![0]),
                policy_hash: Some(B256::repeat_byte(0x11)),
                evaluator_version: "1".into(),
                trace_digest: None,
                payload: serde_json::json!({"idx": i}),
            })
            .await
            .unwrap();
    }
    let count = store.verify_chain().await.unwrap();
    assert_eq!(count, 6); // 5 events + 1 signed Ed25519 checkpoint

    sqlx::query("UPDATE audit_log SET payload = '{\"tampered\":true}' WHERE seq = 3")
        .execute(pg)
        .await
        .unwrap();
    assert!(store.verify_chain().await.is_err());
}

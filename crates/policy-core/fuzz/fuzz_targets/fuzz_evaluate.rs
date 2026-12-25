#![no_main]

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, Bytes, U256};
use libfuzzer_sys::fuzz_target;
use policy_core::{
    ArgConstraint, Call, CallAuth, Decision, Env, FLAG_ETH_TRANSFER, HardCaps, Rule, Selector,
    SessionCfg, SessionState, Status, evaluate, evaluate_static, hash_leaf, hash_rule,
};

fuzz_target!(|data: &[u8]| {
    if data.len() < 48 {
        return;
    }
    let target = Address::from_slice(&data[0..20]);
    let sel = Selector::from_slice(&data[20..24]);
    let val = U256::from_be_slice(&data[24..40]);
    let max_val = u128::from_be_bytes(data[24..40].try_into().unwrap_or([0; 16]));
    let op = data[40] % 8;
    let rule = Rule {
        target,
        selector: sel,
        max_value: max_val,
        flags: if data[41] & 1 == 0 { FLAG_ETH_TRANSFER } else { 0 },
        words: data[42] % 4,
        outflow_kind: data[43] % 5,
        amount_arg: data[44] % 4,
        args: if data.len() >= 80 {
            vec![ArgConstraint {
                index: data[45] % 4,
                op,
                operand: B256::from_slice(&data[46..78]),
                operand2: B256::ZERO,
            }]
        } else {
            vec![]
        },
    };
    let root = hash_leaf(hash_rule(&rule));
    let call = Call {
        target,
        value: val,
        data: Bytes::copy_from_slice(&data[40..]),
    };
    let auth = CallAuth {
        rule,
        proof: vec![],
        arg_set_proofs: vec![],
    };
    let account = Address::repeat_byte(0xAA);
    let ep = Address::repeat_byte(0x43);
    let static_res = evaluate_static(root, false, false, false, account, ep, &[call.clone()], &[auth.clone()]);
    let st = SessionState {
        status: Status::Active,
        epoch: 1,
        valid_after: 10,
        valid_until: 1000,
        calls_used: 0,
        call_limit: 5,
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
        now: 100,
        chain_id: 1,
        account,
        entry_point: ep,
        session_epoch: 1,
        locked_until: 0,
        account_anchor: 0,
        account_window_seconds: 86400,
        hard_caps: HardCaps {
            native_per_window: u128::MAX,
            native_lifetime_per_session: u128::MAX,
            default_token_per_window: u128::MAX,
            default_token_lifetime_per_session: u128::MAX,
            token_caps: BTreeMap::new(),
            allow_wildcard_target: false,
            allow_wildcard_selector: false,
            allow_sensitive: false,
        },
    };
    let cfg = SessionCfg {
        native_per_window: u128::MAX,
        native_lifetime: u128::MAX,
        token_budgets: BTreeMap::new(),
    };
    let full_res = evaluate(root, &st, &env, &cfg, &[call], &[auth]);
    if static_res.is_err() {
        assert!(!matches!(full_res, Decision::Allow(_)));
    }
});

#![cfg(kani)]

use super::*;
use alloy_primitives::{Address, Bytes, U256};

#[allow(dead_code)]
fn kani_keccak_stub(bytes: &[u8]) -> alloy_primitives::B256 {
    let mut out = [0u8; 32];
    let len_bytes = (bytes.len() as u64).to_be_bytes();
    out[0..8].copy_from_slice(&len_bytes);
    if let Some(&b0) = bytes.first() {
        out[8] = b0;
    }
    if let Some(&b1) = bytes.get(bytes.len() / 2) {
        out[9] = b1;
    }
    if let Some(&b2) = bytes.last() {
        out[10] = b2;
    }
    alloy_primitives::B256::new(out)
}

#[kani::proof]
#[kani::stub(keccak_bytes, kani_keccak_stub)]
fn proof_hash_rule_total_no_panic() {
    let target = Address::repeat_byte(kani::any());
    let selector = Selector::new(kani::any());
    let max_value: u128 = kani::any();
    let flags: u16 = kani::any();
    let words: u8 = kani::any();
    let outflow_kind: u8 = kani::any();
    let amount_arg: u8 = kani::any();

    let rule = Rule {
        target,
        selector,
        max_value,
        flags,
        words,
        outflow_kind,
        amount_arg,
        args: Vec::new(),
    };
    let _ = validate_rule_structure(&rule);
    let _ = hash_rule(&rule);
}

#[kani::proof]
#[kani::stub(keccak_bytes, kani_keccak_stub)]
fn proof_check_call_hard_floor_symbolic() {
    let target_byte: u8 = kani::any();
    let val: u128 = kani::any();
    let max_val: u128 = kani::any();
    let hc_flags: u8 = kani::any();
    let target = Address::repeat_byte(target_byte);
    let account = Address::repeat_byte(0x11);
    let entry_point = Address::repeat_byte(0x43);
    kani::assume(target == account || target == entry_point || target == Address::ZERO);

    let rule = Rule {
        target,
        selector: Selector::ZERO,
        max_value: max_val,
        flags: FLAG_ETH_TRANSFER,
        words: 0,
        outflow_kind: 0,
        amount_arg: 0,
        args: Vec::new(),
    };
    let call = Call {
        target,
        value: U256::from(val),
        data: Bytes::new(),
    };
    let auth = CallAuth {
        rule,
        proof: Vec::new(),
        arg_set_proofs: Vec::new(),
    };
    let mroot = hash_leaf(hash_rule(&auth.rule));
    let res = check_call(
        mroot,
        &call,
        &auth,
        account,
        entry_point,
        (hc_flags & 1) != 0,
        (hc_flags & 2) != 0,
        (hc_flags & 4) != 0,
    );
    assert_eq!(res, Err(DenyReason::HardFloorViolation));
}

#[kani::proof]
#[kani::stub(keccak_bytes, kani_keccak_stub)]
fn proof_check_call_eth_transfer_rejects_data_symbolic() {
    let target_byte: u8 = kani::any();
    let b0: u8 = kani::any();
    let val: u128 = kani::any();
    let max_val: u128 = kani::any();
    let hc_flags: u8 = kani::any();
    let target = Address::repeat_byte(target_byte);
    let account = Address::repeat_byte(0x11);
    let entry_point = Address::repeat_byte(0x43);
    kani::assume(target != account && target != entry_point && target != Address::ZERO);

    let rule = Rule {
        target,
        selector: Selector::ZERO,
        max_value: max_val,
        flags: FLAG_ETH_TRANSFER,
        words: 0,
        outflow_kind: 0,
        amount_arg: 0,
        args: Vec::new(),
    };
    let mut data_buf = Vec::with_capacity(1);
    data_buf.push(b0);
    let call = Call {
        target,
        value: U256::from(val),
        data: Bytes::from(data_buf),
    };
    let auth = CallAuth {
        rule,
        proof: Vec::new(),
        arg_set_proofs: Vec::new(),
    };
    let mroot = hash_leaf(hash_rule(&auth.rule));
    let res = check_call(
        mroot,
        &call,
        &auth,
        account,
        entry_point,
        (hc_flags & 1) != 0,
        (hc_flags & 2) != 0,
        (hc_flags & 4) != 0,
    );
    assert_eq!(res, Err(DenyReason::SelectorMismatch));
}

#[kani::proof]
fn proof_validate_rule_and_sensitive_symbolic() {
    let flags: u16 = kani::any();
    let words: u8 = kani::any();
    let outflow_kind: u8 = kani::any();
    let amount_arg: u8 = kani::any();
    let sel = Selector::new(kani::any());

    let rule = Rule {
        target: Address::repeat_byte(0x22),
        selector: sel,
        max_value: 0,
        flags,
        words,
        outflow_kind,
        amount_arg,
        args: Vec::new(),
    };
    if validate_rule_structure(&rule) {
        assert_eq!(flags & !ALL_FLAGS_MASK, 0);
        assert!(outflow_kind <= 5);
        assert!(!((flags & FLAG_OPAQUE_TAIL) != 0 && (flags & FLAG_ASSET_OUTFLOW) != 0));
    }
    let _ = is_sensitive_selector(sel);
}

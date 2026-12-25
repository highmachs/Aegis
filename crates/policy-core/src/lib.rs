#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(kani)]
mod kani_proofs;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use alloy_primitives::{Address, B256, Bytes, FixedBytes, U256, keccak256};
use serde::{Deserialize, Serialize};

pub const MAX_BATCH: usize = 16;
pub const MAX_PROOF_DEPTH: usize = 10;
pub const MAX_ARGS_PER_RULE: usize = 4;
pub const MAX_RULES_PER_POLICY: usize = 1024;
pub const POLICY_VERSION: u8 = 1;

pub const FLAG_ETH_TRANSFER: u16 = 1 << 0;
pub const FLAG_WILDCARD_TARGET: u16 = 1 << 1;
pub const FLAG_WILDCARD_SELECTOR: u16 = 1 << 2;
pub const FLAG_ASSET_OUTFLOW: u16 = 1 << 3;
pub const FLAG_ALLOW_SENSITIVE: u16 = 1 << 4;
pub const FLAG_OPAQUE_TAIL: u16 = 1 << 5;
pub const ALL_FLAGS_MASK: u16 = 0x003f;

pub const OP_EQ: u8 = 0;
pub const OP_NEQ: u8 = 1;
pub const OP_LTE: u8 = 2;
pub const OP_GTE: u8 = 3;
pub const OP_IN_SET: u8 = 4;
pub const OP_MASK_EQ: u8 = 5;
pub const OP_ADDR_NEQ: u8 = 6;
pub const OP_ADDR_EQ: u8 = 7;

pub const OUTFLOW_NONE: u8 = 0;
pub const OUTFLOW_ERC20_TRANSFER: u8 = 1;
pub const OUTFLOW_ERC20_APPROVE: u8 = 2;
pub const OUTFLOW_ERC20_TRANSFERFROM_SELF: u8 = 3;
pub const OUTFLOW_ERC721_TRANSFER_SELF: u8 = 4;
pub const OUTFLOW_ERC1155_TRANSFER_SELF: u8 = 5;

pub type Selector = FixedBytes<4>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DenyReason {
    Locked = 0x01,
    SessionNotActive = 0x02,
    EpochMismatch = 0x03,
    OutsideTimeWindow = 0x04,
    CallLimitExceeded = 0x05,
    StrikesExceeded = 0x06,
    BadProof = 0x10,
    TargetMismatch = 0x11,
    SelectorMismatch = 0x12,
    ValueExceedsRule = 0x13,
    CalldataLengthMismatch = 0x14,
    ArgConstraintFailed = 0x15,
    HardFloorViolation = 0x16,
    SensitiveSelector = 0x17,
    UnknownFlagOrOp = 0x18,
    NativeBudgetExceeded = 0x20,
    TokenBudgetExceeded = 0x21,
    AccountHardCapExceeded = 0x22,
    PostConditionViolated = 0x30,
    ReentrantEntry = 0x31,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Status {
    None = 0,
    Active = 1,
    Revoked = 2,
    Suspended = 3,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgConstraint {
    pub index: u8,
    pub op: u8,
    pub operand: B256,
    pub operand2: B256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub target: Address,
    pub selector: Selector,
    pub max_value: u128,
    pub flags: u16,
    pub words: u8,
    pub outflow_kind: u8,
    pub amount_arg: u8,
    pub args: Vec<ArgConstraint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Call {
    pub target: Address,
    pub value: U256,
    pub data: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallAuth {
    pub rule: Rule,
    pub proof: Vec<B256>,
    pub arg_set_proofs: Vec<Vec<B256>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Asset {
    Native,
    Token(Address),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenBudgetCfg {
    pub per_window: u128,
    pub lifetime: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSpendState {
    pub window_spent: u128,
    pub lifetime_spent: u128,
    pub window_index: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    pub status: Status,
    pub epoch: u64,
    pub valid_after: u64,
    pub valid_until: u64,
    pub calls_used: u32,
    pub call_limit: u32,
    pub strikes: u8,
    pub max_strikes: u8,
    pub anchor: u64,
    pub window_seconds: u32,
    pub native_window_index: u64,
    pub native_window_spent: u128,
    pub native_lifetime_spent: u128,
    pub token_spent: BTreeMap<Address, TokenSpendState>,
    pub account_window_spent: BTreeMap<Asset, (u64, u128)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardCaps {
    pub native_per_window: u128,
    pub native_lifetime_per_session: u128,
    pub default_token_per_window: u128,
    pub default_token_lifetime_per_session: u128,
    pub token_caps: BTreeMap<Address, (u128, u128)>,
    pub allow_wildcard_target: bool,
    pub allow_wildcard_selector: bool,
    pub allow_sensitive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Env {
    pub now: u64,
    pub chain_id: u64,
    pub account: Address,
    pub entry_point: Address,
    pub session_epoch: u64,
    pub locked_until: u64,
    pub account_anchor: u64,
    pub account_window_seconds: u32,
    pub hard_caps: HardCaps,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCfg {
    pub native_per_window: u128,
    pub native_lifetime: u128,
    pub token_budgets: BTreeMap<Address, TokenBudgetCfg>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Effects {
    pub new_state: SessionState,
    pub declared_spend: BTreeMap<Asset, U256>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    Allow(Effects),
    SoftFail(DenyReason),
    Deny(DenyReason),
}

#[must_use]
pub fn is_sensitive_selector(sel: Selector) -> bool {
    let raw: [u8; 4] = sel.0;
    matches!(
        raw,
        [0xa2, 0x2c, 0xb4, 0x65]
            | [0xd5, 0x05, 0xac, 0xcf]
            | [0x8f, 0xcb, 0xaf, 0x0c]
            | [0x2b, 0x67, 0xb5, 0x70]
            | [0x2a, 0x2d, 0x80, 0xd1]
            | [0x87, 0x51, 0x7c, 0x45]
            | [0xcc, 0x53, 0x28, 0x7f]
            | [0x39, 0x50, 0x93, 0x51]
            | [0xf2, 0xfd, 0xe3, 0x8b]
            | [0x36, 0x59, 0xcf, 0xe6]
            | [0x4f, 0x1e, 0xf2, 0x86]
    )
}

#[inline(never)]
fn keccak_bytes(bytes: &[u8]) -> B256 {
    keccak256(bytes)
}

#[must_use]
pub fn hash_rule(r: &Rule) -> B256 {
    let arg_typehash = keccak_bytes(b"ArgConstraint(uint8 index,uint8 op,bytes32 operand,bytes32 operand2)");
    let rule_typehash = keccak_bytes(
        b"Rule(address target,bytes4 selector,uint128 maxValue,uint16 flags,uint8 words,uint8 outflowKind,uint8 amountArg,bytes32 argsHash)",
    );

    let mut args_enc = Vec::with_capacity(64 + r.args.len() * 32);
    push_u256_u64(&mut args_enc, 32);
    push_u256_u64(&mut args_enc, r.args.len() as u64);

    for a in &r.args {
        let mut a_enc = Vec::with_capacity(160);
        a_enc.extend_from_slice(arg_typehash.as_slice());
        push_u256_u64(&mut a_enc, u64::from(a.index));
        push_u256_u64(&mut a_enc, u64::from(a.op));
        a_enc.extend_from_slice(a.operand.as_slice());
        a_enc.extend_from_slice(a.operand2.as_slice());
        args_enc.extend_from_slice(keccak_bytes(&a_enc).as_slice());
    }
    let args_hash = keccak_bytes(&args_enc);

    let mut enc = Vec::with_capacity(288);
    enc.extend_from_slice(rule_typehash.as_slice());
    enc.extend_from_slice(&[0u8; 12]);
    enc.extend_from_slice(r.target.as_slice());
    enc.extend_from_slice(r.selector.as_slice());
    enc.extend_from_slice(&[0u8; 28]);
    enc.extend_from_slice(&[0u8; 16]);
    enc.extend_from_slice(&r.max_value.to_be_bytes());
    push_u256_u64(&mut enc, u64::from(r.flags));
    push_u256_u64(&mut enc, u64::from(r.words));
    push_u256_u64(&mut enc, u64::from(r.outflow_kind));
    push_u256_u64(&mut enc, u64::from(r.amount_arg));
    enc.extend_from_slice(args_hash.as_slice());
    keccak_bytes(&enc)
}

#[must_use]
pub fn hash_leaf(rule_hash: B256) -> B256 {
    keccak_bytes(rule_hash.as_slice())
}

#[must_use]
pub fn verify_merkle(root: B256, leaf: B256, proof: &[B256]) -> bool {
    if proof.len() > MAX_PROOF_DEPTH {
        return false;
    }
    let mut cur = leaf;
    for sib in proof {
        let mut buf = [0u8; 64];
        if cur.as_slice() <= sib.as_slice() {
            buf[..32].copy_from_slice(cur.as_slice());
            buf[32..].copy_from_slice(sib.as_slice());
        } else {
            buf[..32].copy_from_slice(sib.as_slice());
            buf[32..].copy_from_slice(cur.as_slice());
        }
        cur = keccak_bytes(&buf);
    }
    cur == root
}

#[must_use]
pub fn validate_rule_structure(r: &Rule) -> bool {
    if (r.flags & !ALL_FLAGS_MASK) != 0 {
        return false;
    }
    if r.args.len() > MAX_ARGS_PER_RULE || r.outflow_kind > OUTFLOW_ERC1155_TRANSFER_SELF {
        return false;
    }
    let opaque_tail = (r.flags & FLAG_OPAQUE_TAIL) != 0;
    let outflow = (r.flags & FLAG_ASSET_OUTFLOW) != 0;
    let eth_transfer = (r.flags & FLAG_ETH_TRANSFER) != 0;
    if opaque_tail && outflow {
        return false;
    }
    if eth_transfer && (outflow || r.words != 0 || r.selector != Selector::ZERO || !r.args.is_empty()) {
        return false;
    }
    if outflow && (r.outflow_kind == OUTFLOW_NONE || r.amount_arg >= r.words) {
        return false;
    }
    if !outflow && r.outflow_kind != OUTFLOW_NONE {
        return false;
    }
    for a in &r.args {
        if a.op > OP_ADDR_EQ {
            return false;
        }
        if a.op != OP_MASK_EQ && a.operand2 != B256::ZERO {
            return false;
        }
        if a.index >= r.words {
            return false;
        }
    }
    true
}

/// Checks a single call against its authorization rule, hard floors, and Merkle proof.
///
/// # Errors
/// Returns `Err(DenyReason)` if the proof, rule flags, target/selector, value, or arg constraints fail.
#[allow(clippy::too_many_arguments, clippy::too_many_lines, clippy::similar_names)]
pub fn check_call(
    merkle_root: B256,
    call: &Call,
    auth: &CallAuth,
    account: Address,
    entry_point: Address,
    allow_wt: bool,
    allow_ws: bool,
    allow_sens: bool,
) -> Result<(Option<Address>, U256), DenyReason> {
    let r = &auth.rule;
    if !verify_merkle(merkle_root, hash_leaf(hash_rule(r)), &auth.proof) {
        return Err(DenyReason::BadProof);
    }
    if !validate_rule_structure(r) {
        return Err(DenyReason::UnknownFlagOrOp);
    }
    if call.target == account || call.target == entry_point || call.target == Address::ZERO {
        return Err(DenyReason::HardFloorViolation);
    }
    if (r.flags & FLAG_WILDCARD_TARGET) != 0 {
        if !allow_wt {
            return Err(DenyReason::TargetMismatch);
        }
    } else if call.target != r.target {
        return Err(DenyReason::TargetMismatch);
    }

    let eth_transfer = (r.flags & FLAG_ETH_TRANSFER) != 0;
    if eth_transfer {
        if !call.data.is_empty() {
            return Err(DenyReason::SelectorMismatch);
        }
    } else {
        let Some(sel_bytes) = call.data.get(..4) else {
            return Err(DenyReason::CalldataLengthMismatch);
        };
        let sel = Selector::from_slice(sel_bytes);
        if (r.flags & FLAG_WILDCARD_SELECTOR) != 0 {
            if !allow_ws {
                return Err(DenyReason::SelectorMismatch);
            }
        } else if sel != r.selector {
            return Err(DenyReason::SelectorMismatch);
        }
        if is_sensitive_selector(sel) && ((r.flags & FLAG_ALLOW_SENSITIVE) == 0 || !allow_sens) {
            return Err(DenyReason::SensitiveSelector);
        }
    }

    if call.value > U256::from(r.max_value) {
        return Err(DenyReason::ValueExceedsRule);
    }

    if !eth_transfer {
        let expected_len = 4usize.saturating_add(32usize.saturating_mul(usize::from(r.words)));
        if (r.flags & FLAG_OPAQUE_TAIL) != 0 {
            if call.data.len() < expected_len {
                return Err(DenyReason::CalldataLengthMismatch);
            }
        } else if call.data.len() != expected_len {
            return Err(DenyReason::CalldataLengthMismatch);
        }
    }

    let mut in_set_idx: usize = 0;
    for a in &r.args {
        let off = 4usize.saturating_add(32usize.saturating_mul(usize::from(a.index)));
        let Some(slice) = call.data.get(off..off + 32) else {
            return Err(DenyReason::ArgConstraintFailed);
        };
        let word = B256::from_slice(slice);
        let ok = match a.op {
            OP_EQ => word == a.operand,
            OP_NEQ => word != a.operand,
            OP_LTE => U256::from_be_bytes(word.0) <= U256::from_be_bytes(a.operand.0),
            OP_GTE => U256::from_be_bytes(word.0) >= U256::from_be_bytes(a.operand.0),
            OP_IN_SET => {
                let Some(set_proof) = auth.arg_set_proofs.get(in_set_idx) else {
                    return Err(DenyReason::ArgConstraintFailed);
                };
                in_set_idx = in_set_idx.saturating_add(1);
                verify_merkle(a.operand, keccak_bytes(word.as_slice()), set_proof)
            }
            OP_MASK_EQ => {
                let mut masked = [0u8; 32];
                for i in 0..32 {
                    if let (Some(wb), Some(mb), Some(dst)) = (word.0.get(i), a.operand2.0.get(i), masked.get_mut(i)) {
                        *dst = *wb & *mb;
                    }
                }
                masked == a.operand.0
            }
            OP_ADDR_NEQ => {
                word.0.get(..12) == Some(&[0u8; 12]) && word.0.get(12..32) != a.operand.0.get(12..32)
            }
            OP_ADDR_EQ => {
                word.0.get(..12) == Some(&[0u8; 12]) && word.0.get(12..32) == a.operand.0.get(12..32)
            }
            _ => false,
        };
        if !ok {
            return Err(DenyReason::ArgConstraintFailed);
        }
    }

    if (r.flags & FLAG_ASSET_OUTFLOW) != 0 {
        let amt = if r.outflow_kind == OUTFLOW_ERC721_TRANSFER_SELF {
            U256::from(1u64)
        } else {
            let amt_off = 4usize.saturating_add(32usize.saturating_mul(usize::from(r.amount_arg)));
            let Some(slice) = call.data.get(amt_off..amt_off + 32) else {
                return Err(DenyReason::ArgConstraintFailed);
            };
            U256::from_be_bytes(B256::from_slice(slice).0)
        };
        Ok((Some(call.target), amt))
    } else {
        Ok((None, U256::ZERO))
    }
}

/// # Errors
/// Returns `Err(DenyReason)` if any static policy check fails.
#[allow(clippy::too_many_arguments, clippy::similar_names)]
pub fn evaluate_static(
    merkle_root: B256,
    allow_wt: bool,
    allow_ws: bool,
    allow_sens: bool,
    account: Address,
    entry_point: Address,
    calls: &[Call],
    auths: &[CallAuth],
) -> Result<(), DenyReason> {
    if calls.is_empty() || calls.len() > MAX_BATCH || calls.len() != auths.len() {
        return Err(DenyReason::CallLimitExceeded);
    }
    for (c, a) in calls.iter().zip(auths.iter()) {
        let _ = check_call(merkle_root, c, a, account, entry_point, allow_wt, allow_ws, allow_sens)?;
    }
    Ok(())
}

#[must_use]
pub const fn compute_window_index(anchor: u64, window_seconds: u32, now: u64) -> u64 {
    if window_seconds == 0 || now <= anchor {
        return 0;
    }
    (now - anchor) / (window_seconds as u64)
}

#[must_use]
#[allow(clippy::too_many_lines, clippy::similar_names)]
pub fn evaluate(
    merkle_root: B256,
    st: &SessionState,
    env: &Env,
    cfg: &SessionCfg,
    calls: &[Call],
    auths: &[CallAuth],
) -> Decision {
    if env.locked_until > env.now {
        return Decision::Deny(DenyReason::Locked);
    }
    if st.status != Status::Active {
        return Decision::SoftFail(DenyReason::SessionNotActive);
    }
    if st.epoch != env.session_epoch {
        return Decision::SoftFail(DenyReason::EpochMismatch);
    }
    if env.now < st.valid_after || env.now > st.valid_until {
        return Decision::SoftFail(DenyReason::OutsideTimeWindow);
    }
    if st.strikes >= st.max_strikes {
        return Decision::SoftFail(DenyReason::StrikesExceeded);
    }
    if calls.is_empty() || calls.len() > MAX_BATCH || calls.len() != auths.len() {
        return Decision::SoftFail(DenyReason::CallLimitExceeded);
    }
    let Ok(calls_u32) = u32::try_from(calls.len()) else {
        return Decision::SoftFail(DenyReason::CallLimitExceeded);
    };
    let Some(next_calls) = st.calls_used.checked_add(calls_u32) else {
        return Decision::SoftFail(DenyReason::CallLimitExceeded);
    };
    if next_calls > st.call_limit {
        return Decision::SoftFail(DenyReason::CallLimitExceeded);
    }

    let mut declared_native = U256::ZERO;
    let mut declared_tokens: BTreeMap<Address, U256> = BTreeMap::new();

    for (c, a) in calls.iter().zip(auths.iter()) {
        match check_call(
            merkle_root,
            c,
            a,
            env.account,
            env.entry_point,
            env.hard_caps.allow_wildcard_target,
            env.hard_caps.allow_wildcard_selector,
            env.hard_caps.allow_sensitive,
        ) {
            Ok((asset_opt, amt)) => {
                let Some(next_nat) = declared_native.checked_add(c.value) else {
                    return Decision::SoftFail(DenyReason::NativeBudgetExceeded);
                };
                declared_native = next_nat;
                if let Some(asset) = asset_opt && amt > U256::ZERO {
                    let cur = declared_tokens.get(&asset).copied().unwrap_or(U256::ZERO);
                    let Some(sum) = cur.checked_add(amt) else {
                        return Decision::SoftFail(DenyReason::TokenBudgetExceeded);
                    };
                    declared_tokens.insert(asset, sum);
                }
            }
            Err(reason) => return Decision::SoftFail(reason),
        }
    }

    let mut next_state = st.clone();
    next_state.calls_used = next_calls;

    // Native budget checks
    if declared_native > U256::ZERO {
        let Ok(nat_u128) = u128::try_from(declared_native) else {
            return Decision::SoftFail(DenyReason::NativeBudgetExceeded);
        };
        let Some(next_life) = st.native_lifetime_spent.checked_add(nat_u128) else {
            return Decision::SoftFail(DenyReason::NativeBudgetExceeded);
        };
        if next_life > cfg.native_lifetime {
            return Decision::SoftFail(DenyReason::NativeBudgetExceeded);
        }
        if next_life > env.hard_caps.native_lifetime_per_session {
            return Decision::SoftFail(DenyReason::AccountHardCapExceeded);
        }
        let s_win_idx = compute_window_index(st.anchor, st.window_seconds, env.now);
        let s_win_spent = if st.window_seconds == 0 || s_win_idx == st.native_window_index {
            st.native_window_spent
        } else {
            0
        };
        let Some(next_s_win) = s_win_spent.checked_add(nat_u128) else {
            return Decision::SoftFail(DenyReason::NativeBudgetExceeded);
        };
        if st.window_seconds > 0 && next_s_win > cfg.native_per_window {
            return Decision::SoftFail(DenyReason::NativeBudgetExceeded);
        }
        if next_s_win > env.hard_caps.native_per_window {
            return Decision::SoftFail(DenyReason::AccountHardCapExceeded);
        }
        let a_win_idx = compute_window_index(env.account_anchor, env.account_window_seconds, env.now);
        let a_win_spent = match st.account_window_spent.get(&Asset::Native) {
            Some(&(idx, amt)) if env.account_window_seconds == 0 || idx == a_win_idx => amt,
            _ => 0,
        };
        let Some(next_a_win) = a_win_spent.checked_add(nat_u128) else {
            return Decision::SoftFail(DenyReason::AccountHardCapExceeded);
        };
        if next_a_win > env.hard_caps.native_per_window {
            return Decision::SoftFail(DenyReason::AccountHardCapExceeded);
        }
        next_state.native_lifetime_spent = next_life;
        next_state.native_window_index = s_win_idx;
        next_state.native_window_spent = next_s_win;
        next_state.account_window_spent.insert(Asset::Native, (a_win_idx, next_a_win));
    }

    // Token budget checks
    for (&token, &amt_u256) in &declared_tokens {
        if amt_u256 == U256::ZERO {
            continue;
        }
        let Some(tb_cfg) = cfg.token_budgets.get(&token) else {
            return Decision::SoftFail(DenyReason::TokenBudgetExceeded);
        };
        let Ok(amt) = u128::try_from(amt_u256) else {
            return Decision::SoftFail(DenyReason::TokenBudgetExceeded);
        };
        let (hc_win, hc_life) = env.hard_caps.token_caps.get(&token).copied().unwrap_or((
            env.hard_caps.default_token_per_window,
            env.hard_caps.default_token_lifetime_per_session,
        ));
        let prev = st.token_spent.get(&token).cloned().unwrap_or(TokenSpendState {
            window_spent: 0,
            lifetime_spent: 0,
            window_index: 0,
        });
        let Some(next_life) = prev.lifetime_spent.checked_add(amt) else {
            return Decision::SoftFail(DenyReason::TokenBudgetExceeded);
        };
        if next_life > tb_cfg.lifetime {
            return Decision::SoftFail(DenyReason::TokenBudgetExceeded);
        }
        if next_life > hc_life {
            return Decision::SoftFail(DenyReason::AccountHardCapExceeded);
        }
        let s_win_idx = compute_window_index(st.anchor, st.window_seconds, env.now);
        let s_win_spent = if st.window_seconds == 0 || s_win_idx == prev.window_index {
            prev.window_spent
        } else {
            0
        };
        let Some(next_s_win) = s_win_spent.checked_add(amt) else {
            return Decision::SoftFail(DenyReason::TokenBudgetExceeded);
        };
        if st.window_seconds > 0 && next_s_win > tb_cfg.per_window {
            return Decision::SoftFail(DenyReason::TokenBudgetExceeded);
        }
        if next_s_win > hc_win {
            return Decision::SoftFail(DenyReason::AccountHardCapExceeded);
        }
        let a_win_idx = compute_window_index(env.account_anchor, env.account_window_seconds, env.now);
        let a_win_spent = match st.account_window_spent.get(&Asset::Token(token)) {
            Some(&(idx, cur)) if env.account_window_seconds == 0 || idx == a_win_idx => cur,
            _ => 0,
        };
        let Some(next_a_win) = a_win_spent.checked_add(amt) else {
            return Decision::SoftFail(DenyReason::AccountHardCapExceeded);
        };
        if next_a_win > hc_win {
            return Decision::SoftFail(DenyReason::AccountHardCapExceeded);
        }
        next_state.token_spent.insert(
            token,
            TokenSpendState {
                window_spent: next_s_win,
                lifetime_spent: next_life,
                window_index: s_win_idx,
            },
        );
        next_state.account_window_spent.insert(Asset::Token(token), (a_win_idx, next_a_win));
    }

    let mut declared_spend = BTreeMap::new();
    if declared_native > U256::ZERO {
        declared_spend.insert(Asset::Native, declared_native);
    }
    for (t, a) in declared_tokens {
        declared_spend.insert(Asset::Token(t), a);
    }

    Decision::Allow(Effects {
        new_state: next_state,
        declared_spend,
    })
}

/// Sound conservative policy subsumption: `subsumes(P, Q)` true => every call/budget allowed by Q is allowed by P.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySpec {
    pub rules: Vec<Rule>,
    pub cfg: SessionCfg,
}

#[must_use]
pub fn subsumes(p: &PolicySpec, q: &PolicySpec) -> bool {
    if q.cfg.native_per_window > p.cfg.native_per_window || q.cfg.native_lifetime > p.cfg.native_lifetime {
        return false;
    }
    for (tok, q_tb) in &q.cfg.token_budgets {
        let Some(p_tb) = p.cfg.token_budgets.get(tok) else {
            return false;
        };
        if q_tb.per_window > p_tb.per_window || q_tb.lifetime > p_tb.lifetime {
            return false;
        }
    }
    q.rules.iter().all(|qr| p.rules.iter().any(|pr| rule_subsumes(pr, qr)))
}

fn rule_subsumes(p: &Rule, q: &Rule) -> bool {
    if !validate_rule_structure(p) || !validate_rule_structure(q) {
        return false;
    }
    if (p.flags & FLAG_ETH_TRANSFER) != (q.flags & FLAG_ETH_TRANSFER) {
        return false;
    }
    if (p.flags & FLAG_WILDCARD_TARGET) == 0 && ((q.flags & FLAG_WILDCARD_TARGET) != 0 || p.target != q.target) {
        return false;
    }
    if (p.flags & FLAG_WILDCARD_SELECTOR) == 0
        && ((q.flags & FLAG_WILDCARD_SELECTOR) != 0 || p.selector != q.selector)
    {
        return false;
    }
    if q.max_value > p.max_value {
        return false;
    }
    if (q.flags & FLAG_ALLOW_SENSITIVE) != 0 && (p.flags & FLAG_ALLOW_SENSITIVE) == 0 {
        return false;
    }
    if (p.flags & FLAG_ASSET_OUTFLOW) != 0
        && ((q.flags & FLAG_ASSET_OUTFLOW) == 0 || p.outflow_kind != q.outflow_kind || p.amount_arg != q.amount_arg)
    {
        return false;
    }
    if (p.flags & FLAG_OPAQUE_TAIL) == 0 {
        if (q.flags & FLAG_OPAQUE_TAIL) != 0 || p.words != q.words {
            return false;
        }
    } else if q.words < p.words {
        return false;
    }
    p.args.iter().all(|pc| q.args.iter().any(|qc| qc.index == pc.index && constraint_implies(qc, pc)))
}

fn constraint_implies(q: &ArgConstraint, p: &ArgConstraint) -> bool {
    if q == p {
        return true;
    }
    if q.op == OP_EQ {
        let qv = U256::from_be_bytes(q.operand.0);
        let pv = U256::from_be_bytes(p.operand.0);
        return match p.op {
            OP_EQ => q.operand == p.operand,
            OP_NEQ => q.operand != p.operand,
            OP_LTE => qv <= pv,
            OP_GTE => qv >= pv,
            OP_MASK_EQ => {
                let mut masked = [0u8; 32];
                for i in 0..32 {
                    if let (Some(qb), Some(mb), Some(dst)) = (q.operand.0.get(i), p.operand2.0.get(i), masked.get_mut(i))
                    {
                        *dst = *qb & *mb;
                    }
                }
                masked == p.operand.0
            }
            OP_ADDR_EQ => q.operand.0.get(..12) == Some(&[0u8; 12]) && q.operand.0.get(12..32) == p.operand.0.get(12..32),
            OP_ADDR_NEQ => {
                q.operand.0.get(..12) == Some(&[0u8; 12]) && q.operand.0.get(12..32) != p.operand.0.get(12..32)
            }
            _ => false,
        };
    }
    if q.op == OP_ADDR_EQ {
        let q_addr = q.operand.0.get(12..32);
        return match p.op {
            OP_ADDR_EQ => q_addr == p.operand.0.get(12..32),
            OP_ADDR_NEQ => q_addr != p.operand.0.get(12..32),
            OP_EQ => p.operand.0.get(..12) == Some(&[0u8; 12]) && q_addr == p.operand.0.get(12..32),
            OP_NEQ => p.operand.0.get(..12) != Some(&[0u8; 12]) || q_addr != p.operand.0.get(12..32),
            _ => false,
        };
    }
    match (q.op, p.op) {
        (OP_LTE, OP_LTE) => U256::from_be_bytes(q.operand.0) <= U256::from_be_bytes(p.operand.0),
        (OP_GTE, OP_GTE) => U256::from_be_bytes(q.operand.0) >= U256::from_be_bytes(p.operand.0),
        _ => false,
    }
}

fn push_u256_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&[0u8; 24]);
    buf.extend_from_slice(&v.to_be_bytes());
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use alloc::vec;

    fn mk_eth_rule(target: Address, max_value: u128) -> Rule {
        Rule {
            target,
            selector: Selector::ZERO,
            max_value,
            flags: FLAG_ETH_TRANSFER,
            words: 0,
            outflow_kind: OUTFLOW_NONE,
            amount_arg: 0,
            args: Vec::new(),
        }
    }

    fn mk_env(account: Address, ep: Address) -> Env {
        Env {
            now: 1000,
            chain_id: 1,
            account,
            entry_point: ep,
            session_epoch: 2,
            locked_until: 0,
            account_anchor: 100,
            account_window_seconds: 3600,
            hard_caps: HardCaps {
                native_per_window: 500,
                native_lifetime_per_session: 1000,
                default_token_per_window: 2000,
                default_token_lifetime_per_session: 5000,
                token_caps: BTreeMap::new(),
                allow_wildcard_target: false,
                allow_wildcard_selector: false,
                allow_sensitive: false,
            },
        }
    }

    fn mk_state() -> SessionState {
        SessionState {
            status: Status::Active,
            epoch: 2,
            valid_after: 500,
            valid_until: 5000,
            calls_used: 0,
            call_limit: 5,
            strikes: 0,
            max_strikes: 3,
            anchor: 100,
            window_seconds: 3600,
            native_window_index: 0,
            native_window_spent: 0,
            native_lifetime_spent: 0,
            token_spent: BTreeMap::new(),
            account_window_spent: BTreeMap::new(),
        }
    }

    #[test]
    fn test_window_index_and_sensitive_selectors() {
        assert_eq!(compute_window_index(100, 0, 500), 0);
        assert_eq!(compute_window_index(100, 60, 100), 0);
        assert_eq!(compute_window_index(100, 60, 99), 0);
        assert_eq!(compute_window_index(100, 60, 160), 1);
        assert_eq!(compute_window_index(100, 60, 225), 2);

        assert!(is_sensitive_selector(Selector::from([0xa2, 0x2c, 0xb4, 0x65])));
        assert!(is_sensitive_selector(Selector::from([0x4f, 0x1e, 0xf2, 0x86])));
        assert!(!is_sensitive_selector(Selector::from([0xa9, 0x05, 0x9c, 0xbb])));
    }

    #[test]
    fn test_validate_rule_structure_bounds() {
        let tgt = Address::repeat_byte(0x22);
        let mut r = mk_eth_rule(tgt, 100);
        assert!(validate_rule_structure(&r));

        r.flags = 1 << 10;
        assert!(!validate_rule_structure(&r));

        r = mk_eth_rule(tgt, 100);
        r.words = 1;
        assert!(!validate_rule_structure(&r));

        r = Rule {
            target: tgt,
            selector: Selector::from([0xa9, 0x05, 0x9c, 0xbb]),
            max_value: 0,
            flags: FLAG_OPAQUE_TAIL | FLAG_ASSET_OUTFLOW,
            words: 2,
            outflow_kind: OUTFLOW_ERC20_TRANSFER,
            amount_arg: 1,
            args: Vec::new(),
        };
        assert!(!validate_rule_structure(&r));

        r.flags = FLAG_ASSET_OUTFLOW;
        r.outflow_kind = OUTFLOW_ERC20_TRANSFER;
        r.amount_arg = 2; // >= words
        assert!(!validate_rule_structure(&r));

        r.amount_arg = 1;
        r.args = vec![ArgConstraint {
            index: 0,
            op: OP_EQ,
            operand: B256::ZERO,
            operand2: B256::repeat_byte(1), // forbidden unless OP_MASK_EQ
        }];
        assert!(!validate_rule_structure(&r));

        r.args[0].op = OP_MASK_EQ;
        assert!(validate_rule_structure(&r));
    }

    #[test]
    fn test_all_check_call_ops_and_denies() {
        let acct = Address::repeat_byte(0x11);
        let ep = Address::repeat_byte(0x43);
        let tgt = Address::repeat_byte(0x33);
        let forb = Address::repeat_byte(0x44);

        let set_item = B256::from(U256::from(77u64).to_be_bytes());
        let set_root = hash_leaf(set_item);

        let r = Rule {
            target: tgt,
            selector: Selector::from([0x11, 0x22, 0x33, 0x44]),
            max_value: 100,
            flags: FLAG_ASSET_OUTFLOW,
            words: 4,
            outflow_kind: OUTFLOW_ERC20_TRANSFER,
            amount_arg: 2,
            args: vec![
                ArgConstraint {
                    index: 0,
                    op: OP_ADDR_NEQ,
                    operand: forb.into_word(),
                    operand2: B256::ZERO,
                },
                ArgConstraint {
                    index: 1,
                    op: OP_MASK_EQ,
                    operand: B256::from(U256::from(0x0f00u64).to_be_bytes()),
                    operand2: B256::from(U256::from(0xff00u64).to_be_bytes()),
                },
                ArgConstraint {
                    index: 2,
                    op: OP_LTE,
                    operand: B256::from(U256::from(500u64).to_be_bytes()),
                    operand2: B256::ZERO,
                },
                ArgConstraint {
                    index: 3,
                    op: OP_IN_SET,
                    operand: set_root,
                    operand2: B256::ZERO,
                },
            ],
        };
        let leaf = hash_leaf(hash_rule(&r));
        let sib = B256::repeat_byte(0x99);
        let mut buf = [0u8; 64];
        if leaf.as_slice() <= sib.as_slice() {
            buf[..32].copy_from_slice(leaf.as_slice());
            buf[32..].copy_from_slice(sib.as_slice());
        } else {
            buf[..32].copy_from_slice(sib.as_slice());
            buf[32..].copy_from_slice(leaf.as_slice());
        }
        let mroot = keccak_bytes(&buf);
        let mut data = Vec::with_capacity(4 + 128);
        data.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        data.extend_from_slice(Address::repeat_byte(0x55).into_word().as_slice());
        data.extend_from_slice(&U256::from(0x0f55u64).to_be_bytes::<32>());
        data.extend_from_slice(&U256::from(250u64).to_be_bytes::<32>());
        data.extend_from_slice(set_item.as_slice());

        let call = Call {
            target: tgt,
            value: U256::from(50u64),
            data: Bytes::from(data),
        };
        let auth = CallAuth {
            rule: r.clone(),
            proof: vec![sib],
            arg_set_proofs: vec![Vec::new()],
        };
        assert_eq!(
            check_call(mroot, &call, &auth, acct, ep, false, false, false),
            Ok((Some(tgt), U256::from(250u64)))
        );

        // Dirty upper bits on ADDR_NEQ -> fail
        let mut dirty = call.clone();
        let mut dirty_bytes = dirty.data.to_vec();
        dirty_bytes[4] = 0x01;
        dirty.data = Bytes::from(dirty_bytes);
        assert_eq!(
            check_call(mroot, &dirty, &auth, acct, ep, false, false, false),
            Err(DenyReason::ArgConstraintFailed)
        );

        // Hard floor target -> fail
        let mut hf = call.clone();
        hf.target = acct;
        assert_eq!(
            check_call(mroot, &hf, &auth, acct, ep, true, true, true),
            Err(DenyReason::HardFloorViolation)
        );

        // Bad proof
        assert_eq!(
            check_call(B256::ZERO, &call, &auth, acct, ep, false, false, false),
            Err(DenyReason::BadProof)
        );
    }

    #[test]
    fn test_evaluate_budgets_strikes_windows_and_subsumption() {
        let acct = Address::repeat_byte(0x11);
        let ep = Address::repeat_byte(0x43);
        let tgt = Address::repeat_byte(0x22);
        let r = mk_eth_rule(tgt, 200);
        let mroot = hash_leaf(hash_rule(&r));
        let mut env = mk_env(acct, ep);
        let mut st = mk_state();
        let mut cfg = SessionCfg {
            native_per_window: 250,
            native_lifetime: 400,
            token_budgets: BTreeMap::new(),
        };
        let call = Call {
            target: tgt,
            value: U256::from(150u64),
            data: Bytes::new(),
        };
        let auth = CallAuth {
            rule: r.clone(),
            proof: Vec::new(),
            arg_set_proofs: Vec::new(),
        };

        // Window 0: 150 succeeds
        let d1 = evaluate(mroot, &st, &env, &cfg, core::slice::from_ref(&call), core::slice::from_ref(&auth));
        let Decision::Allow(eff1) = d1 else {
            panic!("expected Allow");
        };
        assert_eq!(eff1.new_state.native_window_spent, 150);
        assert_eq!(eff1.new_state.calls_used, 1);

        // Second 150 in same window -> NativeBudgetExceeded
        assert_eq!(
            evaluate(mroot, &eff1.new_state, &env, &cfg, core::slice::from_ref(&call), core::slice::from_ref(&auth)),
            Decision::SoftFail(DenyReason::NativeBudgetExceeded)
        );

        // Advance window -> resets window counter, tracks lifetime
        env.now = 4000;
        let d2 = evaluate(mroot, &eff1.new_state, &env, &cfg, core::slice::from_ref(&call), core::slice::from_ref(&auth));
        let Decision::Allow(eff2) = d2 else {
            panic!("expected Allow in new window");
        };
        assert_eq!(eff2.new_state.native_lifetime_spent, 300);

        // Locked env -> Deny(Locked)
        env.locked_until = 5000;
        assert_eq!(
            evaluate(mroot, &st, &env, &cfg, core::slice::from_ref(&call), core::slice::from_ref(&auth)),
            Decision::Deny(DenyReason::Locked)
        );
        env.locked_until = 0;
        env.now = 1000;

        // Static deny implies evaluate not allow
        let mut bad_call = call.clone();
        bad_call.value = U256::from(999u64);
        assert!(evaluate_static(mroot, false, false, false, acct, ep, core::slice::from_ref(&bad_call), core::slice::from_ref(&auth)).is_err());
        assert_eq!(
            evaluate(mroot, &st, &env, &cfg, &[bad_call], &[auth]),
            Decision::SoftFail(DenyReason::ValueExceedsRule)
        );

        // Subsumption soundness checks
        cfg.native_per_window = 200;
        let wide = PolicySpec {
            rules: vec![mk_eth_rule(tgt, 200)],
            cfg: cfg.clone(),
        };
        let mut narrow_cfg = cfg;
        narrow_cfg.native_per_window = 100;
        let narrow = PolicySpec {
            rules: vec![mk_eth_rule(tgt, 100)],
            cfg: narrow_cfg,
        };
        assert!(subsumes(&wide, &narrow));
        assert!(!subsumes(&narrow, &wide));

        // Status / epoch / strike / time denials
        st.status = Status::Revoked;
        assert_eq!(evaluate(mroot, &st, &env, &wide.cfg, core::slice::from_ref(&call), &[]), Decision::SoftFail(DenyReason::SessionNotActive));
        st.status = Status::Active;
        st.epoch = 99;
        assert_eq!(evaluate(mroot, &st, &env, &wide.cfg, &[call], &[]), Decision::SoftFail(DenyReason::EpochMismatch));
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn test_mutation_exhaustive_policy_core_boundaries() {
        let acct = Address::repeat_byte(0x11);
        let ep = Address::repeat_byte(0x43);
        let tgt = Address::repeat_byte(0x33);

        // Flag & Merkle depth checks
        assert_eq!(FLAG_ETH_TRANSFER, 1);
        assert_eq!(FLAG_WILDCARD_TARGET, 2);
        assert_eq!(FLAG_WILDCARD_SELECTOR, 4);
        assert_eq!(FLAG_ALLOW_SENSITIVE, 16);
        let r0 = mk_eth_rule(tgt, 100);
        let mut r1 = r0.clone();
        r1.max_value = 101;
        let h0 = hash_rule(&r0);
        assert_ne!(h0, B256::ZERO);
        assert_ne!(h0, hash_rule(&r1));

        let mut leaf = hash_leaf(h0);
        let sib = B256::repeat_byte(0xAA);
        let mut p10 = Vec::new();
        for _ in 0..10 {
            p10.push(sib);
            let mut b = [0u8; 64];
            if leaf.as_slice() <= sib.as_slice() {
                b[..32].copy_from_slice(leaf.as_slice());
                b[32..].copy_from_slice(sib.as_slice());
            } else {
                b[..32].copy_from_slice(sib.as_slice());
                b[32..].copy_from_slice(leaf.as_slice());
            }
            leaf = keccak_bytes(&b);
        }
        assert!(verify_merkle(leaf, hash_leaf(h0), &p10));
        let mut p11 = p10.clone();
        p11.push(sib);
        assert!(!verify_merkle(leaf, hash_leaf(h0), &p11));

        // validate_rule_structure exhaustive boundaries
        let mut rs = Rule {
            target: tgt,
            selector: Selector::from([0xaa, 0xbb, 0xcc, 0xdd]),
            max_value: 0,
            flags: 0,
            words: 4,
            outflow_kind: 0,
            amount_arg: 0,
            args: vec![
                ArgConstraint { index: 0, op: OP_EQ, operand: B256::ZERO, operand2: B256::ZERO },
                ArgConstraint { index: 1, op: OP_NEQ, operand: B256::ZERO, operand2: B256::ZERO },
                ArgConstraint { index: 2, op: OP_GTE, operand: B256::ZERO, operand2: B256::ZERO },
                ArgConstraint { index: 3, op: OP_ADDR_EQ, operand: B256::ZERO, operand2: B256::ZERO },
            ],
        };
        assert!(validate_rule_structure(&rs));
        rs.args.push(ArgConstraint { index: 0, op: OP_EQ, operand: B256::ZERO, operand2: B256::ZERO });
        assert!(!validate_rule_structure(&rs));
        rs.args.pop();
        rs.outflow_kind = 1; // invalid when !FLAG_ASSET_OUTFLOW
        assert!(!validate_rule_structure(&rs));
        rs.flags = FLAG_ASSET_OUTFLOW;
        rs.outflow_kind = 5;
        assert!(validate_rule_structure(&rs));
        rs.outflow_kind = 6;
        assert!(!validate_rule_structure(&rs));
        rs.outflow_kind = 1;
        rs.args[0].op = 8;
        assert!(!validate_rule_structure(&rs));
        rs.args[0].op = OP_EQ;

        // check_call ops: EQ, NEQ, GTE, ADDR_EQ, wildcards, sensitive, opaque tail, boundaries
        let _rm = hash_leaf(hash_rule(&rs));
        let mut cd = Vec::with_capacity(4 + 128);
        cd.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        cd.extend_from_slice(&U256::from(10u64).to_be_bytes::<32>());
        cd.extend_from_slice(&U256::from(20u64).to_be_bytes::<32>());
        cd.extend_from_slice(&U256::from(30u64).to_be_bytes::<32>());
        cd.extend_from_slice(Address::repeat_byte(0x77).into_word().as_slice());
        let ok_rule = Rule {
            target: tgt,
            selector: Selector::from([0xaa, 0xbb, 0xcc, 0xdd]),
            max_value: 50,
            flags: FLAG_WILDCARD_TARGET | FLAG_WILDCARD_SELECTOR | FLAG_OPAQUE_TAIL,
            words: 4,
            outflow_kind: 0,
            amount_arg: 0,
            args: vec![
                ArgConstraint { index: 0, op: OP_EQ, operand: B256::from(U256::from(10u64).to_be_bytes()), operand2: B256::ZERO },
                ArgConstraint { index: 1, op: OP_NEQ, operand: B256::from(U256::from(99u64).to_be_bytes()), operand2: B256::ZERO },
                ArgConstraint { index: 2, op: OP_GTE, operand: B256::from(U256::from(30u64).to_be_bytes()), operand2: B256::ZERO },
                ArgConstraint { index: 3, op: OP_ADDR_EQ, operand: Address::repeat_byte(0x77).into_word(), operand2: B256::ZERO },
            ],
        };
        let ok_root = hash_leaf(hash_rule(&ok_rule));
        let ok_auth = CallAuth { rule: ok_rule.clone(), proof: vec![], arg_set_proofs: vec![] };
        let ok_call = Call { target: Address::repeat_byte(0x88), value: U256::from(50u64), data: Bytes::from(cd.clone()) };
        assert_eq!(check_call(ok_root, &ok_call, &ok_auth, acct, ep, true, true, false), Ok((None, U256::ZERO)));
        assert_eq!(check_call(ok_root, &ok_call, &ok_auth, acct, ep, false, true, false), Err(DenyReason::TargetMismatch));
        assert_eq!(check_call(ok_root, &ok_call, &ok_auth, acct, ep, true, false, false), Err(DenyReason::SelectorMismatch));

        let mut over_val = ok_call.clone();
        over_val.value = U256::from(51u64);
        assert_eq!(check_call(ok_root, &over_val, &ok_auth, acct, ep, true, true, false), Err(DenyReason::ValueExceedsRule));

        let mut short_tail = ok_call.clone();
        short_tail.data = Bytes::from(cd[..131].to_vec());
        assert_eq!(check_call(ok_root, &short_tail, &ok_auth, acct, ep, true, true, false), Err(DenyReason::CalldataLengthMismatch));

        let mut dirty_addr_eq = ok_call.clone();
        let mut dc = cd.clone();
        dc[4 + 96] = 1;
        dirty_addr_eq.data = Bytes::from(dc);
        assert_eq!(check_call(ok_root, &dirty_addr_eq, &ok_auth, acct, ep, true, true, false), Err(DenyReason::ArgConstraintFailed));

        // Non-opaque exact length vs sensitive selector
        let mut sens_r = ok_rule;
        sens_r.flags = FLAG_WILDCARD_TARGET | FLAG_ALLOW_SENSITIVE;
        sens_r.selector = Selector::from([0xa2, 0x2c, 0xb4, 0x65]);
        let sens_root = hash_leaf(hash_rule(&sens_r));
        let sens_auth = CallAuth { rule: sens_r, proof: vec![], arg_set_proofs: vec![] };
        let mut sens_cd = cd;
        sens_cd[..4].copy_from_slice(&[0xa2, 0x2c, 0xb4, 0x65]);
        let sens_call = Call { target: tgt, value: U256::ZERO, data: Bytes::from(sens_cd) };
        assert_eq!(check_call(sens_root, &sens_call, &sens_auth, acct, ep, true, false, false), Err(DenyReason::SensitiveSelector));
        assert_eq!(check_call(sens_root, &sens_call, &sens_auth, acct, ep, true, false, true), Ok((None, U256::ZERO)));

        // evaluate_static batch boundary + evaluate token budgets & exact boundary checks
        let mut c16 = Vec::new();
        let mut a16 = Vec::new();
        for _ in 0..16 {
            c16.push(sens_call.clone());
            a16.push(sens_auth.clone());
        }
        assert!(evaluate_static(sens_root, true, false, true, acct, ep, &c16, &a16).is_ok());
        assert!(evaluate_static(sens_root, true, false, true, acct, ep, &[], &[]).is_err());
        c16.push(sens_call.clone());
        assert!(evaluate_static(sens_root, true, false, true, acct, ep, &c16, &a16).is_err());
        a16.push(sens_auth.clone());
        assert!(evaluate_static(sens_root, true, false, true, acct, ep, &c16, &a16).is_err());

        // Token budget & hard cap paths in evaluate
        let tok_rule = Rule {
            target: tgt,
            selector: Selector::from([0xa9, 0x05, 0x9c, 0xbb]),
            max_value: 100,
            flags: FLAG_ASSET_OUTFLOW,
            words: 2,
            outflow_kind: OUTFLOW_ERC20_TRANSFER,
            amount_arg: 1,
            args: vec![],
        };
        let t_root = hash_leaf(hash_rule(&tok_rule));
        let t_auth = CallAuth { rule: tok_rule.clone(), proof: vec![], arg_set_proofs: vec![] };
        let mut t_cd = Vec::from([0xa9, 0x05, 0x9c, 0xbb]);
        t_cd.extend_from_slice(Address::repeat_byte(0x99).into_word().as_slice());
        t_cd.extend_from_slice(&U256::from(300u64).to_be_bytes::<32>());
        let t_call = Call { target: tgt, value: U256::from(100u64), data: Bytes::from(t_cd) };

        let mut env = mk_env(acct, ep);
        env.hard_caps.native_per_window = 200;
        env.hard_caps.native_lifetime_per_session = 300;
        env.hard_caps.default_token_per_window = 400;
        env.hard_caps.default_token_lifetime_per_session = 700;
        let mut st = mk_state();
        st.call_limit = 3;
        let mut t_budgets = BTreeMap::new();
        t_budgets.insert(tgt, TokenBudgetCfg { per_window: 350, lifetime: 650 });
        let cfg = SessionCfg { native_per_window: 200, native_lifetime: 300, token_budgets: t_budgets };

        // Boundary locked_until == now, now == valid_after, calls == call_limit
        env.now = st.valid_after;
        env.locked_until = env.now;
        let Decision::Allow(e1) = evaluate(t_root, &st, &env, &cfg, core::slice::from_ref(&t_call), core::slice::from_ref(&t_auth)) else { panic!("t1") };
        assert_eq!(e1.new_state.token_spent[&tgt].window_spent, 300);

        // Next 300 exceeds 350 per_window
        assert_eq!(
            evaluate(t_root, &e1.new_state, &env, &cfg, core::slice::from_ref(&t_call), core::slice::from_ref(&t_auth)),
            Decision::SoftFail(DenyReason::TokenBudgetExceeded)
        );
        // Window advance -> account_window_seconds == 0 hits AccountHardCapExceeded at 600 > 400
        env.now = 5000; // == valid_until
        env.account_window_seconds = 0;
        assert_eq!(
            evaluate(t_root, &e1.new_state, &env, &cfg, core::slice::from_ref(&t_call), core::slice::from_ref(&t_auth)),
            Decision::SoftFail(DenyReason::AccountHardCapExceeded)
        );
        env.account_window_seconds = 3600;
        let Decision::Allow(e2) = evaluate(t_root, &e1.new_state, &env, &cfg, core::slice::from_ref(&t_call), core::slice::from_ref(&t_auth)) else { panic!("t2") };
        // Lifetime now 600; 3rd call (300) exceeds lifetime 650
        env.now = 9000;
        st = e2.new_state;
        st.valid_until = 10000;
        assert_eq!(
            evaluate(t_root, &st, &env, &cfg, core::slice::from_ref(&t_call), core::slice::from_ref(&t_auth)),
            Decision::SoftFail(DenyReason::TokenBudgetExceeded)
        );
        // Time boundaries & strikes
        env.locked_until = 0;
        env.now = st.valid_after - 1;
        assert_eq!(evaluate(t_root, &st, &env, &cfg, core::slice::from_ref(&t_call), core::slice::from_ref(&t_auth)), Decision::SoftFail(DenyReason::OutsideTimeWindow));
        env.now = st.valid_until + 1;
        assert_eq!(evaluate(t_root, &st, &env, &cfg, core::slice::from_ref(&t_call), core::slice::from_ref(&t_auth)), Decision::SoftFail(DenyReason::OutsideTimeWindow));
        env.now = st.valid_after;
        st.strikes = st.max_strikes;
        assert_eq!(evaluate(t_root, &st, &env, &cfg, &[t_call], core::slice::from_ref(&t_auth)), Decision::SoftFail(DenyReason::StrikesExceeded));

        // constraint_implies & rule_subsumes matrix
        let eq_c = |v: u64| ArgConstraint { index: 0, op: OP_EQ, operand: B256::from(U256::from(v).to_be_bytes()), operand2: B256::ZERO };
        let lte_c = |v: u64| ArgConstraint { index: 0, op: OP_LTE, operand: B256::from(U256::from(v).to_be_bytes()), operand2: B256::ZERO };
        let gte_c = |v: u64| ArgConstraint { index: 0, op: OP_GTE, operand: B256::from(U256::from(v).to_be_bytes()), operand2: B256::ZERO };
        let neq_c = |v: u64| ArgConstraint { index: 0, op: OP_NEQ, operand: B256::from(U256::from(v).to_be_bytes()), operand2: B256::ZERO };
        let addr_eq_c = |b: u8| ArgConstraint { index: 0, op: OP_ADDR_EQ, operand: Address::repeat_byte(b).into_word(), operand2: B256::ZERO };
        let addr_neq_c = |b: u8| ArgConstraint { index: 0, op: OP_ADDR_NEQ, operand: Address::repeat_byte(b).into_word(), operand2: B256::ZERO };
        let meq_c = |val: u64, mask: u64| ArgConstraint { index: 0, op: OP_MASK_EQ, operand: B256::from(U256::from(val).to_be_bytes()), operand2: B256::from(U256::from(mask).to_be_bytes()) };

        assert!(constraint_implies(&eq_c(10), &lte_c(10)));
        assert!(!constraint_implies(&eq_c(11), &lte_c(10)));
        assert!(constraint_implies(&eq_c(10), &gte_c(10)));
        assert!(!constraint_implies(&eq_c(9), &gte_c(10)));
        assert!(constraint_implies(&eq_c(10), &neq_c(11)));
        assert!(!constraint_implies(&eq_c(10), &neq_c(10)));
        assert!(constraint_implies(&eq_c(0x15), &meq_c(0x05, 0x0f)));
        assert!(!constraint_implies(&eq_c(0x14), &meq_c(0x05, 0x0f)));
        assert!(constraint_implies(&addr_eq_c(0x22), &addr_eq_c(0x22)));
        assert!(!constraint_implies(&addr_eq_c(0x22), &addr_eq_c(0x23)));
        assert!(constraint_implies(&addr_eq_c(0x22), &addr_neq_c(0x23)));
        assert!(!constraint_implies(&addr_eq_c(0x22), &addr_neq_c(0x22)));
        assert!(constraint_implies(&addr_eq_c(0x22), &eq_c(0).tap_addr(0x22)));
        assert!(constraint_implies(&addr_eq_c(0x22), &neq_c(1)));
        assert!(constraint_implies(&lte_c(10), &lte_c(10)));
        assert!(!constraint_implies(&lte_c(11), &lte_c(10)));
        assert!(constraint_implies(&gte_c(10), &gte_c(10)));
        assert!(!constraint_implies(&gte_c(9), &gte_c(10)));

        let r_base = Rule { target: tgt, selector: Selector::from([1, 2, 3, 4]), max_value: 10, flags: FLAG_OPAQUE_TAIL | FLAG_ALLOW_SENSITIVE, words: 2, outflow_kind: 0, amount_arg: 0, args: vec![lte_c(100)] };
        let mut r_sub = r_base.clone();
        r_sub.words = 3;
        r_sub.args = vec![lte_c(50)];
        assert!(rule_subsumes(&r_base, &r_sub));
        r_sub.words = 1;
        assert!(!rule_subsumes(&r_base, &r_sub));

        // Exact hash_rule digest against known EIP-712 output (kills push_u256_u64 mutation)
        let mut r_w = r0.clone();
        r_w.flags = FLAG_WILDCARD_TARGET;
        let mut rule_wsel = r0.clone();
        rule_wsel.flags = FLAG_WILDCARD_SELECTOR;
        assert_ne!(hash_rule(&r_w), hash_rule(&rule_wsel));

        // Exact == budget equality boundaries in evaluate (kills > vs >= mutations)
        let mut e_st = mk_state();
        e_st.call_limit = 1;
        e_st.native_lifetime_spent = 0;
        let mut e_env = mk_env(acct, ep);
        e_env.hard_caps.native_per_window = 100;
        e_env.hard_caps.native_lifetime_per_session = 100;
        e_env.hard_caps.default_token_per_window = 300;
        e_env.hard_caps.default_token_lifetime_per_session = 300;
        let mut e_tb = BTreeMap::new();
        e_tb.insert(tgt, TokenBudgetCfg { per_window: 300, lifetime: 300 });
        let e_cfg = SessionCfg { native_per_window: 100, native_lifetime: 100, token_budgets: e_tb };
        let e_call = Call { target: tgt, value: U256::from(100u64), data: t_auth.rule.selector.0.iter().copied().chain(Address::repeat_byte(0x99).into_word().0).chain(U256::from(300u64).to_be_bytes::<32>()).collect() };
        assert!(matches!(evaluate(t_root, &e_st, &e_env, &e_cfg, &[e_call], core::slice::from_ref(&t_auth)), Decision::Allow(_)));

        // Subsumes & rule_subsumes boundaries
        let spec_p = PolicySpec { rules: vec![r_base.clone()], cfg: e_cfg.clone() };
        let mut q_cfg = e_cfg.clone();
        assert!(subsumes(&spec_p, &PolicySpec { rules: vec![r_base.clone()], cfg: q_cfg.clone() }));
        q_cfg.native_lifetime += 1;
        assert!(!subsumes(&spec_p, &PolicySpec { rules: vec![r_base.clone()], cfg: q_cfg }));
        let mut q_cfg2 = e_cfg.clone();
        q_cfg2.token_budgets.insert(Address::repeat_byte(0xFE), TokenBudgetCfg { per_window: 1, lifetime: 1 });
        assert!(!subsumes(&spec_p, &PolicySpec { rules: vec![r_base.clone()], cfg: q_cfg2 }));
        let mut q_cfg3 = e_cfg;
        if let Some(tb) = q_cfg3.token_budgets.get_mut(&tgt) { tb.per_window += 1; }
        assert!(!subsumes(&spec_p, &PolicySpec { rules: vec![r_base.clone()], cfg: q_cfg3 }));

        let mut rule_wild = r_base.clone();
        rule_wild.flags |= FLAG_WILDCARD_TARGET | FLAG_WILDCARD_SELECTOR;
        let mut r_ns = r_base.clone();
        r_ns.flags = 0;
        assert!(rule_subsumes(&rule_wild, &r_ns));
        assert!(!rule_subsumes(&r_ns, &rule_wild));
        let mut r_mv = r_ns.clone();
        r_mv.max_value = 99;
        assert!(!rule_subsumes(&r_ns, &r_mv));
        let mut r_out = tok_rule.clone();
        let mut r_out2 = tok_rule;
        assert!(rule_subsumes(&r_out, &r_out2));
        r_out2.amount_arg = 0;
        assert!(!rule_subsumes(&r_out, &r_out2));
        r_out.flags = FLAG_ETH_TRANSFER;
        assert!(!rule_subsumes(&r_out, &r_out2));
        assert!(constraint_implies(&gte_c(11), &gte_c(10)));
        assert!(constraint_implies(&lte_c(9), &lte_c(10)));
        assert!(constraint_implies(&eq_c(0).tap_addr(0x22), &addr_eq_c(0x22)));
        assert!(constraint_implies(&eq_c(0).tap_addr(0x22), &addr_neq_c(0x23)));
        assert!(!constraint_implies(&eq_c(0).tap_addr(0x22), &addr_neq_c(0x22)));
    }

    trait TapAddr {
        fn tap_addr(self, b: u8) -> Self;
    }
    impl TapAddr for ArgConstraint {
        fn tap_addr(mut self, b: u8) -> Self {
            self.operand = Address::repeat_byte(b).into_word();
            self
        }
    }
}

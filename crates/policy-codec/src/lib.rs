#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, Bytes, FixedBytes, U256, keccak256};
use alloy_sol_types::{SolValue, sol};
use policy_core::{
    ArgConstraint, FLAG_ALLOW_SENSITIVE, FLAG_ASSET_OUTFLOW, FLAG_ETH_TRANSFER, FLAG_OPAQUE_TAIL,
    FLAG_WILDCARD_SELECTOR, FLAG_WILDCARD_TARGET, MAX_RULES_PER_POLICY, OP_ADDR_EQ, OP_ADDR_NEQ,
    OP_EQ, OP_GTE, OP_IN_SET, OP_LTE, OP_MASK_EQ, OP_NEQ, OUTFLOW_ERC20_APPROVE,
    OUTFLOW_ERC20_TRANSFER, OUTFLOW_ERC20_TRANSFERFROM_SELF, OUTFLOW_ERC721_TRANSFER_SELF,
    OUTFLOW_ERC1155_TRANSFER_SELF, OUTFLOW_NONE, POLICY_VERSION, Rule, Selector,
    hash_leaf, hash_rule, validate_rule_structure,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

sol! {
    struct SolArgConstraint {
        uint8 index;
        uint8 op;
        bytes32 operand;
        bytes32 operand2;
    }

    struct SolRule {
        address target;
        bytes4 selector;
        uint128 maxValue;
        uint16 flags;
        uint8 words;
        uint8 outflowKind;
        uint8 amountArg;
        SolArgConstraint[] args;
    }
}

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid policy: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledPolicy {
    pub name: String,
    pub version: u8,
    pub merkle_root: B256,
    pub policy_root: B256,
    pub rules: Vec<Rule>,
    pub rule_hashes: Vec<B256>,
    pub leaves: Vec<B256>,
    pub proofs: Vec<Vec<B256>>,
    pub set_trees: BTreeMap<String, Vec<B256>>,
    pub budget: Option<CompiledBudget>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledBudget {
    pub window_seconds: u32,
    pub native_per_window: u128,
    pub native_lifetime: u128,
    pub token_budgets: Vec<CompiledTokenBudget>,
    pub watched: Vec<Address>,
    pub call_limit: u32,
    pub valid_for_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledTokenBudget {
    pub address: Address,
    pub per_window: u128,
    pub lifetime: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardCapConfig {
    pub native_per_window: u128,
    pub native_lifetime: u128,
    pub default_token_per_window: u128,
    pub default_token_lifetime: u128,
    pub allow_wildcard_target: bool,
    pub allow_wildcard_selector: bool,
    pub allow_sensitive: bool,
    pub max_session_lifetime: u64,
}

#[derive(Debug, Deserialize)]
struct TomlPolicyDoc {
    policy: TomlMeta,
    #[serde(default)]
    rule: Vec<TomlRule>,
    budget: Option<TomlBudget>,
}

#[derive(Debug, Deserialize)]
struct TomlMeta {
    name: String,
    version: u8,
}

#[derive(Debug, Deserialize)]
struct TomlRule {
    target: Option<String>,
    selector: Option<String>,
    value_max: Option<TomlNumOrStr>,
    eth_transfer: Option<bool>,
    wildcard_target: Option<bool>,
    wildcard_selector: Option<bool>,
    allow_sensitive: Option<bool>,
    opaque_tail: Option<bool>,
    words: Option<u8>,
    #[serde(default)]
    args: Vec<TomlArg>,
    outflow: Option<TomlOutflow>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum TomlNumOrStr {
    Num(u128),
    Str(String),
}

#[derive(Debug, Deserialize)]
struct TomlArg {
    index: u8,
    op: String,
    value: Option<String>,
    mask: Option<String>,
    set: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct TomlOutflow {
    kind: String,
    amount_arg: u8,
}

#[derive(Debug, Deserialize)]
struct TomlBudget {
    window_seconds: u32,
    native_per_window: Option<String>,
    native_lifetime: Option<String>,
    #[serde(default)]
    token: Vec<TomlTokenBudget>,
    #[serde(default)]
    watched: Vec<String>,
    call_limit: u32,
    valid_for: String,
}

#[derive(Debug, Deserialize)]
struct TomlTokenBudget {
    address: String,
    per_window: String,
    lifetime: String,
}

/// Compiles a TOML policy document into canonical rules, Merkle tree, and encoded policy blob.
///
/// # Errors
/// Returns `CodecError` on invalid TOML syntax, unsupported version, duplicate rules, or policy/hard-cap violations.
#[allow(clippy::too_many_lines)]
pub fn compile_toml(
    src: &str,
    account: Address,
    hard_caps: Option<&HardCapConfig>,
) -> Result<CompiledPolicy, CodecError> {
    let doc: TomlPolicyDoc = toml::from_str(src)?;
    if doc.policy.version != POLICY_VERSION {
        return Err(CodecError::Invalid(format!(
            "unsupported policy version {}",
            doc.policy.version
        )));
    }
    if doc.rule.is_empty() || doc.rule.len() > MAX_RULES_PER_POLICY {
        return Err(CodecError::Invalid("rule count must be in 1..=1024".into()));
    }

    let mut rules = Vec::with_capacity(doc.rule.len());
    let mut set_trees = BTreeMap::new();

    for r in doc.rule {
        let mut flags: u16 = 0;
        let eth_transfer = r.eth_transfer.unwrap_or(false);
        let wt = r.wildcard_target.unwrap_or(false);
        let ws = r.wildcard_selector.unwrap_or(false);
        let sens = r.allow_sensitive.unwrap_or(false);
        let opaque = r.opaque_tail.unwrap_or(false);

        if eth_transfer {
            flags |= FLAG_ETH_TRANSFER;
        }
        if wt {
            flags |= FLAG_WILDCARD_TARGET;
        }
        if ws {
            flags |= FLAG_WILDCARD_SELECTOR;
        }
        if sens {
            flags |= FLAG_ALLOW_SENSITIVE;
        }
        if opaque {
            flags |= FLAG_OPAQUE_TAIL;
        }

        if let Some(hc) = hard_caps {
            if wt && !hc.allow_wildcard_target {
                return Err(CodecError::Invalid("wildcard_target violates hard cap".into()));
            }
            if ws && !hc.allow_wildcard_selector {
                return Err(CodecError::Invalid("wildcard_selector violates hard cap".into()));
            }
            if sens && !hc.allow_sensitive {
                return Err(CodecError::Invalid("allow_sensitive violates hard cap".into()));
            }
        }

        let target = if wt {
            Address::ZERO
        } else {
            let t = r
                .target
                .as_deref()
                .ok_or_else(|| CodecError::Invalid("rule missing target".into()))?;
            parse_address(t, account)?
        };

        let (selector, inferred_param_types) = if eth_transfer || ws {
            (Selector::ZERO, Vec::new())
        } else {
            let s = r
                .selector
                .as_deref()
                .ok_or_else(|| CodecError::Invalid("rule missing selector".into()))?;
            parse_selector_and_types(s)?
        };

        let words = if eth_transfer {
            0
        } else if let Some(w) = r.words {
            w
        } else if !inferred_param_types.is_empty() {
            u8::try_from(inferred_param_types.len())
                .map_err(|_| CodecError::Invalid("too many params".into()))?
        } else {
            return Err(CodecError::Invalid(
                "words must be specified when selector is raw hex or wildcard".into(),
            ));
        };

        let max_value = match r.value_max {
            Some(TomlNumOrStr::Num(v)) => v,
            Some(TomlNumOrStr::Str(ref s)) => parse_u128(s)?,
            None => 0,
        };

        let (outflow_kind, amount_arg) = if let Some(of) = r.outflow {
            flags |= FLAG_ASSET_OUTFLOW;
            let k = match of.kind.as_str() {
                "erc20_transfer" => OUTFLOW_ERC20_TRANSFER,
                "erc20_approve" => OUTFLOW_ERC20_APPROVE,
                "erc20_transferfrom_self" => OUTFLOW_ERC20_TRANSFERFROM_SELF,
                "erc721_transfer_self" => OUTFLOW_ERC721_TRANSFER_SELF,
                "erc1155_transfer_self" => OUTFLOW_ERC1155_TRANSFER_SELF,
                other => return Err(CodecError::Invalid(format!("unknown outflow kind {other}"))),
            };
            (k, of.amount_arg)
        } else {
            (OUTFLOW_NONE, 0)
        };

        let mut args = Vec::with_capacity(r.args.len());
        for a in r.args {
            let param_ty = inferred_param_types
                .get(usize::from(a.index))
                .map(String::as_str);
            let is_narrow = param_ty.is_some_and(is_narrow_solidity_type);
            let op = match a.op.as_str() {
                "eq" => OP_EQ,
                "neq" => {
                    if is_narrow {
                        return Err(CodecError::Invalid(
                            "plain neq is forbidden on address/narrow types; use addr_neq (T-39)".into(),
                        ));
                    }
                    OP_NEQ
                }
                "lte" => OP_LTE,
                "gte" => OP_GTE,
                "in_set" => OP_IN_SET,
                "mask_eq" => OP_MASK_EQ,
                "addr_neq" => OP_ADDR_NEQ,
                "addr_eq" => OP_ADDR_EQ,
                other => return Err(CodecError::Invalid(format!("unknown arg op {other}"))),
            };

            let (operand, operand2) = if op == OP_IN_SET {
                let members = a
                    .set
                    .as_ref()
                    .ok_or_else(|| CodecError::Invalid("in_set requires set array".into()))?;
                if members.is_empty() || members.len() > 256 {
                    return Err(CodecError::Invalid(
                        "in_set members must be 1..=256".into(),
                    ));
                }
                let mut words_vec = Vec::with_capacity(members.len());
                for m in members {
                    words_vec.push(parse_word(m, account)?);
                }
                let (root, _) = build_word_set(&words_vec)?;
                set_trees.insert(format!("{root:#x}"), words_vec);
                (root, B256::ZERO)
            } else {
                let val_str = a
                    .value
                    .as_deref()
                    .ok_or_else(|| CodecError::Invalid("arg constraint missing value".into()))?;
                let operand = parse_word(val_str, account)?;
                let operand2 = if op == OP_MASK_EQ {
                    let mask_str = a
                        .mask
                        .as_deref()
                        .ok_or_else(|| CodecError::Invalid("mask_eq requires mask".into()))?;
                    parse_word(mask_str, account)?
                } else {
                    B256::ZERO
                };
                (operand, operand2)
            };

            args.push(ArgConstraint {
                index: a.index,
                op,
                operand,
                operand2,
            });
        }

        let rule = Rule {
            target,
            selector,
            max_value,
            flags,
            words,
            outflow_kind,
            amount_arg,
            args,
        };
        if !validate_rule_structure(&rule) {
            return Err(CodecError::Invalid("rule failed canonical structural check".into()));
        }
        rules.push(rule);
    }

    let built = compile_rules(&rules, doc.policy.version)?;

    let budget = if let Some(b) = doc.budget {
        let native_per_window = b
            .native_per_window
            .as_deref()
            .map(parse_u128)
            .transpose()?
            .unwrap_or(0);
        let native_lifetime = b
            .native_lifetime
            .as_deref()
            .map(parse_u128)
            .transpose()?
            .unwrap_or(native_per_window);
        let valid_for_seconds = parse_duration(&b.valid_for)?;
        let mut token_budgets = Vec::with_capacity(b.token.len());
        for tb in b.token {
            token_budgets.push(CompiledTokenBudget {
                address: parse_address(&tb.address, account)?,
                per_window: parse_u128(&tb.per_window)?,
                lifetime: parse_u128(&tb.lifetime)?,
            });
        }
        let mut watched = Vec::with_capacity(b.watched.len());
        for w in b.watched {
            watched.push(parse_address(&w, account)?);
        }
        if let Some(hc) = hard_caps {
            if native_per_window > hc.native_per_window || native_lifetime > hc.native_lifetime {
                return Err(CodecError::Invalid("native budget exceeds hard cap".into()));
            }
            if valid_for_seconds > hc.max_session_lifetime {
                return Err(CodecError::Invalid("valid_for exceeds max_session_lifetime".into()));
            }
            for tb in &token_budgets {
                if tb.per_window > hc.default_token_per_window
                    || tb.lifetime > hc.default_token_lifetime
                {
                    return Err(CodecError::Invalid("token budget exceeds hard cap".into()));
                }
            }
        }
        Some(CompiledBudget {
            window_seconds: b.window_seconds,
            native_per_window,
            native_lifetime,
            token_budgets,
            watched,
            call_limit: b.call_limit,
            valid_for_seconds,
        })
    } else {
        None
    };

    Ok(CompiledPolicy {
        name: doc.policy.name,
        version: doc.policy.version,
        merkle_root: built.merkle_root,
        policy_root: built.policy_root,
        rules,
        rule_hashes: built.rule_hashes,
        leaves: built.leaves,
        proofs: built.proofs,
        set_trees,
        budget,
    })
}

pub struct BuiltMerkle {
    pub merkle_root: B256,
    pub policy_root: B256,
    pub rule_hashes: Vec<B256>,
    pub leaves: Vec<B256>,
    pub proofs: Vec<Vec<B256>>,
}

/// Builds a sorted-pair Merkle tree and policy root from validated rules.
///
/// # Errors
/// Returns `CodecError` if the rule count is out of bounds, a rule is invalid, or duplicates exist.
pub fn compile_rules(rules: &[Rule], version: u8) -> Result<BuiltMerkle, CodecError> {
    if rules.is_empty() || rules.len() > MAX_RULES_PER_POLICY {
        return Err(CodecError::Invalid("rule count out of range".into()));
    }
    let mut rule_hashes = Vec::with_capacity(rules.len());
    let mut leaves = Vec::with_capacity(rules.len());
    let mut sorted: Vec<(B256, usize)> = Vec::with_capacity(rules.len());

    for (i, r) in rules.iter().enumerate() {
        if !validate_rule_structure(r) {
            return Err(CodecError::Invalid(format!("rule {i} invalid structure")));
        }
        let rh = hash_rule(r);
        let lf = hash_leaf(rh);
        rule_hashes.push(rh);
        leaves.push(lf);
        sorted.push((lf, i));
    }

    sorted.sort_by_key(|a| a.0);
    for w in sorted.windows(2) {
        if let [a, b] = w
            && a.0 == b.0
        {
            return Err(CodecError::Invalid("duplicate rule in policy".into()));
        }
    }

    let (merkle_root, proofs) = build_sorted_merkle(&sorted)?;
    let policy_root = compute_policy_root(merkle_root, rules.len(), version);

    Ok(BuiltMerkle {
        merkle_root,
        policy_root,
        rule_hashes,
        leaves,
        proofs,
    })
}

#[must_use]
pub fn compute_policy_root(merkle_root: B256, rule_count: usize, version: u8) -> B256 {
    let domain = keccak256(b"AegisPolicy(bytes32 merkleRoot,uint256 ruleCount,uint8 policyVersion)");
    let mut enc = Vec::with_capacity(128);
    enc.extend_from_slice(domain.as_slice());
    enc.extend_from_slice(merkle_root.as_slice());
    enc.extend_from_slice(&U256::from(rule_count).to_be_bytes::<32>());
    enc.extend_from_slice(&U256::from(version).to_be_bytes::<32>());
    keccak256(&enc)
}

/// Builds a sorted-pair Merkle set over arbitrary 32-byte words.
///
/// # Errors
/// Returns `CodecError` if the set is empty, exceeds 1024 entries, or contains duplicates.
pub fn build_word_set(words: &[B256]) -> Result<(B256, BTreeMap<B256, Vec<B256>>), CodecError> {
    if words.is_empty() || words.len() > 1024 {
        return Err(CodecError::Invalid("set size out of range".into()));
    }
    let mut seen = BTreeSet::new();
    let mut sorted = Vec::with_capacity(words.len());
    for (i, w) in words.iter().enumerate() {
        let lf = keccak256(w.as_slice());
        if !seen.insert(lf) {
            return Err(CodecError::Invalid("duplicate word in set".into()));
        }
        sorted.push((lf, i));
    }
    sorted.sort_by_key(|a| a.0);
    let (root, proofs) = build_sorted_merkle(&sorted)?;
    let mut map = BTreeMap::new();
    for (i, w) in words.iter().enumerate() {
        let p = proofs
            .get(i)
            .ok_or_else(|| CodecError::Invalid("proof index out of range".into()))?;
        map.insert(*w, p.clone());
    }
    Ok((root, map))
}

fn build_sorted_merkle(sorted_leaves: &[(B256, usize)]) -> Result<(B256, Vec<Vec<B256>>), CodecError> {
    let n = sorted_leaves.len();
    let mut proofs = vec![Vec::new(); n];
    let mut level: Vec<(B256, Vec<usize>)> = sorted_leaves
        .iter()
        .map(|(lf, idx)| (*lf, vec![*idx]))
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if let (Some((lh, l_idxs)), Some((rh, r_idxs))) = (level.get(i), level.get(i + 1)) {
                let (lh, rh) = (*lh, *rh);
                for &idx in l_idxs {
                    if let Some(p) = proofs.get_mut(idx) {
                        p.push(rh);
                    }
                }
                for &idx in r_idxs {
                    if let Some(p) = proofs.get_mut(idx) {
                        p.push(lh);
                    }
                }
                let mut combined = l_idxs.clone();
                combined.extend_from_slice(r_idxs);
                next.push((hash_pair(lh, rh), combined));
                i += 2;
            } else if let Some(solo) = level.get(i) {
                next.push(solo.clone());
                i += 1;
            } else {
                break;
            }
        }
        level = next;
    }

    let root = level
        .first()
        .map(|(r, _)| *r)
        .ok_or_else(|| CodecError::Invalid("empty merkle level".into()))?;
    Ok((root, proofs))
}

fn hash_pair(a: B256, b: B256) -> B256 {
    let mut buf = [0u8; 64];
    if a <= b {
        buf[..32].copy_from_slice(a.as_slice());
        buf[32..].copy_from_slice(b.as_slice());
    } else {
        buf[..32].copy_from_slice(b.as_slice());
        buf[32..].copy_from_slice(a.as_slice());
    }
    keccak256(buf)
}

#[must_use]
pub fn encode_policy_blob(rules: &[Rule]) -> Bytes {
    let sol_rules: Vec<SolRule> = rules
        .iter()
        .map(|r| SolRule {
            target: r.target,
            selector: FixedBytes(r.selector.0),
            maxValue: r.max_value,
            flags: r.flags,
            words: r.words,
            outflowKind: r.outflow_kind,
            amountArg: r.amount_arg,
            args: r
                .args
                .iter()
                .map(|a| SolArgConstraint {
                    index: a.index,
                    op: a.op,
                    operand: a.operand,
                    operand2: a.operand2,
                })
                .collect(),
        })
        .collect();
    Bytes::from(sol_rules.abi_encode())
}

/// Decodes an ABI-encoded `Rule[]` policy blob back into Rust `Rule` values.
///
/// # Errors
/// Returns `CodecError` if ABI decoding fails.
pub fn decode_policy_blob(blob: &[u8]) -> Result<Vec<Rule>, CodecError> {
    let sol_rules = Vec::<SolRule>::abi_decode(blob)
        .map_err(|e| CodecError::Invalid(format!("policyBlob decode failed: {e}")))?;
    Ok(sol_rules
        .into_iter()
        .map(|r| Rule {
            target: r.target,
            selector: Selector::from(r.selector.0),
            max_value: r.maxValue,
            flags: r.flags,
            words: r.words,
            outflow_kind: r.outflowKind,
            amount_arg: r.amountArg,
            args: r
                .args
                .into_iter()
                .map(|a| ArgConstraint {
                    index: a.index,
                    op: a.op,
                    operand: a.operand,
                    operand2: a.operand2,
                })
                .collect(),
        })
        .collect())
}

/// Serializes a value into RFC 8785 canonical JSON (JCS).
///
/// # Errors
/// Returns `CodecError` if JSON canonicalization fails.
pub fn to_jcs_json<T: Serialize>(val: &T) -> Result<String, CodecError> {
    Ok(serde_json_canonicalizer::to_string(val)?)
}

#[must_use]
pub fn explain_policy(p: &CompiledPolicy) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "Policy: {} (v{}, {} rules)",
        p.name,
        p.version,
        p.rules.len()
    ));
    lines.push(format!("policyRoot: {:#x}", p.policy_root));
    lines.push(format!("merkleRoot: {:#x}", p.merkle_root));

    let mut targets = BTreeSet::new();
    let mut has_wt = false;
    let mut has_wild_sel = false;
    let mut has_opaque = false;
    let mut has_sens = false;
    let mut max_single_eth: u128 = 0;

    for r in &p.rules {
        if (r.flags & FLAG_WILDCARD_TARGET) != 0 {
            has_wt = true;
        } else {
            targets.insert(format!("{:#x}", r.target));
        }
        if (r.flags & FLAG_WILDCARD_SELECTOR) != 0 {
            has_wild_sel = true;
        }
        if (r.flags & FLAG_OPAQUE_TAIL) != 0 {
            has_opaque = true;
        }
        if (r.flags & FLAG_ALLOW_SENSITIVE) != 0 {
            has_sens = true;
        }
        max_single_eth = max_single_eth.max(r.max_value);
    }

    lines.push(format!(
        "Reachable destinations: {}",
        if has_wt {
            "ANY (WILDCARD_TARGET)".to_string()
        } else {
            targets.into_iter().collect::<Vec<_>>().join(", ")
        }
    ));
    lines.push(format!("Max per-call ETH value: {max_single_eth} wei"));
    if let Some(b) = &p.budget {
        lines.push(format!(
            "Budgets: native {}/window ({}s), {} lifetime; calls <= {}, valid_for {}s",
            b.native_per_window, b.window_seconds, b.native_lifetime, b.call_limit, b.valid_for_seconds
        ));
        for tb in &b.token_budgets {
            lines.push(format!(
                "  Token {:#x}: {}/window, {} lifetime",
                tb.address, tb.per_window, tb.lifetime
            ));
        }
    }
    if has_wt || has_wild_sel || has_opaque || has_sens {
        lines.push(format!(
            "Warnings: wildcard_target={has_wt}, wildcard_selector={has_wild_sel}, opaque_tail={has_opaque}, allow_sensitive={has_sens}"
        ));
    }
    lines.join("\n")
}

fn parse_address(s: &str, account: Address) -> Result<Address, CodecError> {
    if s == "@account" {
        return Ok(account);
    }
    s.parse::<Address>()
        .map_err(|_| CodecError::Invalid(format!("invalid address: {s}")))
}

fn parse_selector_and_types(s: &str) -> Result<(Selector, Vec<String>), CodecError> {
    if s.starts_with("0x") && s.len() == 10 {
        let bytes = hex::decode(&s[2..])
            .map_err(|_| CodecError::Invalid(format!("invalid selector hex: {s}")))?;
        return Ok((Selector::from_slice(&bytes), Vec::new()));
    }
    let open = s
        .find('(')
        .ok_or_else(|| CodecError::Invalid(format!("invalid signature: {s}")))?;
    let close = s
        .rfind(')')
        .ok_or_else(|| CodecError::Invalid(format!("invalid signature: {s}")))?;
    let inner = &s[open + 1..close];
    let params: Vec<String> = if inner.trim().is_empty() {
        Vec::new()
    } else {
        split_top_level_types(inner)
    };
    let sig_hash = keccak256(s.as_bytes());
    let sel_bytes = sig_hash
        .as_slice()
        .get(..4)
        .ok_or_else(|| CodecError::Invalid("selector hash slice".into()))?;
    Ok((Selector::from_slice(sel_bytes), params))
}

fn split_top_level_types(inner: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in inner.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(inner[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(inner[start..].trim().to_string());
    out
}

fn is_narrow_solidity_type(ty: &str) -> bool {
    ty == "address"
        || ty == "bool"
        || (ty.starts_with("uint") && ty != "uint256" && ty != "uint")
        || (ty.starts_with("int") && ty != "int256" && ty != "int")
        || (ty.starts_with("bytes") && ty != "bytes32" && ty != "bytes")
}

fn parse_word(s: &str, account: Address) -> Result<B256, CodecError> {
    if s == "@account" {
        return Ok(B256::left_padding_from(account.as_slice()));
    }
    if let Some(hex_part) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex_part.len() == 40 && s.parse::<Address>().is_ok() {
            let addr = s
                .parse::<Address>()
                .map_err(|_| CodecError::Invalid(s.into()))?;
            return Ok(B256::left_padding_from(addr.as_slice()));
        }
        if hex_part.len() == 64 {
            let bytes = hex::decode(hex_part)
                .map_err(|_| CodecError::Invalid(format!("bad bytes32: {s}")))?;
            return Ok(B256::from_slice(&bytes));
        }
        let val = U256::from_str_radix(hex_part, 16)
            .map_err(|_| CodecError::Invalid(format!("bad hex word: {s}")))?;
        return Ok(B256::from(val.to_be_bytes::<32>()));
    }
    let val = s
        .parse::<U256>()
        .map_err(|_| CodecError::Invalid(format!("bad decimal word: {s}")))?;
    Ok(B256::from(val.to_be_bytes::<32>()))
}

fn parse_u128(s: &str) -> Result<u128, CodecError> {
    if let Some(h) = s.strip_prefix("0x") {
        u128::from_str_radix(h, 16).map_err(|_| CodecError::Invalid(format!("bad u128: {s}")))
    } else {
        s.parse::<u128>()
            .map_err(|_| CodecError::Invalid(format!("bad u128: {s}")))
    }
}

/// Parses a duration string ending in `d`, `h`, `m`, or `s` into seconds.
///
/// # Errors
/// Returns `CodecError` if the duration syntax or numeric value is invalid.
pub fn parse_duration(s: &str) -> Result<u64, CodecError> {
    let s = s.trim();
    if let Some(v) = s.strip_suffix('d') {
        return v
            .parse::<u64>()
            .map(|n| n * 86_400)
            .map_err(|_| CodecError::Invalid(s.into()));
    }
    if let Some(v) = s.strip_suffix('h') {
        return v
            .parse::<u64>()
            .map(|n| n * 3_600)
            .map_err(|_| CodecError::Invalid(s.into()));
    }
    if let Some(v) = s.strip_suffix('m') {
        return v
            .parse::<u64>()
            .map(|n| n * 60)
            .map_err(|_| CodecError::Invalid(s.into()));
    }
    let v = s.strip_suffix('s').unwrap_or(s);
    v.parse::<u64>().map_err(|_| CodecError::Invalid(s.into()))
}

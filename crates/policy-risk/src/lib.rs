#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use alloy_primitives::{Address, U256};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskContext {
    pub known_destinations: BTreeSet<Address>,
    pub denylisted_addresses: BTreeSet<Address>,
    pub trailing_30d_median_wei: U256,
    pub recent_ops_last_minute: u32,
    pub max_ops_per_minute: u32,
    pub gas_estimate: u64,
    pub requested_gas_limit: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct TraceSignals {
    pub destinations: Vec<Address>,
    pub recipients: Vec<Address>,
    pub total_native_out: U256,
    pub has_delegatecall_below: bool,
    pub has_selfdestruct_below: bool,
    pub has_create_below: bool,
    pub unexpected_sstore_in_account: bool,
    pub unexpected_approval: bool,
    pub unknown_code_age_targets: Vec<Address>,
    pub unverified_proxy_targets: Vec<Address>,
    pub temporal_flip: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskReport {
    pub score: u8,
    pub factors: Vec<String>,
}

#[must_use]
pub fn score_risk(ctx: &RiskContext, sig: &TraceSignals) -> RiskReport {
    let mut score: u32 = 0;
    let mut factors = Vec::new();

    if sig.has_delegatecall_below || sig.has_selfdestruct_below {
        score += 80;
        factors.push("dangerous_opcode_below_account".into());
    }
    if sig.unexpected_sstore_in_account {
        score += 90;
        factors.push("unexpected_account_sstore".into());
    }
    if sig.unexpected_approval {
        score += 75;
        factors.push("unexpected_token_approval".into());
    }
    if sig.temporal_flip {
        score += 35;
        factors.push("temporal_simulation_verdict_flip".into());
    }

    for dst in &sig.destinations {
        if ctx.denylisted_addresses.contains(dst) {
            score += 100;
            factors.push(format!("denylisted_destination:{dst:#x}"));
        } else if !ctx.known_destinations.contains(dst) {
            score += 20;
            factors.push(format!("first_time_destination:{dst:#x}"));
        }
    }

    for r in &sig.recipients {
        if ctx.denylisted_addresses.contains(r) {
            score += 100;
            factors.push(format!("denylisted_recipient:{r:#x}"));
        }
    }

    if ctx.trailing_30d_median_wei > U256::ZERO
        && sig.total_native_out > ctx.trailing_30d_median_wei.saturating_mul(U256::from(5u64))
    {
        score += 25;
        factors.push("value_above_5x_30d_median".into());
    }

    if ctx.recent_ops_last_minute > ctx.max_ops_per_minute {
        score += 20;
        factors.push("rapid_op_sequence".into());
    }

    if ctx.gas_estimate > 0 && ctx.requested_gas_limit > ctx.gas_estimate.saturating_mul(3) {
        score += 15;
        factors.push("gas_anomaly_vs_estimate".into());
    }

    if !sig.unknown_code_age_targets.is_empty() {
        score += 10;
        factors.push("new_or_unknown_contract".into());
    }
    if !sig.unverified_proxy_targets.is_empty() {
        score += 25;
        factors.push("unverified_proxy_implementation".into());
    }

    RiskReport {
        score: u8::try_from(score.min(100)).unwrap_or(100),
        factors,
    }
}

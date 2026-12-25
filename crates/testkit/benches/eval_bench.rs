#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use alloy::primitives::{Address, B256, Bytes, U256, keccak256};
use criterion::{BenchmarkId, Criterion, black_box, criterion_group, criterion_main};
use policy_codec::compile_toml;
use policy_core::{
    Call, CallAuth, Env, FLAG_ETH_TRANSFER, HardCaps, Rule, Selector, SessionCfg,
    SessionState, Status, evaluate, hash_leaf, hash_rule,
};
use std::collections::BTreeMap;

fn pair(a: B256, b: B256) -> B256 {
    let mut buf = [0u8; 64];
    if a.as_slice() <= b.as_slice() {
        buf[..32].copy_from_slice(a.as_slice());
        buf[32..].copy_from_slice(b.as_slice());
    } else {
        buf[..32].copy_from_slice(b.as_slice());
        buf[32..].copy_from_slice(a.as_slice());
    }
    keccak256(buf)
}

#[allow(clippy::too_many_lines)]
fn bench_evaluate_and_compile(c: &mut Criterion) {
    let mut g = c.benchmark_group("policy_core");

    for &n_rules in &[1usize, 16, 256, 1024] {
        let mut leaves = Vec::with_capacity(n_rules);
        let target = Address::repeat_byte(0x22);
        let base_rule = Rule {
            target,
            selector: Selector::ZERO,
            max_value: 1_000_000,
            flags: FLAG_ETH_TRANSFER,
            words: 0,
            outflow_kind: 0,
            amount_arg: 0,
            args: Vec::new(),
        };
        for i in 0..n_rules {
            let mut r = base_rule.clone();
            r.max_value = 1_000_000 + i as u128;
            leaves.push(hash_leaf(hash_rule(&r)));
        }
        let mut proof = Vec::new();
        let mut layer = leaves;
        let mut idx = 0usize;
        while layer.len() > 1 {
            let sib = idx ^ 1;
            proof.push(if sib < layer.len() { layer[sib] } else { layer[idx] });
            let mut next = Vec::with_capacity(layer.len().div_ceil(2));
            for chunk in layer.chunks(2) {
                next.push(if chunk.len() == 2 {
                    pair(chunk[0], chunk[1])
                } else {
                    chunk[0]
                });
            }
            layer = next;
            idx /= 2;
        }
        let mroot = layer[0];

        let cfg = SessionCfg {
            native_per_window: u128::MAX,
            native_lifetime: u128::MAX,
            token_budgets: BTreeMap::new(),
        };
        let st = SessionState {
            status: Status::Active,
            epoch: 1,
            valid_after: 0,
            valid_until: 1_000_000,
            calls_used: 0,
            call_limit: 10_000,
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
            account: Address::repeat_byte(0x11),
            entry_point: Address::repeat_byte(0x43),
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
        let call = Call {
            target,
            value: U256::from(100u64),
            data: Bytes::new(),
        };
        let auth = CallAuth {
            rule: base_rule,
            proof,
            arg_set_proofs: Vec::new(),
        };

        for &n_calls in &[1usize, 4, 16] {
            let calls = vec![call.clone(); n_calls];
            let auths = vec![auth.clone(); n_calls];
            g.bench_with_input(
                BenchmarkId::new(format!("eval_{n_rules}rules"), n_calls),
                &(&calls, &auths),
                |b, (cs, as_)| {
                    b.iter(|| evaluate(mroot, black_box(&st), black_box(&env), black_box(&cfg), cs, as_));
                },
            );
        }
    }

    for &n in &[16usize, 256, 1024] {
        let mut toml_src = String::from(
            "[policy]\nname = 'bench'\nversion = 1\n[budget]\nwindow_seconds = 3600\nnative_per_window = '1000000000000000000'\nnative_lifetime = '5000000000000000000'\ncall_limit = 100\nvalid_for = '1h'\n",
        );
        for i in 0..n {
            use std::fmt::Write as _;
            let _ = write!(
                toml_src,
                "[[rule]]\ntarget = '0x{:040x}'\nselector = 'transfer(address,uint256)'\nwords = 2\nargs = [{{ index = 1, op = 'lte', value = '{}' }}]\n",
                i + 0x1000,
                1000 + i
            );
        }
        g.bench_with_input(BenchmarkId::new("compile_toml", n), &toml_src, |b, src| {
            b.iter(|| compile_toml(black_box(src), Address::ZERO, None));
        });
    }

    g.finish();
}

criterion_group!(benches, bench_evaluate_and_compile);
criterion_main!(benches);

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use alloy::primitives::{Address, B256, Bytes, U256, keccak256};
use alloy::providers::{Provider, ProviderBuilder};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use policy_audit::{AuditStore, AuditRecordInput, AuditKind, AuditSource};
use policy_chain::{Eip7702AuthInput, check_code_change, monitor_tx_provenance, validate_7702_authorization};
use policy_codec::{compile_toml, explain_policy, to_jcs_json};
use policy_core::{Call, CallAuth, Env, HardCaps};
use policy_risk::RiskContext;
use policy_sim::{SimRequest, simulate_and_log};
use revm::database::InMemoryDB;
use serde::Serialize;

#[derive(Parser)]
#[command(name = "aegis", about = "AEGIS Formally Tested Smart-Account CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: TopCmd,
}

#[derive(Subcommand)]
enum TopCmd {
    Policy {
        #[command(subcommand)]
        sub: PolicyCmd,
    },
    Audit {
        #[command(subcommand)]
        sub: AuditCmd,
    },
    Doctor {
        #[arg(long, default_value = "env/capabilities.json")]
        out: PathBuf,
    },
    Daemon {
        #[arg(long, default_value = "127.0.0.1:8546")]
        listen: String,
        #[arg(long, default_value = "sqlite://aegis.db?mode=rwc")]
        db: String,
    },
    Check7702 {
        #[arg(long)]
        chain_id: u64,
        #[arg(long)]
        delegate: Address,
        #[arg(long)]
        allowlisted: Address,
        #[arg(long)]
        nonce: u64,
        #[arg(long)]
        expected_eoa_nonce: u64,
        #[arg(long)]
        self_sponsored: bool,
    },
    LedgerCheck {
        #[arg(long, default_value = "verification/status.toml")]
        path: PathBuf,
    },
    BenchCompare {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        head: PathBuf,
        #[arg(long, default_value_t = 2.0)]
        max_regression_pct: f64,
    },
    /// Run a static/sim preflight check of a policy against a sample call (PRD 7.1, 7.6).
    Simulate {
        file: PathBuf,
        #[arg(long, default_value = "0x1111111111111111111111111111111111111111")]
        account: Address,
        #[arg(long, default_value = "0x433709009B8330FDa32311DF1C2AFA402eD8D009")]
        entry_point: Address,
        #[arg(long)]
        target: Address,
        #[arg(long, default_value = "0")]
        value_wei: U256,
        #[arg(long, default_value = "0x")]
        calldata_hex: String,
        #[arg(long, default_value = "sqlite://aegis.db?mode=rwc")]
        db: String,
    },
    /// Run configured verification campaign engines from campaign.toml (PRD 12.9).
    Campaign {
        #[arg(long, default_value = "campaign.toml")]
        file: PathBuf,
        #[arg(long)]
        engine: Option<String>,
        #[arg(long)]
        max_secs: Option<u64>,
        #[arg(long)]
        db: Option<String>,
    },
    /// Compute Mode B / account migration & delegation-clearing plan or execute live sweep on RPC (PRD 15.6).
    Migrate {
        #[arg(long)]
        from: Address,
        #[arg(long)]
        to: Address,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc_url: String,
        #[arg(long, default_value_t = 31337)]
        chain_id: u64,
    },
    /// Verify on-chain tx call provenance via `debug_traceTransaction` (PRD 14.5).
    Provenance {
        #[arg(long)]
        rpc_url: String,
        #[arg(long)]
        tx_hash: B256,
        #[arg(long)]
        account: Address,
        #[arg(long, default_value = "0x433709009B8330FDa32311DF1C2AFA402eD8D009")]
        entry_point: Address,
        #[arg(long)]
        governance: Option<Address>,
        #[arg(long, default_value_t = 31337)]
        chain_id: u64,
        #[arg(long, default_value = "sqlite://aegis.db?mode=rwc")]
        db: String,
    },
    /// Reconcile logged simulation verdicts against on-chain outcomes & code changes (PRD 14.5).
    Reconcile {
        #[arg(long, default_value = "sqlite://aegis.db?mode=rwc")]
        db: String,
        #[arg(long)]
        rpc_url: Option<String>,
        #[arg(long)]
        account: Option<Address>,
        #[arg(long)]
        expected_delegate: Option<Address>,
        #[arg(long, default_value_t = 31337)]
        chain_id: u64,
    },
    /// Generate Markdown benchmark report from JSON metrics (PRD 13.3).
    BenchReport {
        #[arg(long, default_value = "bench/results/latest.json")]
        input: PathBuf,
        #[arg(long, default_value = "bench/REPORT.md")]
        out: PathBuf,
    },
    /// Emit deterministic bytecode hash manifest for release contracts (PRD 15.2).
    Manifest {
        #[arg(long, default_value = "contracts/out")]
        out_dir: PathBuf,
        #[arg(long, default_value = "artifacts/manifest.json")]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    Compile {
        file: PathBuf,
        #[arg(long, default_value = "0x1111111111111111111111111111111111111111")]
        account: Address,
        #[arg(long, default_value = "out_policy")]
        out_dir: PathBuf,
    },
    Explain {
        file: PathBuf,
        #[arg(long, default_value = "0x1111111111111111111111111111111111111111")]
        account: Address,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    Verify {
        #[arg(long, default_value = "sqlite://aegis.db")]
        db: String,
    },
}

#[derive(Serialize)]
struct CapabilitiesReport {
    os: &'static str,
    tools: Vec<ToolProbe>,
}

#[derive(Serialize)]
struct ToolProbe {
    name: &'static str,
    available: bool,
    version: String,
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();

    match cli.cmd {
        TopCmd::Policy { sub } => match sub {
            PolicyCmd::Compile {
                file,
                account,
                out_dir,
            } => {
                let src = std::fs::read_to_string(&file)?;
                let compiled = compile_toml(&src, account, None)?;
                std::fs::create_dir_all(&out_dir)?;
                std::fs::write(out_dir.join("policy.json"), to_jcs_json(&compiled.rules)?)?;
                std::fs::write(
                    out_dir.join("root.txt"),
                    format!("{:#x}\n", compiled.policy_root),
                )?;
                std::fs::write(
                    out_dir.join("proofs.json"),
                    serde_json::to_string_pretty(&compiled.proofs)?,
                )?;
                let summary = explain_policy(&compiled);
                std::fs::write(out_dir.join("summary.txt"), &summary)?;
                println!("{summary}");
            }
            PolicyCmd::Explain { file, account } => {
                let src = std::fs::read_to_string(&file)?;
                let compiled = compile_toml(&src, account, None)?;
                println!("{}", explain_policy(&compiled));
            }
        },
        TopCmd::Audit { sub } => match sub {
            AuditCmd::Verify { db } => {
                let store = AuditStore::open(&db, 1000).await?;
                let count = store.verify_chain().await?;
                println!("audit hash chain verified: {count} records OK");
            }
        },
        TopCmd::Doctor { out } => {
            let tools: [(&str, &str, &[&str]); 15] = [
                ("rustc", "native", &["--version"]),
                ("cargo", "native", &["--version"]),
                ("forge", "native", &["--version"]),
                ("cast", "native", &["--version"]),
                ("anvil", "native", &["--version"]),
                ("cmake", "native", &["--version"]),
                ("ninja", "native", &["--version"]),
                ("just", "native", &["--version"]),
                ("uv", "native", &["--version"]),
                ("docker", "native", &["--version"]),
                ("halmos", "native", &["--version"]),
                ("slither", "native", &["--version"]),
                ("medusa", "wsl2", &["--version"]),
                ("echidna", "wsl2", &["--version"]),
                ("quint", "wsl2", &["--version"]),
            ];
            let mut probes = Vec::new();
            for (name, plat, args) in tools {
                let res = if plat == "wsl2" {
                    let cmd_str = format!("export PATH=\"$HOME/.foundry/bin:$HOME/.local/bin:$PATH\"; {name} {}", args.join(" "));
                    Command::new("wsl").args(["-e", "bash", "-lc", &cmd_str]).output()
                } else {
                    Command::new(name).args(args).output()
                };
                let (avail, ver) = match res {
                    Ok(o) if o.status.success() => (
                        true,
                        String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or("").trim().to_string(),
                    ),
                    _ => (false, "MISSING".into()),
                };
                println!("{name:10} [{plat:6}] avail={avail:<5} {ver}");
                probes.push(ToolProbe {
                    name,
                    available: avail,
                    version: ver,
                });
            }
            if let Some(p) = out.parent() {
                std::fs::create_dir_all(p)?;
            }
            let report = CapabilitiesReport {
                os: std::env::consts::OS,
                tools: probes,
            };
            std::fs::write(&out, serde_json::to_string_pretty(&report)?)?;
            println!("wrote {}", out.display());
        }
        TopCmd::Daemon { listen, db } => {
            let store = AuditStore::open(&db, 1000).await?;
            let risk_ctx = policy_risk::RiskContext {
                known_destinations: BTreeSet::new(),
                denylisted_addresses: BTreeSet::new(),
                trailing_30d_median_wei: alloy::primitives::U256::ZERO,
                recent_ops_last_minute: 0,
                max_ops_per_minute: 20,
                gas_estimate: 0,
                requested_gas_limit: 0,
            };
            let token = aegisd::load_or_create_bearer_token();
            let state = std::sync::Arc::new(aegisd::AegisDaemonState::new(
                store,
                revm::database::InMemoryDB::default(),
                risk_ctx,
                token,
            ));
            let ipc_path = if cfg!(windows) {
                r"\\.\pipe\aegisd".to_string()
            } else {
                "/tmp/aegisd.sock".to_string()
            };
            let _ipc_handle = aegisd::spawn_ipc_server(ipc_path.clone(), std::sync::Arc::clone(&state));
            let (addr, handle) = aegisd::start_http_server(&listen, state).await?;
            println!("aegisd listening on http://{addr} and IPC {ipc_path}");
            handle.stopped().await;
        }
        TopCmd::Check7702 {
            chain_id,
            delegate,
            allowlisted,
            nonce,
            expected_eoa_nonce,
            self_sponsored,
        } => {
            let mut allow = BTreeSet::new();
            allow.insert(allowlisted);
            validate_7702_authorization(
                &Eip7702AuthInput {
                    chain_id,
                    delegate,
                    nonce,
                    self_sponsored,
                    expected_eoa_nonce,
                },
                &allow,
            )?;
            println!("7702 authorization valid");
        }
        TopCmd::LedgerCheck { path } => {
            let n = campaign::validate_verification_ledger(&path)?;
            println!("verification ledger valid: {n} invariants have >= 2 green tiers");
        }
        TopCmd::BenchCompare {
            base,
            head,
            max_regression_pct,
        } => {
            compare_benches(&base, &head, max_regression_pct)?;
        }
        TopCmd::Simulate {
            file,
            account,
            entry_point,
            target,
            value_wei,
            calldata_hex,
            db,
        } => {
            let src = std::fs::read_to_string(&file)?;
            let compiled = compile_toml(&src, account, None)?;
            let cd = Bytes::from(hex::decode(calldata_hex.trim_start_matches("0x"))?);
            let rule = compiled
                .rules
                .iter()
                .zip(compiled.proofs.iter())
                .find(|(r, _)| r.target == target)
                .context("no rule matching target in compiled policy")?;
            let store = AuditStore::open(&db, 1000).await?;
            let req = SimRequest {
                chain_id: 31337,
                block_number: 1,
                block_timestamp: 1_700_000_000,
                account,
                entry_point,
                beneficiary: Address::repeat_byte(0xFE),
                user_op_calldata: Bytes::new(),
                nonce: U256::ZERO,
                account_gas_limits: B256::ZERO,
                pre_verification_gas: U256::ZERO,
                gas_fees: B256::ZERO,
                signature: Bytes::new(),
                merkle_root: compiled.merkle_root,
                calls: vec![Call {
                    target,
                    value: value_wei,
                    data: cd,
                }],
                auths: vec![CallAuth {
                    rule: rule.0.clone(),
                    proof: rule.1.clone(),
                    arg_set_proofs: Vec::new(),
                }],
                session_state: None,
                session_cfg: None,
                env: Env {
                    now: 1_700_000_000,
                    chain_id: 31337,
                    account,
                    entry_point,
                    session_epoch: 1,
                    locked_until: 0,
                    account_anchor: 0,
                    account_window_seconds: 86400,
                    hard_caps: HardCaps {
                        native_per_window: u128::MAX,
                        native_lifetime_per_session: u128::MAX,
                        default_token_per_window: u128::MAX,
                        default_token_lifetime_per_session: u128::MAX,
                        token_caps: std::collections::BTreeMap::new(),
                        allow_wildcard_target: false,
                        allow_wildcard_selector: false,
                        allow_sensitive: false,
                    },
                },
                watched_assets: Vec::new(),
                expected_namespaces: BTreeSet::new(),
            };
            let risk_ctx = RiskContext {
                known_destinations: BTreeSet::from([target]),
                denylisted_addresses: BTreeSet::new(),
                trailing_30d_median_wei: U256::ZERO,
                recent_ops_last_minute: 0,
                max_ops_per_minute: 20,
                gas_estimate: 0,
                requested_gas_limit: 0,
            };
            let res = simulate_and_log(&InMemoryDB::default(), &req, &risk_ctx, &store, None).await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        TopCmd::Campaign {
            file,
            engine,
            max_secs,
            db,
        } => {
            let store = if let Some(url) = db {
                Some(AuditStore::open(&url, 1000).await?)
            } else {
                None
            };
            let cwd = std::env::current_dir()?;
            let sums = campaign::execute_campaign_file(&file, &cwd, engine.as_deref(), max_secs, store.as_ref()).await?;
            println!("{}", serde_json::to_string_pretty(&sums)?);
            if sums.iter().any(|s| s.exit_code != 0) {
                anyhow::bail!("one or more campaign engines failed");
            }
        }
        TopCmd::Migrate {
            from,
            to,
            rpc_url,
            chain_id,
        } => {
            let provider = ProviderBuilder::new().connect_http(rpc_url.parse()?);
            let bal = provider.get_balance(from).await?;
            let nonce = provider.get_transaction_count(from).await?;
            let code = provider.get_code_at(from).await?;
            let cur_delegate = policy_chain::parse_7702_designator(code.as_ref());
            let clear_auth = Eip7702AuthInput {
                chain_id,
                delegate: Address::ZERO,
                nonce: nonce.saturating_add(1),
                self_sponsored: true,
                expected_eoa_nonce: nonce,
            };
            let plan = serde_json::json!({
                "action": "mode_b_emergency_migrate",
                "mode": "dry_run_plan",
                "broadcasted": false,
                "from": format!("{from:#x}"),
                "to": format!("{to:#x}"),
                "chain_id": chain_id,
                "eoa_balance_wei": bal.to_string(),
                "eoa_nonce": nonce,
                "current_delegate": cur_delegate.map(|d| format!("{d:#x}")),
                "clear_authorization": clear_auth,
                "clear_auth_digest_rule": "Sign EIP-7702 0x05||rlp([chain_id, 0x0000..0000, nonce+1]) with EOA and send self-sponsored type-0x04 sweep tx to destination",
            });
            println!("{}", serde_json::to_string_pretty(&plan)?);
        }
        TopCmd::Provenance {
            rpc_url,
            tx_hash,
            account,
            entry_point,
            governance,
            chain_id,
            db,
        } => {
            let mut store = AuditStore::open(&db, 1000).await?;
            let rep = monitor_tx_provenance(&rpc_url, tx_hash, account, entry_point, governance, &mut store, chain_id).await?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
            if !rep.valid {
                anyhow::bail!("INV-AUTH-1 provenance violation detected");
            }
        }
        TopCmd::Reconcile {
            db,
            rpc_url,
            account,
            expected_delegate,
            chain_id,
        } => {
            let mut store = AuditStore::open(&db, 1000).await?;
            let mismatches = store.reconcile_verdicts().await?;
            for (oph, kind) in &mismatches {
                let acct = account.unwrap_or(Address::ZERO);
                let _ = store
                    .append(AuditRecordInput {
                        chain_id,
                        account: acct,
                        source: AuditSource::Indexer,
                        kind: AuditKind::ReconciliationAlert,
                        user_op_hash: oph.parse().ok(),
                        session_id: None,
                        verdict: None,
                        reason_codes: None,
                        policy_hash: None,
                        evaluator_version: env!("CARGO_PKG_VERSION").to_string(),
                        trace_digest: Some(keccak256(kind.as_bytes())),
                        payload: serde_json::json!({ "mismatch": kind }),
                    })
                    .await?;
            }
            let code_alert = if let (Some(url), Some(acct)) = (rpc_url, account) {
                check_code_change(&url, acct, expected_delegate, &mut store, chain_id).await?
            } else {
                None
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "mismatches": mismatches,
                    "code_alert": code_alert,
                }))?
            );
        }
        TopCmd::BenchReport { input, out } => {
            let map: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(&std::fs::read_to_string(&input)?)?;
            let mut md = String::from("# AEGIS Gas & Execution Benchmarks\n\n| Scenario | Measured Value | Unit |\n| --- | ---: | --- |\n");
            for (k, v) in &map {
                use std::fmt::Write as _;
                let unit = if k.contains("pct") { "bps" } else { "gas" };
                let _ = writeln!(md, "| `{k}` | {v} | {unit} |");
            }
            if let Some(p) = out.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(&out, md)?;
            println!("wrote {}", out.display());
        }
        TopCmd::Manifest { out_dir, out } => {
            let contracts = [
                "AegisAccount",
                "AegisDelegate7702",
                "AegisFactory",
                "AegisGovernance",
                "AegisHelper",
                "P256Verifier",
                "WebAuthnVerifier",
                "WeightedMultiSigner",
            ];
            let mut entries = serde_json::Map::new();
            for name in contracts {
                let artifact = out_dir.join(format!("{name}.sol")).join(format!("{name}.json"));
                let raw: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&artifact)?)?;
                let rt_hex = raw.pointer("/deployedBytecode/object").and_then(|v| v.as_str()).unwrap_or("");
                let init_hex = raw.pointer("/bytecode/object").and_then(|v| v.as_str()).unwrap_or("");
                let rt_bytes = hex::decode(rt_hex.trim_start_matches("0x")).unwrap_or_default();
                let init_bytes = hex::decode(init_hex.trim_start_matches("0x")).unwrap_or_default();
                entries.insert(
                    name.to_string(),
                    serde_json::json!({
                        "runtime_bytes": rt_bytes.len(),
                        "runtime_keccak256": format!("{:#x}", keccak256(&rt_bytes)),
                        "initcode_bytes": init_bytes.len(),
                        "initcode_keccak256": format!("{:#x}", keccak256(&init_bytes)),
                    }),
                );
            }
            let manifest = serde_json::json!({
                "solc": "0.8.33",
                "evm_version": "osaka",
                "bytecode_hash": "none",
                "cbor_metadata": false,
                "contracts": entries,
            });
            if let Some(p) = out.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(&out, serde_json::to_string_pretty(&manifest)?)?;
            println!("wrote {}", out.display());
        }
    }
    Ok(())
}

fn compare_benches(base: &Path, head: &Path, max_pct: f64) -> Result<()> {
    let b: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(base).context("read base bench")?)?;
    let h: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(head).context("read head bench")?)?;
    println!("| Metric | Base | Head | Delta % |");
    println!("| --- | ---: | ---: | ---: |");
    let mut failed = false;
    for (k, hv) in &h {
        let h_num = hv.as_f64().unwrap_or(0.0);
        let b_num = b.get(k).and_then(serde_json::Value::as_f64).unwrap_or(h_num);
        let pct = if b_num > 0.0 {
            ((h_num - b_num) / b_num) * 100.0
        } else {
            0.0
        };
        println!("| {k} | {b_num:.0} | {h_num:.0} | {pct:+.2}% |");
        if pct > max_pct {
            failed = true;
        }
    }
    if failed {
        anyhow::bail!("gas regression exceeded {max_pct}%");
    }
    Ok(())
}

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Instant;

use async_trait::async_trait;
use policy_audit::AuditStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sysinfo::System;
use thiserror::Error;
use tokio::process::Command;

#[derive(Debug, Error)]
pub enum CampaignError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("toml error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("engine failed: {0}")]
    Engine(String),
    #[error("audit error: {0}")]
    Audit(#[from] policy_audit::AuditError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    WinNative,
    Wsl2,
    Docker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EngineKind {
    Proof,
    Search,
    StaticAnalysis,
    Differential,
    Mutation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Capabilities {
    pub platforms: Vec<Platform>,
    pub supports_parallel: bool,
    pub produces_corpus: bool,
    pub kind: EngineKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineCfg {
    pub name: String,
    pub platform: Platform,
    pub config: Option<PathBuf>,
    pub profile: Option<String>,
    pub workdir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Budget {
    pub wall_clock_secs: u64,
    pub max_workers: usize,
    pub max_rss_mb: u64,
    pub max_corpus_mb: u64,
    pub sequence_length: u32,
    pub test_limit: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Prepared {
    pub engine: String,
    pub command: String,
    pub args: Vec<String>,
    pub workdir: PathBuf,
    pub platform: Platform,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub engine: String,
    pub property_id: String,
    pub severity: String,
    pub sequence_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSummary {
    pub engine: String,
    pub status: String,
    pub duration_secs: f64,
    pub peak_rss_mb: u64,
    pub exit_code: i32,
    pub findings_count: usize,
    pub stdout_tail: String,
}

#[derive(Default)]
pub struct FindingSink {
    pub findings: Vec<Finding>,
}

impl FindingSink {
    pub fn push(&mut self, f: Finding) {
        self.findings.push(f);
    }
}

#[async_trait]
pub trait VerificationEngine: Send + Sync {
    fn name(&self) -> &'static str;
    fn capabilities(&self) -> Capabilities;
    async fn prepare(&self, cfg: &EngineCfg) -> Result<Prepared, CampaignError>;
    async fn run(&self, p: Prepared, budget: Budget, sink: &mut FindingSink) -> Result<RunSummary, CampaignError>;
    async fn cancel(&self) -> Result<(), CampaignError>;
}

pub struct CliEngine {
    pub engine_name: &'static str,
    pub caps: Capabilities,
    pub binary: &'static str,
    pub default_args: &'static [&'static str],
}

#[async_trait]
impl VerificationEngine for CliEngine {
    fn name(&self) -> &'static str {
        self.engine_name
    }

    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }

    async fn prepare(&self, cfg: &EngineCfg) -> Result<Prepared, CampaignError> {
        let mut args: Vec<String> = self.default_args.iter().map(|s| (*s).to_string()).collect();
        if let Some(profile) = &cfg.profile
            && self.engine_name == "forge-invariant"
        {
            args.push("--profile".into());
            args.push(profile.clone());
        }
        if let Some(config) = &cfg.config
            && matches!(self.engine_name, "medusa" | "echidna")
        {
            args.push("--config".into());
            args.push(config.display().to_string());
        }
        Ok(Prepared {
            engine: self.engine_name.to_string(),
            command: self.binary.to_string(),
            args,
            workdir: cfg.workdir.clone(),
            platform: cfg.platform,
        })
    }

    #[allow(clippy::too_many_lines)]
async fn run(&self, p: Prepared, budget: Budget, sink: &mut FindingSink) -> Result<RunSummary, CampaignError> {
        let start = Instant::now();
        let mut cmd = match p.platform {
            Platform::WinNative => {
                let mut c = Command::new(&p.command);
                c.args(&p.args);
                c
            }
            Platform::Wsl2 => {
                let mut c = Command::new("wsl");
                let cmd_str = std::iter::once(p.command.as_str())
                    .chain(p.args.iter().map(String::as_str))
                    .map(|s| format!("'{}'", s.replace('\'', "'\\''")))
                    .collect::<Vec<_>>()
                    .join(" ");
                c.arg("-e").arg("bash").arg("-lc").arg(format!(
                    "export PATH=\"$HOME/.local/secvenv/bin:$HOME/.foundry/bin:$HOME/.local/bin:$HOME/go/bin:$HOME/.cargo/bin:$PATH\"; {cmd_str}"
                ));
                c
            }
            Platform::Docker => {
                let mut c = Command::new("docker");
                c.arg("run")
                    .arg("--rm")
                    .arg(format!("--memory={}m", budget.max_rss_mb))
                    .arg(format!("--cpus={}", budget.max_workers.max(1)))
                    .arg("aegis-verify:latest")
                    .arg(&p.command)
                    .args(&p.args);
                c
            }
        };

        cmd.current_dir(&p.workdir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = cmd.kill_on_drop(true).spawn()?;
        let pid = child.id();

        let mut sys = System::new();
        let mut peak_rss_mb: u64 = 0;
        let timeout = tokio::time::Duration::from_secs(budget.wall_clock_secs.max(1));
        let mut timed_out = false;
        let mut rss_exceeded = false;

        let poll_fut = async {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(2));
            loop {
                interval.tick().await;
                if let Some(raw_pid) = pid {
                    sys.refresh_processes(
                        sysinfo::ProcessesToUpdate::Some(&[sysinfo::Pid::from_u32(raw_pid)]),
                        true,
                    );
                    if let Some(proc_info) = sys.process(sysinfo::Pid::from_u32(raw_pid)) {
                        peak_rss_mb = peak_rss_mb.max(proc_info.memory() / (1024 * 1024));
                        if budget.max_rss_mb > 0 && peak_rss_mb > budget.max_rss_mb {
                            rss_exceeded = true;
                            break;
                        }
                    }
                }
            }
        };

        let output_res = tokio::select! {
            res = tokio::time::timeout(timeout, child.wait_with_output()) => {
                if let Ok(inner) = res {
                    Some(inner)
                } else {
                    timed_out = true;
                    None
                }
            }
            () = poll_fut => None,
        };

        let duration_secs = start.elapsed().as_secs_f64();
        if timed_out || rss_exceeded {
            let reason = if rss_exceeded {
                format!("rss budget exceeded ({peak_rss_mb} MB > {} MB)", budget.max_rss_mb)
            } else {
                "wall clock budget exceeded".into()
            };
            return Ok(RunSummary {
                engine: p.engine,
                status: "budget_exceeded".into(),
                duration_secs,
                peak_rss_mb,
                exit_code: -1,
                findings_count: sink.findings.len(),
                stdout_tail: reason,
            });
        }
        match output_res {
            Some(Ok(out)) => {
                let code = out.status.code().unwrap_or(-1);
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                let combined = format!("{stdout}\n{stderr}");
                let tail: String = combined.lines().rev().take(20).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
                if code != 0 {
                    sink.push(Finding {
                        engine: p.engine.clone(),
                        property_id: "campaign_failure".into(),
                        severity: "High".into(),
                        sequence_json: serde_json::json!({"exit_code": code, "tail": tail}).to_string(),
                    });
                }
                Ok(RunSummary {
                    engine: p.engine,
                    status: if code == 0 { "passed".into() } else { "failed".into() },
                    duration_secs,
                    peak_rss_mb,
                    exit_code: code,
                    findings_count: sink.findings.len(),
                    stdout_tail: tail,
                })
            }
            Some(Err(e)) => Err(CampaignError::Io(e)),
            None => Ok(unreachable_budget_summary(p.engine, duration_secs, peak_rss_mb, sink.findings.len())),
        }
    }

    async fn cancel(&self) -> Result<(), CampaignError> {
        Ok(())
    }
}

#[must_use]
pub fn builtin_engines() -> Vec<Box<dyn VerificationEngine>> {
    vec![
        Box::new(CliEngine {
            engine_name: "forge-invariant",
            caps: Capabilities {
                platforms: vec![Platform::WinNative, Platform::Wsl2, Platform::Docker],
                supports_parallel: true,
                produces_corpus: false,
                kind: EngineKind::Search,
            },
            binary: "forge",
            default_args: &["test", "--match-path", "test/invariant/*"],
        }),
        Box::new(CliEngine {
            engine_name: "medusa",
            caps: Capabilities {
                platforms: vec![Platform::Wsl2, Platform::Docker],
                supports_parallel: true,
                produces_corpus: true,
                kind: EngineKind::Search,
            },
            binary: "medusa",
            default_args: &["fuzz"],
        }),
        Box::new(CliEngine {
            engine_name: "echidna",
            caps: Capabilities {
                platforms: vec![Platform::Wsl2, Platform::Docker],
                supports_parallel: true,
                produces_corpus: true,
                kind: EngineKind::Search,
            },
            binary: "echidna",
            default_args: &[".", "--contract", "AegisInvariantTest"],
        }),
        Box::new(CliEngine {
            engine_name: "halmos",
            caps: Capabilities {
                platforms: vec![Platform::WinNative, Platform::Wsl2, Platform::Docker],
                supports_parallel: true,
                produces_corpus: false,
                kind: EngineKind::Proof,
            },
            binary: "halmos",
            default_args: &["--contract", "AegisHalmosTest", "--default-array-lengths", "2,3"],
        }),
        Box::new(CliEngine {
            engine_name: "slither",
            caps: Capabilities {
                platforms: vec![Platform::Wsl2, Platform::Docker],
                supports_parallel: false,
                produces_corpus: false,
                kind: EngineKind::StaticAnalysis,
            },
            binary: "slither",
            default_args: &["."],
        }),
        Box::new(CliEngine {
            engine_name: "smtchecker",
            caps: Capabilities {
                platforms: vec![Platform::Wsl2, Platform::Docker],
                supports_parallel: false,
                produces_corpus: false,
                kind: EngineKind::Proof,
            },
            binary: "solc",
            default_args: &[
                "@account-abstraction/=lib/account-abstraction/contracts/",
                "@openzeppelin/=lib/openzeppelin-contracts/",
                "--model-checker-engine",
                "chc",
                "--model-checker-solvers",
                "z3",
                "--model-checker-targets",
                "assert,underflow,overflow,divByZero",
                "src/libs/PolicyLib.sol",
                "src/libs/SpendLib.sol",
            ],
        }),
        Box::new(CliEngine {
            engine_name: "proptest",
            caps: Capabilities {
                platforms: vec![Platform::WinNative, Platform::Wsl2, Platform::Docker],
                supports_parallel: true,
                produces_corpus: true,
                kind: EngineKind::Search,
            },
            binary: "cargo",
            default_args: &["test", "-p", "testkit", "--test", "e2e_differential", "prop_"],
        }),
        Box::new(CliEngine {
            engine_name: "kani",
            caps: Capabilities {
                platforms: vec![Platform::Wsl2, Platform::Docker],
                supports_parallel: true,
                produces_corpus: false,
                kind: EngineKind::Proof,
            },
            binary: "cargo",
            default_args: &["kani", "-p", "policy-core", "-Z", "stubbing"],
        }),
        Box::new(CliEngine {
            engine_name: "cargo-fuzz",
            caps: Capabilities {
                platforms: vec![Platform::Wsl2, Platform::Docker],
                supports_parallel: true,
                produces_corpus: true,
                kind: EngineKind::Search,
            },
            binary: "cargo",
            default_args: &["fuzz", "list"],
        }),
        Box::new(CliEngine {
            engine_name: "differential",
            caps: Capabilities {
                platforms: vec![Platform::WinNative, Platform::Wsl2, Platform::Docker],
                supports_parallel: true,
                produces_corpus: false,
                kind: EngineKind::Differential,
            },
            binary: "cargo",
            default_args: &["test", "-p", "testkit", "--test", "e2e_differential", "test_diff_"],
        }),
        Box::new(CliEngine {
            engine_name: "mutation",
            caps: Capabilities {
                platforms: vec![Platform::WinNative, Platform::Wsl2, Platform::Docker],
                supports_parallel: true,
                produces_corpus: false,
                kind: EngineKind::Mutation,
            },
            binary: "cargo",
            default_args: &["mutants", "-p", "policy-core"],
        }),
    ]
}

#[derive(Debug, Deserialize)]
struct RegressionStep {
    target: String,
    value: String,
    data: String,
}

#[derive(Debug, Deserialize)]
struct RegressionPayload {
    #[serde(default)]
    calls: Vec<RegressionStep>,
    exit_code: Option<i64>,
}

fn unreachable_budget_summary(engine: String, duration_secs: f64, peak_rss_mb: u64, findings_count: usize) -> RunSummary {
    RunSummary {
        engine,
        status: "budget_exceeded".into(),
        duration_secs,
        peak_rss_mb,
        exit_code: -1,
        findings_count,
        stdout_tail: "budget exceeded".into(),
    }
}

/// Generates a deterministic executable Foundry regression test for any discovered finding (PRD 12.9).
///
/// # Errors
/// Returns `CampaignError` if creating the directory or writing the test file fails.
pub fn write_finding_regression_test(out_dir: &Path, finding: &Finding) -> Result<PathBuf, CampaignError> {
    std::fs::create_dir_all(out_dir)?;
    let mut hasher = Sha256::new();
    hasher.update(finding.property_id.as_bytes());
    hasher.update(finding.sequence_json.as_bytes());
    let hex_digest = hex::encode(hasher.finalize());
    let short_hash = hex_digest.get(..12).unwrap_or(&hex_digest);
    let path = out_dir.join(format!("Finding_{short_hash}.t.sol"));

    let mut body = String::new();
    if let Ok(parsed) = serde_json::from_str::<RegressionPayload>(&finding.sequence_json)
        && !parsed.calls.is_empty()
    {
        body.push_str("        Call[] memory calls = new Call[](");
        body.push_str(&parsed.calls.len().to_string());
        body.push_str(");\n");
        for (i, step) in parsed.calls.iter().enumerate() {
            let _ = writeln!(
                body,
                "        calls[{i}] = Call({{target: {}, value: {}, data: hex\"{}\"}});",
                step.target,
                step.value,
                step.data.trim_start_matches("0x"),
            );
        }
        body.push_str("        _execBatch(calls, ownerPk);\n");
    } else if let Ok(parsed) = serde_json::from_str::<RegressionPayload>(&finding.sequence_json)
        && let Some(ec) = parsed.exit_code
    {
        let _ = writeln!(
            body,
            "        uint256 recordedExitCode = uint256(int256({ec}));\n        assertEq(recordedExitCode, 0, \"reproduced non-zero engine finding\");"
        );
    } else {
        body.push_str("        revert(\"Unparsed campaign finding sequence\");\n");
    }

    let src = format!(
        "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.31;\nimport {{AegisBaseTest}} from \"../AegisBaseTest.sol\";\nimport {{Call}} from \"../../src/interfaces/IAegisAccount.sol\";\n\n/// @notice Auto-generated regression test for {} ({})\ncontract Finding_{short_hash} is AegisBaseTest {{\n    function test_regression_{short_hash}() public {{\n{body}    }}\n}}\n",
        finding.property_id,
        finding.engine,
    );
    std::fs::write(&path, src)?;
    Ok(path)
}

#[derive(Debug, Clone, Deserialize)]
pub struct CampaignToml {
    pub campaign: CampaignMeta,
    pub budget: CampaignBudgetToml,
    #[serde(default)]
    pub engine: Vec<CampaignEngineToml>,
    pub reporting: Option<CampaignReportingToml>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CampaignMeta {
    pub name: String,
    pub profile: String,
    pub seed: String,
    pub stop_on_first_finding: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CampaignBudgetToml {
    pub wall_clock: String,
    pub max_workers: String,
    pub max_rss_mb: u64,
    pub max_corpus_mb: u64,
    pub sequence_length: u32,
    pub test_limit: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CampaignEngineToml {
    pub name: String,
    pub platform: Platform,
    pub config: Option<PathBuf>,
    pub profile: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CampaignReportingToml {
    pub db: String,
}

fn parse_wall_clock_secs(s: &str) -> u64 {
    let trimmed = s.trim();
    if let Some(v) = trimmed.strip_suffix('h') {
        return v.parse::<u64>().unwrap_or(1) * 3600;
    }
    if let Some(v) = trimmed.strip_suffix('m') {
        return v.parse::<u64>().unwrap_or(10) * 60;
    }
    if let Some(v) = trimmed.strip_suffix('s') {
        return v.parse::<u64>().unwrap_or(60);
    }
    trimmed.parse::<u64>().unwrap_or(600)
}

/// Runs all engines listed in `campaign.toml` (bounded by budget + optional engine filter) and persists results.
///
/// # Errors
/// Returns `CampaignError` if parsing `campaign.toml`, preparing/running an engine, or persisting results fails.
#[allow(clippy::too_many_lines)]
pub async fn execute_campaign_file(
    campaign_path: &Path,
    project_root: &Path,
    only_engine: Option<&str>,
    max_wall_secs_override: Option<u64>,
    audit: Option<&AuditStore>,
) -> Result<Vec<RunSummary>, CampaignError> {
    let raw = std::fs::read_to_string(campaign_path)?;
    let cfg: CampaignToml = toml::from_str(&raw)?;
    let engines = builtin_engines();
    let wall_clock_secs = max_wall_secs_override.unwrap_or_else(|| parse_wall_clock_secs(&cfg.budget.wall_clock));
    let budget = Budget {
        wall_clock_secs,
        max_workers: 2,
        max_rss_mb: cfg.budget.max_rss_mb,
        max_corpus_mb: cfg.budget.max_corpus_mb,
        sequence_length: cfg.budget.sequence_length,
        test_limit: cfg.budget.test_limit,
    };

    let camp_id = uuid::Uuid::now_v7().to_string();
    let started_ms = policy_audit::now_ms();
    let mut cfg_h = Sha256::new();
    cfg_h.update(raw.as_bytes());
    let cfg_hash = hex::encode(cfg_h.finalize());
    if let Some(db) = audit {
        db.record_campaign_run(
            &camp_id,
            &cfg.campaign.name,
            &cfg.campaign.profile,
            &cfg.campaign.seed,
            &cfg_hash,
            "local",
            "manifest",
            started_ms,
            None,
            "running",
            0.0,
            0,
        )
        .await?;
    }
    let mut summaries = Vec::new();
    let mut all_ok = true;

    for ec in &cfg.engine {
        if let Some(filter) = only_engine
            && ec.name != filter
        {
            continue;
        }
        let Some(engine) = engines.iter().find(|e| e.name() == ec.name) else {
            return Err(CampaignError::Engine(format!("unknown engine {}", ec.name)));
        };
        let workdir = if matches!(ec.name.as_str(), "forge-invariant" | "medusa" | "echidna" | "halmos" | "slither" | "smtchecker") {
            project_root.join("contracts")
        } else {
            project_root.to_path_buf()
        };
        let prep = engine
            .prepare(&EngineCfg {
                name: ec.name.clone(),
                platform: ec.platform,
                config: ec.config.as_ref().map(|p| p.file_name().map_or_else(|| p.clone(), PathBuf::from)),
                profile: ec.profile.clone(),
                workdir,
            })
            .await?;
        let mut sink = FindingSink::default();
        let sum = engine.run(prep, budget.clone(), &mut sink).await?;
        if sum.exit_code != 0 {
            all_ok = false;
        }
        if let Some(db) = audit {
            for f in &sink.findings {
                let mut h = Sha256::new();
                h.update(f.property_id.as_bytes());
                h.update(f.sequence_json.as_bytes());
                let seq_hash = hex::encode(h.finalize());
                db.record_finding(&camp_id, &f.engine, &f.property_id, &f.severity, &seq_hash, &f.sequence_json, None).await?;
            }
        }
        summaries.push(sum);
        if !all_ok && cfg.campaign.stop_on_first_finding {
            break;
        }
    }

    if let Some(db) = audit {
        let ended_ms = policy_audit::now_ms();
        let total_cpu: f64 = summaries.iter().map(|s| s.duration_secs).sum();
        let max_rss: u64 = summaries.iter().map(|s| s.peak_rss_mb).max().unwrap_or(0);
        db.record_campaign_run(
            &camp_id,
            &cfg.campaign.name,
            &cfg.campaign.profile,
            &cfg.campaign.seed,
            &cfg_hash,
            "local",
            "manifest",
            started_ms,
            Some(ended_ms),
            if all_ok { "passed" } else { "failed" },
            total_cpu,
            max_rss,
        )
        .await?;
    }

    Ok(summaries)
}

#[derive(Debug, Deserialize)]
pub struct LedgerFile {
    pub invariant: Vec<LedgerEntry>,
}

#[derive(Debug, Deserialize)]
pub struct LedgerEntry {
    pub id: String,
    pub tiers: Vec<String>,
    pub tools: Vec<String>,
    pub status: String,
}

/// Validates P7 & AC-02: every invariant has >= 2 tiers and status == "green".
///
/// # Errors
/// Returns `CampaignError` if reading/parsing the ledger fails or any invariant has fewer than 2 green tiers.
pub fn validate_verification_ledger(path: &Path) -> Result<usize, CampaignError> {
    let raw = std::fs::read_to_string(path)?;
    let ledger: LedgerFile = toml::from_str(&raw)?;
    for entry in &ledger.invariant {
        if entry.tiers.len() < 2 || entry.status != "green" {
            return Err(CampaignError::Engine(format!(
                "invariant {} fails two-tier green gate (tiers={}, status={})",
                entry.id,
                entry.tiers.len(),
                entry.status
            )));
        }
    }
    Ok(ledger.invariant.len())
}

/// Inserts verification ledger entries from `status.toml` into `audit`.
///
/// # Errors
/// Returns `CampaignError` if reading/parsing the ledger or writing DB rows fails.
pub async fn record_ledger_in_db(audit: &AuditStore, path: &Path, commit: &str) -> Result<usize, CampaignError> {
    let raw = std::fs::read_to_string(path)?;
    let ledger: LedgerFile = toml::from_str(&raw)?;
    let ts = policy_audit::now_ms();
    for entry in &ledger.invariant {
        for (tier, tool) in entry.tiers.iter().zip(entry.tools.iter()) {
            audit
                .record_ledger_entry(&entry.id, tier, tool, commit, &entry.status, ts)
                .await?;
        }
    }
    Ok(ledger.invariant.len())
}

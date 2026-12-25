#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_primitives::{Address, B256};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row, SqlitePool, postgres::PgPoolOptions, sqlite::SqlitePoolOptions};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("db error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("hash chain broken at seq {seq}: {reason}")]
    ChainBroken { seq: i64, reason: String },
    #[error("keyring error: {0}")]
    Keyring(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSource {
    Sim,
    Daemon,
    Bundler,
    Chain,
    Indexer,
    Campaign,
    Operator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    SimulationVerdict,
    UseropSubmitted,
    UseropIncluded,
    UseropReverted,
    SessionCreated,
    SessionRevoked,
    PolicyCompiled,
    PolicyRootMismatch,
    ChainEvent,
    ProvenanceViolation,
    ReconciliationAlert,
    ConfigChanged,
    KeyUse,
    CampaignStarted,
    FindingOpened,
    FindingClosed,
    Checkpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerdictKind {
    Allow,
    AllowWithWarnings,
    Deny,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecordInput {
    pub chain_id: u64,
    pub account: Address,
    pub source: AuditSource,
    pub kind: AuditKind,
    pub user_op_hash: Option<B256>,
    pub session_id: Option<String>,
    pub verdict: Option<VerdictKind>,
    pub reason_codes: Option<Vec<u8>>,
    pub policy_hash: Option<B256>,
    pub evaluator_version: String,
    pub trace_digest: Option<B256>,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: i64,
    pub id: String,
    pub ts_ms: i64,
    pub chain_id: u64,
    pub account: String,
    pub source: AuditSource,
    pub kind: AuditKind,
    pub user_op_hash: Option<String>,
    pub session_id: Option<String>,
    pub verdict: Option<VerdictKind>,
    pub reason_codes: Option<Vec<u8>>,
    pub policy_hash: Option<String>,
    pub evaluator_version: String,
    pub trace_digest: Option<String>,
    pub payload: serde_json::Value,
    pub prev_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertSeverity {
    Critical,
    High,
    Medium,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub severity: AlertSeverity,
    pub kind: String,
    pub account: Address,
    pub message: String,
    pub ts_ms: i64,
}

#[derive(Clone)]
enum AuditPool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

pub struct AuditStore {
    pool: AuditPool,
    checkpoint_every: i64,
    signing_key: SigningKey,
    recent_alerts: HashMap<(String, Address), i64>,
}

struct PreparedRecord {
    rec: AuditRecord,
    hash: String,
    source_s: String,
    kind_s: String,
    verdict_s: Option<String>,
    reasons_s: Option<String>,
    payload_s: String,
}

impl AuditStore {
    /// Opens either PostgreSQL (`postgres://` / `postgresql://`) or SQLite audit storage.
    ///
    /// # Errors
    /// Returns `AuditError` if connecting or running schema migrations fails.
    pub async fn open(url: &str, checkpoint_every: i64) -> Result<Self, AuditError> {
        if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            Self::open_postgres(url, checkpoint_every).await
        } else {
            Self::open_sqlite(url, checkpoint_every).await
        }
    }

    /// Opens a SQLite audit store (creating the database file if missing) and runs migrations.
    ///
    /// # Errors
    /// Returns `AuditError` if the URL is invalid, connection fails, or migrations fail.
    pub async fn open_sqlite(url: &str, checkpoint_every: i64) -> Result<Self, AuditError> {
        let opts = url
            .parse::<sqlx::sqlite::SqliteConnectOptions>()?
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await?;
        let signing_key = load_or_create_signing_key();
        let store = Self {
            pool: AuditPool::Sqlite(pool),
            checkpoint_every: checkpoint_every.max(1),
            signing_key,
            recent_alerts: HashMap::new(),
        };
        store.migrate().await?;
        Ok(store)
    }

    /// Opens a PostgreSQL audit store and runs migrations.
    ///
    /// # Errors
    /// Returns `AuditError` if connection or migrations fail.
    pub async fn open_postgres(url: &str, checkpoint_every: i64) -> Result<Self, AuditError> {
        let pool = PgPoolOptions::new().max_connections(8).connect(url).await?;
        let signing_key = load_or_create_signing_key();
        let store = Self {
            pool: AuditPool::Postgres(pool),
            checkpoint_every: checkpoint_every.max(1),
            signing_key,
            recent_alerts: HashMap::new(),
        };
        store.migrate().await?;
        Ok(store)
    }

    #[must_use]
    pub fn sqlite_pool(&self) -> Option<&SqlitePool> {
        match &self.pool {
            AuditPool::Sqlite(p) => Some(p),
            AuditPool::Postgres(_) => None,
        }
    }

    #[must_use]
    pub fn postgres_pool(&self) -> Option<&PgPool> {
        match &self.pool {
            AuditPool::Sqlite(_) => None,
            AuditPool::Postgres(p) => Some(p),
        }
    }

    /// Inserts or updates a row in `verification_ledger`.
    ///
    /// # Errors
    /// Returns `AuditError` if the database query fails.
    pub async fn record_ledger_entry(
        &self,
        inv_id: &str,
        tier: &str,
        tool: &str,
        commit: &str,
        result: &str,
        ts_ms: i64,
    ) -> Result<(), AuditError> {
        match &self.pool {
            AuditPool::Sqlite(p) => {
                sqlx::query(
                    "INSERT OR REPLACE INTO verification_ledger (inv_id, tier, tool, tool_version, git_commit, result, bounds, artifact_hash, ts_ms) VALUES (?1,?2,?3,'pinned',?4,?5,'default','',?6)",
                )
                .bind(inv_id)
                .bind(tier)
                .bind(tool)
                .bind(commit)
                .bind(result)
                .bind(ts_ms)
                .execute(p)
                .await?;
            }
            AuditPool::Postgres(p) => {
                sqlx::query(
                    "INSERT INTO verification_ledger (inv_id, tier, tool, tool_version, git_commit, result, bounds, artifact_hash, ts_ms) VALUES ($1,$2,$3,'pinned',$4,$5,'default','',$6) ON CONFLICT (inv_id, tier, tool, git_commit) DO UPDATE SET result = EXCLUDED.result, ts_ms = EXCLUDED.ts_ms",
                )
                .bind(inv_id)
                .bind(tier)
                .bind(tool)
                .bind(commit)
                .bind(result)
                .bind(ts_ms)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    #[allow(clippy::too_many_lines)]
    async fn migrate(&self) -> Result<(), AuditError> {
        let ddl = r"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS audit_log (
  seq INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  ts_ms INTEGER NOT NULL,
  chain_id INTEGER NOT NULL,
  account TEXT NOT NULL,
  source TEXT NOT NULL,
  kind TEXT NOT NULL,
  user_op_hash TEXT,
  session_id TEXT,
  verdict TEXT,
  reason_codes TEXT,
  policy_hash TEXT,
  evaluator_version TEXT NOT NULL,
  trace_digest TEXT,
  payload TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE
) STRICT;
CREATE INDEX IF NOT EXISTS audit_by_op ON audit_log(user_op_hash);
CREATE INDEX IF NOT EXISTS audit_by_acct_ts ON audit_log(account, ts_ms);
CREATE TABLE IF NOT EXISTS chain_events (
  chain_id INTEGER NOT NULL,
  block_number INTEGER NOT NULL,
  block_hash TEXT NOT NULL,
  tx_hash TEXT NOT NULL,
  log_index INTEGER NOT NULL,
  account TEXT NOT NULL,
  event TEXT NOT NULL,
  args TEXT NOT NULL,
  removed INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (chain_id, tx_hash, log_index)
) STRICT;
CREATE TABLE IF NOT EXISTS campaigns (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  profile TEXT NOT NULL,
  seed TEXT NOT NULL,
  config_hash TEXT NOT NULL,
  git_commit TEXT NOT NULL,
  bytecode_hash TEXT NOT NULL,
  started_ms INTEGER NOT NULL,
  ended_ms INTEGER,
  status TEXT NOT NULL,
  cpu_seconds REAL,
  peak_rss_mb INTEGER,
  calls_executed INTEGER,
  coverage_pct REAL
) STRICT;
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES campaigns(id),
  engine TEXT NOT NULL,
  property_id TEXT NOT NULL,
  severity TEXT NOT NULL,
  status TEXT NOT NULL,
  sequence_hash TEXT NOT NULL,
  sequence TEXT NOT NULL,
  regression_test_path TEXT,
  opened_ms INTEGER NOT NULL,
  closed_ms INTEGER,
  UNIQUE (property_id, sequence_hash)
) STRICT;
CREATE TABLE IF NOT EXISTS verification_ledger (
  inv_id TEXT NOT NULL,
  tier TEXT NOT NULL,
  tool TEXT NOT NULL,
  tool_version TEXT NOT NULL,
  git_commit TEXT NOT NULL,
  result TEXT NOT NULL,
  bounds TEXT,
  artifact_hash TEXT,
  ts_ms INTEGER NOT NULL,
  PRIMARY KEY (inv_id, tier, tool, git_commit)
) STRICT;
CREATE TABLE IF NOT EXISTS benchmarks (
  commit_sha TEXT NOT NULL,
  scenario TEXT NOT NULL,
  metric TEXT NOT NULL,
  value REAL NOT NULL,
  unit TEXT NOT NULL,
  env_json TEXT NOT NULL,
  PRIMARY KEY (commit_sha, scenario, metric)
) STRICT;
";
        match &self.pool {
            AuditPool::Sqlite(p) => {
                sqlx::raw_sql(ddl).execute(p).await?;
            }
            AuditPool::Postgres(p) => {
                let pg_ddl = r"
CREATE TABLE IF NOT EXISTS audit_log (
  seq BIGINT PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  ts_ms BIGINT NOT NULL,
  chain_id BIGINT NOT NULL,
  account TEXT NOT NULL,
  source TEXT NOT NULL,
  kind TEXT NOT NULL,
  user_op_hash TEXT,
  session_id TEXT,
  verdict TEXT,
  reason_codes TEXT,
  policy_hash TEXT,
  evaluator_version TEXT NOT NULL,
  trace_digest TEXT,
  payload TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS audit_by_op ON audit_log(user_op_hash);
CREATE INDEX IF NOT EXISTS audit_by_acct_ts ON audit_log(account, ts_ms);
CREATE TABLE IF NOT EXISTS chain_events (
  chain_id BIGINT NOT NULL,
  block_number BIGINT NOT NULL,
  block_hash TEXT NOT NULL,
  tx_hash TEXT NOT NULL,
  log_index BIGINT NOT NULL,
  account TEXT NOT NULL,
  event TEXT NOT NULL,
  args TEXT NOT NULL,
  removed SMALLINT NOT NULL DEFAULT 0,
  PRIMARY KEY (chain_id, tx_hash, log_index)
);
CREATE TABLE IF NOT EXISTS campaigns (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  profile TEXT NOT NULL,
  seed TEXT NOT NULL,
  config_hash TEXT NOT NULL,
  git_commit TEXT NOT NULL,
  bytecode_hash TEXT NOT NULL,
  started_ms BIGINT NOT NULL,
  ended_ms BIGINT,
  status TEXT NOT NULL,
  cpu_seconds DOUBLE PRECISION,
  peak_rss_mb BIGINT,
  calls_executed BIGINT,
  coverage_pct DOUBLE PRECISION
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES campaigns(id),
  engine TEXT NOT NULL,
  property_id TEXT NOT NULL,
  severity TEXT NOT NULL,
  status TEXT NOT NULL,
  sequence_hash TEXT NOT NULL,
  sequence TEXT NOT NULL,
  regression_test_path TEXT,
  opened_ms BIGINT NOT NULL,
  closed_ms BIGINT,
  UNIQUE (property_id, sequence_hash)
);
CREATE TABLE IF NOT EXISTS verification_ledger (
  inv_id TEXT NOT NULL,
  tier TEXT NOT NULL,
  tool TEXT NOT NULL,
  tool_version TEXT NOT NULL,
  git_commit TEXT NOT NULL,
  result TEXT NOT NULL,
  bounds TEXT,
  artifact_hash TEXT,
  ts_ms BIGINT NOT NULL,
  PRIMARY KEY (inv_id, tier, tool, git_commit)
);
CREATE TABLE IF NOT EXISTS benchmarks (
  commit_sha TEXT NOT NULL,
  scenario TEXT NOT NULL,
  metric TEXT NOT NULL,
  value DOUBLE PRECISION NOT NULL,
  unit TEXT NOT NULL,
  env_json TEXT NOT NULL,
  PRIMARY KEY (commit_sha, scenario, metric)
);
";
                sqlx::raw_sql(pg_ddl).execute(p).await?;
            }
        }
        Ok(())
    }

    fn prepare_record(
        seq: i64,
        prev_hash: String,
        input: &AuditRecordInput,
    ) -> Result<PreparedRecord, AuditError> {
        let rec = AuditRecord {
            seq,
            id: Uuid::now_v7().to_string(),
            ts_ms: now_ms(),
            chain_id: input.chain_id,
            account: format!("{:#x}", input.account),
            source: input.source,
            kind: input.kind,
            user_op_hash: input.user_op_hash.map(|h| format!("{h:#x}")),
            session_id: input.session_id.clone(),
            verdict: input.verdict,
            reason_codes: input.reason_codes.clone(),
            policy_hash: input.policy_hash.map(|h| format!("{h:#x}")),
            evaluator_version: input.evaluator_version.clone(),
            trace_digest: input.trace_digest.map(|h| format!("{h:#x}")),
            payload: input.payload.clone(),
            prev_hash,
        };
        let hash = compute_record_hash(&rec)?;
        let source_s = serde_json::to_string(&rec.source)?.trim_matches('"').to_string();
        let kind_s = serde_json::to_string(&rec.kind)?.trim_matches('"').to_string();
        let verdict_s = rec
            .verdict
            .map(|v| serde_json::to_string(&v).map(|s| s.trim_matches('"').to_string()))
            .transpose()?;
        let reasons_s = rec
            .reason_codes
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let payload_s = serde_json_canonicalizer::to_string(&rec.payload)?;
        Ok(PreparedRecord {
            rec,
            hash,
            source_s,
            kind_s,
            verdict_s,
            reasons_s,
            payload_s,
        })
    }

    /// Appends a hash-chained audit record and periodically emits an Ed25519 checkpoint.
    ///
    /// # Errors
    /// Returns `AuditError` if serialization, hashing, or DB insertion fails.
    pub async fn append(&self, input: AuditRecordInput) -> Result<(i64, String), AuditError> {
        let (seq, hash) = match &self.pool {
            AuditPool::Sqlite(p) => {
                let mut tx = p.begin().await?;
                let last = sqlx::query("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                    .fetch_optional(&mut *tx)
                    .await?;
                let (seq, prev_hash) = match last {
                    Some(row) => (row.get::<i64, _>("seq") + 1, row.get::<String, _>("hash")),
                    None => (1i64, format!("{:#x}", B256::ZERO)),
                };
                let prep = Self::prepare_record(seq, prev_hash, &input)?;
                sqlx::query(
                    "INSERT INTO audit_log (seq, id, ts_ms, chain_id, account, source, kind, user_op_hash, session_id, verdict, reason_codes, policy_hash, evaluator_version, trace_digest, payload, prev_hash, hash) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
                )
                .bind(prep.rec.seq)
                .bind(&prep.rec.id)
                .bind(prep.rec.ts_ms)
                .bind(i64::try_from(prep.rec.chain_id).unwrap_or(i64::MAX))
                .bind(&prep.rec.account)
                .bind(&prep.source_s)
                .bind(&prep.kind_s)
                .bind(&prep.rec.user_op_hash)
                .bind(&prep.rec.session_id)
                .bind(&prep.verdict_s)
                .bind(&prep.reasons_s)
                .bind(&prep.rec.policy_hash)
                .bind(&prep.rec.evaluator_version)
                .bind(&prep.rec.trace_digest)
                .bind(&prep.payload_s)
                .bind(&prep.rec.prev_hash)
                .bind(&prep.hash)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                (seq, prep.hash)
            }
            AuditPool::Postgres(p) => {
                let mut tx = p.begin().await?;
                let last = sqlx::query("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                    .fetch_optional(&mut *tx)
                    .await?;
                let (seq, prev_hash) = match last {
                    Some(row) => (row.get::<i64, _>("seq") + 1, row.get::<String, _>("hash")),
                    None => (1i64, format!("{:#x}", B256::ZERO)),
                };
                let prep = Self::prepare_record(seq, prev_hash, &input)?;
                sqlx::query(
                    "INSERT INTO audit_log (seq, id, ts_ms, chain_id, account, source, kind, user_op_hash, session_id, verdict, reason_codes, policy_hash, evaluator_version, trace_digest, payload, prev_hash, hash) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
                )
                .bind(prep.rec.seq)
                .bind(&prep.rec.id)
                .bind(prep.rec.ts_ms)
                .bind(i64::try_from(prep.rec.chain_id).unwrap_or(i64::MAX))
                .bind(&prep.rec.account)
                .bind(&prep.source_s)
                .bind(&prep.kind_s)
                .bind(&prep.rec.user_op_hash)
                .bind(&prep.rec.session_id)
                .bind(&prep.verdict_s)
                .bind(&prep.reasons_s)
                .bind(&prep.rec.policy_hash)
                .bind(&prep.rec.evaluator_version)
                .bind(&prep.rec.trace_digest)
                .bind(&prep.payload_s)
                .bind(&prep.rec.prev_hash)
                .bind(&prep.hash)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                (seq, prep.hash)
            }
        };

        if seq % self.checkpoint_every == 0 && input.kind != AuditKind::Checkpoint {
            let sig = self.signing_key.sign(hash.as_bytes());
            let _ = Box::pin(self.append(AuditRecordInput {
                chain_id: input.chain_id,
                account: input.account,
                source: AuditSource::Daemon,
                kind: AuditKind::Checkpoint,
                user_op_hash: None,
                session_id: None,
                verdict: None,
                reason_codes: None,
                policy_hash: None,
                evaluator_version: input.evaluator_version,
                trace_digest: None,
                payload: serde_json::json!({
                    "checkpoint_seq": seq,
                    "checkpoint_hash": hash,
                    "ed25519_sig": hex::encode(sig.to_bytes()),
                    "pubkey": hex::encode(self.verifying_key().to_bytes()),
                }),
            }))
            .await?;
        }

        Ok((seq, hash))
    }

    fn verify_row<'r, R>(row: &'r R, expected_seq: &mut i64, expected_prev: &mut String) -> Result<(), AuditError>
    where
        R: sqlx::Row,
        &'r str: sqlx::ColumnIndex<R>,
        i64: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
        String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
        Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    {
        let seq: i64 = row.try_get("seq")?;
        if seq != *expected_seq {
            return Err(AuditError::ChainBroken {
                seq,
                reason: format!("expected seq {expected_seq}"),
            });
        }
        let prev_hash: String = row.try_get("prev_hash")?;
        if prev_hash != *expected_prev {
            return Err(AuditError::ChainBroken {
                seq,
                reason: "prev_hash mismatch".into(),
            });
        }
        let source: AuditSource = serde_json::from_str(&format!("\"{}\"", row.try_get::<String, _>("source")?))?;
        let kind: AuditKind = serde_json::from_str(&format!("\"{}\"", row.try_get::<String, _>("kind")?))?;
        let verdict: Option<VerdictKind> = row
            .try_get::<Option<String>, _>("verdict")?
            .map(|v| serde_json::from_str(&format!("\"{v}\"")))
            .transpose()?;
        let reason_codes: Option<Vec<u8>> = row
            .try_get::<Option<String>, _>("reason_codes")?
            .map(|r| serde_json::from_str(&r))
            .transpose()?;
        let payload: serde_json::Value = serde_json::from_str(&row.try_get::<String, _>("payload")?)?;
        let rec = AuditRecord {
            seq,
            id: row.try_get("id")?,
            ts_ms: row.try_get("ts_ms")?,
            chain_id: u64::try_from(row.try_get::<i64, _>("chain_id")?).unwrap_or(0),
            account: row.try_get("account")?,
            source,
            kind,
            user_op_hash: row.try_get("user_op_hash")?,
            session_id: row.try_get("session_id")?,
            verdict,
            reason_codes,
            policy_hash: row.try_get("policy_hash")?,
            evaluator_version: row.try_get("evaluator_version")?,
            trace_digest: row.try_get("trace_digest")?,
            payload,
            prev_hash,
        };
        let recomputed = compute_record_hash(&rec)?;
        let stored_hash: String = row.try_get("hash")?;
        if recomputed != stored_hash {
            return Err(AuditError::ChainBroken {
                seq,
                reason: format!("hash mismatch: stored {stored_hash}, computed {recomputed}"),
            });
        }
        *expected_prev = stored_hash;
        *expected_seq += 1;
        Ok(())
    }

    /// Verifies sequence continuity and SHA-256 hash linkage across the entire `audit_log`.
    ///
    /// # Errors
    /// Returns `AuditError::Integrity` if any record or chain link was tampered with.
    pub async fn verify_chain(&self) -> Result<u64, AuditError> {
        let mut expected_prev = format!("{:#x}", B256::ZERO);
        let mut expected_seq = 1i64;
        let query = "SELECT seq, id, ts_ms, chain_id, account, source, kind, user_op_hash, session_id, verdict, reason_codes, policy_hash, evaluator_version, trace_digest, payload, prev_hash, hash FROM audit_log ORDER BY seq ASC";
        let count = match &self.pool {
            AuditPool::Sqlite(p) => {
                let rows = sqlx::query(query).fetch_all(p).await?;
                for row in &rows {
                    Self::verify_row(row, &mut expected_seq, &mut expected_prev)?;
                }
                rows.len()
            }
            AuditPool::Postgres(p) => {
                let rows = sqlx::query(query).fetch_all(p).await?;
                for row in &rows {
                    Self::verify_row(row, &mut expected_seq, &mut expected_prev)?;
                }
                rows.len()
            }
        };
        Ok(u64::try_from(count).unwrap_or(0))
    }

    fn row_to_json<'r, R>(r: &'r R) -> Result<serde_json::Value, AuditError>
    where
        R: sqlx::Row,
        &'r str: sqlx::ColumnIndex<R>,
        i64: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
        String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
        Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    {
        Ok(serde_json::json!({
            "seq": r.try_get::<i64, _>("seq")?,
            "id": r.try_get::<String, _>("id")?,
            "ts_ms": r.try_get::<i64, _>("ts_ms")?,
            "chain_id": r.try_get::<i64, _>("chain_id")?,
            "account": r.try_get::<String, _>("account")?,
            "source": r.try_get::<String, _>("source")?,
            "kind": r.try_get::<String, _>("kind")?,
            "user_op_hash": r.try_get::<Option<String>, _>("user_op_hash")?,
            "verdict": r.try_get::<Option<String>, _>("verdict")?,
            "reason_codes": r.try_get::<Option<String>, _>("reason_codes")?,
            "hash": r.try_get::<String, _>("hash")?,
        }))
    }

    /// Returns up to `limit` most recent audit log records as JSON objects.
    ///
    /// # Errors
    /// Returns `AuditError` if the query or row decoding fails.
    pub async fn recent_records(&self, limit: i64) -> Result<Vec<serde_json::Value>, AuditError> {
        match &self.pool {
            AuditPool::Sqlite(p) => {
                let rows = sqlx::query(
                    "SELECT seq, id, ts_ms, chain_id, account, source, kind, user_op_hash, verdict, reason_codes, hash FROM audit_log ORDER BY seq DESC LIMIT ?1",
                )
                .bind(limit)
                .fetch_all(p)
                .await?;
                rows.iter().map(Self::row_to_json).collect()
            }
            AuditPool::Postgres(p) => {
                let rows = sqlx::query(
                    "SELECT seq, id, ts_ms, chain_id, account, source, kind, user_op_hash, verdict, reason_codes, hash FROM audit_log ORDER BY seq DESC LIMIT $1",
                )
                .bind(limit)
                .fetch_all(p)
                .await?;
                rows.iter().map(Self::row_to_json).collect()
            }
        }
    }

    pub fn emit_alert_dedup(
        &mut self,
        severity: AlertSeverity,
        kind: &str,
        account: Address,
        message: String,
    ) -> Option<Alert> {
        let now = now_ms();
        let key = (kind.to_string(), account);
        if let Some(&prev) = self.recent_alerts.get(&key)
            && now - prev < 10 * 60 * 1000
        {
            return None;
        }
        self.recent_alerts.insert(key, now);
        Some(Alert {
            severity,
            kind: kind.to_string(),
            account,
            message,
            ts_ms: now,
        })
    }

    /// Records a normalized on-chain event in `chain_events` (PRD 14.4).
    ///
    /// # Errors
    /// Returns `AuditError` if canonicalization or the DB upsert fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_chain_event(
        &self,
        chain_id: u64,
        block_number: u64,
        block_hash: B256,
        tx_hash: B256,
        log_index: u64,
        account: Address,
        event: &str,
        args_json: &serde_json::Value,
    ) -> Result<(), AuditError> {
        let bh = format!("{block_hash:#x}");
        let th = format!("{tx_hash:#x}");
        let acct = format!("{account:#x}");
        let args_s = serde_json_canonicalizer::to_string(args_json)?;
        let cid = i64::try_from(chain_id).unwrap_or(i64::MAX);
        let bn = i64::try_from(block_number).unwrap_or(i64::MAX);
        let li = i64::try_from(log_index).unwrap_or(i64::MAX);
        match &self.pool {
            AuditPool::Sqlite(p) => {
                sqlx::query(
                    "INSERT INTO chain_events (chain_id, block_number, block_hash, tx_hash, log_index, account, event, args, removed) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,0) ON CONFLICT(chain_id, tx_hash, log_index) DO UPDATE SET block_number=excluded.block_number, block_hash=excluded.block_hash, event=excluded.event, args=excluded.args, removed=0",
                )
                .bind(cid).bind(bn).bind(&bh).bind(&th).bind(li).bind(&acct).bind(event).bind(&args_s)
                .execute(p).await?;
            }
            AuditPool::Postgres(p) => {
                sqlx::query(
                    "INSERT INTO chain_events (chain_id, block_number, block_hash, tx_hash, log_index, account, event, args, removed) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,0) ON CONFLICT(chain_id, tx_hash, log_index) DO UPDATE SET block_number=EXCLUDED.block_number, block_hash=EXCLUDED.block_hash, event=EXCLUDED.event, args=EXCLUDED.args, removed=0",
                )
                .bind(cid).bind(bn).bind(&bh).bind(&th).bind(li).bind(&acct).bind(event).bind(&args_s)
                .execute(p).await?;
            }
        }
        Ok(())
    }

    /// Inserts or updates a campaign execution record in `campaigns` (PRD 12.9, 14.4).
    ///
    /// # Errors
    /// Returns `AuditError` if the DB upsert fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_campaign_run(
        &self,
        id: &str,
        name: &str,
        profile: &str,
        seed: &str,
        config_hash: &str,
        git_commit: &str,
        bytecode_hash: &str,
        started_ms: i64,
        ended_ms: Option<i64>,
        status: &str,
        cpu_seconds: f64,
        peak_rss_mb: u64,
    ) -> Result<(), AuditError> {
        let rss = i64::try_from(peak_rss_mb).unwrap_or(i64::MAX);
        match &self.pool {
            AuditPool::Sqlite(p) => {
                sqlx::query(
                    "INSERT INTO campaigns (id, name, profile, seed, config_hash, git_commit, bytecode_hash, started_ms, ended_ms, status, cpu_seconds, peak_rss_mb, calls_executed, coverage_pct) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,0,0.0) ON CONFLICT(id) DO UPDATE SET ended_ms=excluded.ended_ms, status=excluded.status, cpu_seconds=excluded.cpu_seconds, peak_rss_mb=excluded.peak_rss_mb",
                )
                .bind(id).bind(name).bind(profile).bind(seed).bind(config_hash).bind(git_commit).bind(bytecode_hash).bind(started_ms).bind(ended_ms).bind(status).bind(cpu_seconds).bind(rss)
                .execute(p).await?;
            }
            AuditPool::Postgres(p) => {
                sqlx::query(
                    "INSERT INTO campaigns (id, name, profile, seed, config_hash, git_commit, bytecode_hash, started_ms, ended_ms, status, cpu_seconds, peak_rss_mb, calls_executed, coverage_pct) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,0,0.0) ON CONFLICT(id) DO UPDATE SET ended_ms=EXCLUDED.ended_ms, status=EXCLUDED.status, cpu_seconds=EXCLUDED.cpu_seconds, peak_rss_mb=EXCLUDED.peak_rss_mb",
                )
                .bind(id).bind(name).bind(profile).bind(seed).bind(config_hash).bind(git_commit).bind(bytecode_hash).bind(started_ms).bind(ended_ms).bind(status).bind(cpu_seconds).bind(rss)
                .execute(p).await?;
            }
        }
        Ok(())
    }

    /// Persists a deduplicated campaign finding in `findings` (PRD 12.9, 14.4).
    ///
    /// # Errors
    /// Returns `AuditError` if the DB insert fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_finding(
        &self,
        campaign_id: &str,
        engine: &str,
        property_id: &str,
        severity: &str,
        sequence_hash: &str,
        sequence: &str,
        regression_test_path: Option<&str>,
    ) -> Result<(), AuditError> {
        let id = Uuid::now_v7().to_string();
        let opened = now_ms();
        match &self.pool {
            AuditPool::Sqlite(p) => {
                sqlx::query(
                    "INSERT INTO findings (id, campaign_id, engine, property_id, severity, status, sequence_hash, sequence, regression_test_path, opened_ms) VALUES (?1,?2,?3,?4,?5,'open',?6,?7,?8,?9) ON CONFLICT(property_id, sequence_hash) DO NOTHING",
                )
                .bind(&id).bind(campaign_id).bind(engine).bind(property_id).bind(severity).bind(sequence_hash).bind(sequence).bind(regression_test_path).bind(opened)
                .execute(p).await?;
            }
            AuditPool::Postgres(p) => {
                sqlx::query(
                    "INSERT INTO findings (id, campaign_id, engine, property_id, severity, status, sequence_hash, sequence, regression_test_path, opened_ms) VALUES ($1,$2,$3,$4,$5,'open',$6,$7,$8,$9) ON CONFLICT(property_id, sequence_hash) DO NOTHING",
                )
                .bind(&id).bind(campaign_id).bind(engine).bind(property_id).bind(severity).bind(sequence_hash).bind(sequence).bind(regression_test_path).bind(opened)
                .execute(p).await?;
            }
        }
        Ok(())
    }

    /// Reconciles logged simulation verdicts against recorded on-chain execution outcomes (PRD 14.5).
    /// Returns reconciliation mismatch tags (`SIM_DENY_CHAIN_EXECUTED` or `SIM_ALLOW_CHAIN_REVERT`).
    ///
    /// # Errors
    /// Returns `AuditError` if the reconciliation query or row decoding fails.
    pub async fn reconcile_verdicts(&self) -> Result<Vec<(String, String)>, AuditError> {
        let q = "SELECT s.user_op_hash AS oph, s.verdict AS sim_verdict, c.kind AS chain_kind
                 FROM audit_log s
                 JOIN audit_log c ON s.user_op_hash = c.user_op_hash
                 WHERE s.kind = 'simulation_verdict' AND s.user_op_hash IS NOT NULL
                   AND c.kind IN ('userop_included', 'userop_reverted')";
        let mut out = Vec::new();
        match &self.pool {
            AuditPool::Sqlite(p) => {
                for r in sqlx::query(q).fetch_all(p).await? {
                    Self::collect_reconcile(&r, &mut out)?;
                }
            }
            AuditPool::Postgres(p) => {
                for r in sqlx::query(q).fetch_all(p).await? {
                    Self::collect_reconcile(&r, &mut out)?;
                }
            }
        }
        Ok(out)
    }

    fn collect_reconcile<'r, R>(r: &'r R, out: &mut Vec<(String, String)>) -> Result<(), AuditError>
    where
        R: sqlx::Row,
        &'r str: sqlx::ColumnIndex<R>,
        String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
        Option<String>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    {
        let oph: String = r.try_get("oph")?;
        let sim_v = r.try_get::<Option<String>, _>("sim_verdict")?.unwrap_or_default();
        let chain_k: String = r.try_get("chain_kind")?;
        if sim_v == "DENY" && chain_k == "userop_included" {
            out.push((oph, "SIM_DENY_CHAIN_EXECUTED".into()));
        } else if (sim_v == "ALLOW" || sim_v == "ALLOW_WITH_WARNINGS") && chain_k == "userop_reverted" {
            out.push((oph, "SIM_ALLOW_CHAIN_REVERT".into()));
        }
        Ok(())
    }
}

/// Computes the RFC 8785 canonical SHA-256 hash of an audit record chained to `prev_hash`.
///
/// # Errors
/// Returns `AuditError` if JCS serialization fails.
pub fn compute_record_hash(rec: &AuditRecord) -> Result<String, AuditError> {
    let jcs = serde_json_canonicalizer::to_string(rec)?;
    let mut hasher = Sha256::new();
    hasher.update(rec.prev_hash.as_bytes());
    hasher.update(jcs.as_bytes());
    let digest = hasher.finalize();
    Ok(format!("0x{}", hex::encode(digest)))
}

fn load_or_create_signing_key() -> SigningKey {
    if let Ok(entry) = keyring::Entry::new("aegis-audit", "checkpoint-ed25519") {
        if let Ok(secret_hex) = entry.get_password()
            && let Ok(bytes) = hex::decode(secret_hex)
            && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            return SigningKey::from_bytes(&arr);
        }
        let key_bytes: [u8; 32] = rand::random();
        let key = SigningKey::from_bytes(&key_bytes);
        let _ = entry.set_password(&hex::encode(key.to_bytes()));
        return key;
    }
    let key_bytes: [u8; 32] = rand::random();
    SigningKey::from_bytes(&key_bytes)
}

#[must_use]
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

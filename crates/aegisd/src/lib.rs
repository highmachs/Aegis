#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use alloy::primitives::{Address, B256, Bytes, U256, keccak256};
use http::StatusCode;
use jsonrpsee::core::RpcResult;
use jsonrpsee::proc_macros::rpc;
use jsonrpsee::server::{HttpBody, HttpResponse, Server, ServerHandle};
use jsonrpsee::types::ErrorObjectOwned;
use policy_audit::{AuditKind, AuditRecordInput, AuditSource, AuditStore, VerdictKind};
use policy_codec::{HardCapConfig, compile_toml, explain_policy};
use policy_core::{Call, CallAuth, Decision, Env, SessionCfg, SessionState, evaluate};
use policy_risk::{RiskContext, TraceSignals, score_risk};
use policy_sim::{SimRequest, SimResult, simulate_and_log};
use revm::database::InMemoryDB;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::RwLock;
use tower::{Layer, Service};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluateCallsParams {
    pub merkle_root: B256,
    pub state: SessionState,
    pub env: Env,
    pub cfg: SessionCfg,
    pub calls: Vec<Call>,
    pub auths: Vec<CallAuth>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompilePolicyParams {
    pub toml: String,
    pub account: Address,
    pub hard_caps: Option<HardCapConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletSendCallsParams {
    pub version: String,
    pub chain_id: String,
    pub from: Address,
    pub calls: Vec<WalletCallItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletCallItem {
    pub to: Address,
    pub value: Option<U256>,
    pub data: Option<Bytes>,
}

#[rpc(server)]
pub trait AegisRpc {
    #[method(name = "aegis_health")]
    async fn health(&self) -> RpcResult<serde_json::Value>;

    #[method(name = "aegis_evaluateCalls")]
    async fn evaluate_calls(&self, params: EvaluateCallsParams) -> RpcResult<serde_json::Value>;

    #[method(name = "aegis_compilePolicy")]
    async fn compile_policy(&self, params: CompilePolicyParams) -> RpcResult<serde_json::Value>;

    #[method(name = "aegis_explainPolicy")]
    async fn explain_policy(&self, params: CompilePolicyParams) -> RpcResult<String>;

    #[method(name = "aegis_simulateUserOp")]
    async fn simulate_user_op(&self, req: SimRequest, request_id: Option<String>) -> RpcResult<SimResult>;

    #[method(name = "aegis_verdictLog")]
    async fn verdict_log(&self, limit: Option<i64>) -> RpcResult<Vec<serde_json::Value>>;

    #[method(name = "aegis_campaignStatus")]
    async fn campaign_status(&self) -> RpcResult<serde_json::Value>;

    #[method(name = "wallet_getCapabilities")]
    async fn wallet_get_capabilities(&self, account: Address) -> RpcResult<serde_json::Value>;

    #[method(name = "wallet_sendCalls")]
    async fn wallet_send_calls(&self, params: WalletSendCallsParams) -> RpcResult<String>;

    #[method(name = "wallet_getCallsStatus")]
    async fn wallet_get_calls_status(&self, batch_id: String) -> RpcResult<serde_json::Value>;
}

pub struct AegisDaemonState {
    pub audit: Arc<AuditStore>,
    pub sim_db: Arc<RwLock<InMemoryDB>>,
    pub risk_ctx: Arc<RwLock<RiskContext>>,
    pub campaign_status: Arc<RwLock<serde_json::Value>>,
    pub wallet_batches: Arc<RwLock<BTreeMap<String, serde_json::Value>>>,
    pub bearer_token: String,
}

impl AegisDaemonState {
    #[must_use]
    pub fn new(audit: AuditStore, sim_db: InMemoryDB, risk_ctx: RiskContext, bearer_token: String) -> Self {
        Self {
            audit: Arc::new(audit),
            sim_db: Arc::new(RwLock::new(sim_db)),
            risk_ctx: Arc::new(RwLock::new(risk_ctx)),
            campaign_status: Arc::new(RwLock::new(serde_json::json!({"status": "idle"}))),
            wallet_batches: Arc::new(RwLock::new(BTreeMap::new())),
            bearer_token,
        }
    }
}

pub struct AegisRpcImpl {
    state: Arc<AegisDaemonState>,
}

impl AegisRpcImpl {
    #[must_use]
    pub fn new(state: Arc<AegisDaemonState>) -> Self {
        Self { state }
    }
}

#[allow(clippy::needless_pass_by_value)]
fn rpc_err(msg: impl ToString) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32000, msg.to_string(), None::<()>)
}

#[jsonrpsee::core::async_trait]
impl AegisRpcServer for AegisRpcImpl {
    async fn health(&self) -> RpcResult<serde_json::Value> {
        Ok(serde_json::json!({
            "status": "ok",
            "evaluator": env!("CARGO_PKG_VERSION"),
        }))
    }

    async fn evaluate_calls(&self, params: EvaluateCallsParams) -> RpcResult<serde_json::Value> {
        let dec = evaluate(
            params.merkle_root,
            &params.state,
            &params.env,
            &params.cfg,
            &params.calls,
            &params.auths,
        );
        Ok(match dec {
            Decision::Allow(eff) => {
                let mut spend = serde_json::Map::new();
                for (asset, amt) in eff.declared_spend {
                    let key = match asset {
                        policy_core::Asset::Native => "native".to_string(),
                        policy_core::Asset::Token(addr) => format!("{addr:#x}"),
                    };
                    spend.insert(key, serde_json::Value::String(amt.to_string()));
                }
                serde_json::json!({
                    "Allow": {
                        "calls_used": eff.new_state.calls_used,
                        "native_window_spent": eff.new_state.native_window_spent.to_string(),
                        "declared_spend": spend,
                    }
                })
            }
            Decision::SoftFail(r) => serde_json::json!({ "SoftFail": format!("{r:?}") }),
            Decision::Deny(r) => serde_json::json!({ "Deny": format!("{r:?}") }),
        })
    }

    async fn compile_policy(&self, params: CompilePolicyParams) -> RpcResult<serde_json::Value> {
        let compiled = compile_toml(&params.toml, params.account, params.hard_caps.as_ref()).map_err(rpc_err)?;
        serde_json::to_value(compiled).map_err(rpc_err)
    }

    async fn explain_policy(&self, params: CompilePolicyParams) -> RpcResult<String> {
        let compiled = compile_toml(&params.toml, params.account, params.hard_caps.as_ref()).map_err(rpc_err)?;
        Ok(explain_policy(&compiled))
    }

    async fn simulate_user_op(&self, req: SimRequest, request_id: Option<String>) -> RpcResult<SimResult> {
        let db = self.state.sim_db.read().await.clone();
        let risk = self.state.risk_ctx.read().await.clone();
        let res = simulate_and_log(&db, &req, &risk, &self.state.audit, None)
            .await
            .map_err(rpc_err)?;
        if let Some(rid) = request_id {
            let _ = self
                .state
                .audit
                .append(AuditRecordInput {
                    chain_id: req.chain_id,
                    account: req.account,
                    source: AuditSource::Daemon,
                    kind: AuditKind::SimulationVerdict,
                    user_op_hash: None,
                    session_id: None,
                    verdict: Some(res.verdict),
                    reason_codes: Some(res.reason_codes.clone()),
                    policy_hash: Some(req.merkle_root),
                    evaluator_version: env!("CARGO_PKG_VERSION").to_string(),
                    trace_digest: Some(res.trace_digest),
                    payload: serde_json::json!({
                        "request_id": rid,
                        "risk_score": res.risk_score,
                        "gas_used": res.gas_used,
                    }),
                })
                .await
                .map_err(rpc_err)?;
        }
        Ok(res)
    }

    async fn verdict_log(&self, limit: Option<i64>) -> RpcResult<Vec<serde_json::Value>> {
        self.state
            .audit
            .recent_records(limit.unwrap_or(50))
            .await
            .map_err(rpc_err)
    }

    async fn campaign_status(&self) -> RpcResult<serde_json::Value> {
        Ok(self.state.campaign_status.read().await.clone())
    }

    async fn wallet_get_capabilities(&self, _account: Address) -> RpcResult<serde_json::Value> {
        Ok(serde_json::json!({
            "0x7a69": {
                "atomicBatch": { "supported": true },
                "paymasterService": { "supported": false }
            }
        }))
    }

    async fn wallet_send_calls(&self, params: WalletSendCallsParams) -> RpcResult<String> {
        let chain_id = u64::from_str_radix(params.chain_id.trim_start_matches("0x"), 16).unwrap_or(31337);
        let batch_id = format!("0x{}", hex::encode(rand::random::<[u8; 16]>()));
        let risk = self.state.risk_ctx.read().await.clone();
        let destinations: Vec<Address> = params.calls.iter().map(|c| c.to).collect();
        let total_native_out = params
            .calls
            .iter()
            .fold(U256::ZERO, |acc, c| acc.saturating_add(c.value.unwrap_or(U256::ZERO)));
        let risk_rep = score_risk(
            &risk,
            &TraceSignals {
                destinations,
                recipients: Vec::new(),
                total_native_out,
                has_delegatecall_below: false,
                has_selfdestruct_below: false,
                has_create_below: false,
                unexpected_sstore_in_account: false,
                unexpected_approval: false,
                unknown_code_age_targets: Vec::new(),
                unverified_proxy_targets: Vec::new(),
                temporal_flip: false,
            },
        );
        let batch_hash = keccak256(batch_id.as_bytes());
        let verdict = if risk_rep.score >= 80 {
            VerdictKind::Deny
        } else if risk_rep.score >= 50 {
            VerdictKind::AllowWithWarnings
        } else {
            VerdictKind::Allow
        };
        let _ = self
            .state
            .audit
            .append(AuditRecordInput {
                chain_id,
                account: params.from,
                source: AuditSource::Daemon,
                kind: AuditKind::UseropSubmitted,
                user_op_hash: Some(batch_hash),
                session_id: None,
                verdict: Some(verdict),
                reason_codes: None,
                policy_hash: None,
                evaluator_version: env!("CARGO_PKG_VERSION").to_string(),
                trace_digest: None,
                payload: serde_json::json!({
                    "request_id": batch_id,
                    "callCount": params.calls.len(),
                    "risk_score": risk_rep.score,
                    "risk_factors": risk_rep.factors,
                }),
            })
            .await
            .map_err(rpc_err)?;

        let rec = serde_json::json!({
            "status": if verdict == VerdictKind::Deny { "REJECTED" } else { "SIMULATED_STATIC_ONLY" },
            "verdict": verdict,
            "riskModel": "static_destination_and_value_only",
            "bundlerSubmitted": false,
            "riskScore": risk_rep.score,
            "version": params.version,
            "chainId": params.chain_id,
            "from": format!("{:#x}", params.from),
            "callCount": params.calls.len(),
        });
        self.state.wallet_batches.write().await.insert(batch_id.clone(), rec);
        Ok(batch_id)
    }

    async fn wallet_get_calls_status(&self, batch_id: String) -> RpcResult<serde_json::Value> {
        self.state
            .wallet_batches
            .read()
            .await
            .get(&batch_id)
            .cloned()
            .ok_or_else(|| rpc_err("unknown batch id"))
    }
}

#[must_use]
pub fn load_or_create_bearer_token() -> String {
    if let Ok(entry) = keyring::Entry::new("aegisd", "rpc-bearer-token") {
        if let Ok(tok) = entry.get_password() {
            return tok;
        }
        let tok = hex::encode(rand::random::<[u8; 32]>());
        let _ = entry.set_password(&tok);
        return tok;
    }
    hex::encode(rand::random::<[u8; 32]>())
}

#[derive(Clone)]
struct BearerAuthLayer {
    expected_header: Arc<String>,
}

impl<S> Layer<S> for BearerAuthLayer {
    type Service = BearerAuthService<S>;
    fn layer(&self, inner: S) -> Self::Service {
        BearerAuthService {
            inner,
            expected_header: Arc::clone(&self.expected_header),
        }
    }
}

#[derive(Clone)]
struct BearerAuthService<S> {
    inner: S,
    expected_header: Arc<String>,
}

impl<S, B> Service<http::Request<B>> for BearerAuthService<S>
where
    S: Service<http::Request<B>, Response = HttpResponse> + Clone + Send + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
{
    type Response = HttpResponse;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        let authorized = req
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == self.expected_header.as_str());
        if !authorized {
            return Box::pin(async {
                Ok(http::Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(HttpBody::from("unauthorized"))
                    .unwrap_or_else(|_| http::Response::new(HttpBody::from("unauthorized"))))
            });
        }
        let fut = self.inner.call(req);
        Box::pin(fut)
    }
}

/// Starts the bearer-authenticated HTTP JSON-RPC server on `addr`.
///
/// # Errors
/// Returns an error if binding or starting the server fails.
pub async fn start_http_server(
    addr: &str,
    state: Arc<AegisDaemonState>,
) -> anyhow::Result<(std::net::SocketAddr, ServerHandle)> {
    let expected = Arc::new(format!("Bearer {}", state.bearer_token));
    let http_mw = tower::ServiceBuilder::new().layer(BearerAuthLayer {
        expected_header: expected,
    });
    let server = Server::builder().set_http_middleware(http_mw).build(addr).await?;
    let local_addr = server.local_addr()?;
    let handle = server.start(AegisRpcImpl::new(state).into_rpc());
    Ok((local_addr, handle))
}

/// Starts local IPC JSON-RPC listener (Windows named pipe `\\.\pipe\aegisd` or Unix socket) per PRD 7.7.
#[must_use]
pub fn spawn_ipc_server(pipe_or_sock_path: String, state: Arc<AegisDaemonState>) -> tokio::task::JoinHandle<()> {
    let methods: jsonrpsee::server::Methods = AegisRpcImpl::new(state).into_rpc().into();
    tokio::spawn(async move {
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;
            while let Ok(server) = ServerOptions::new().create(&pipe_or_sock_path) {
                if server.connect().await.is_err() {
                    break;
                }
                let m = methods.clone();
                tokio::spawn(async move {
                    let (rd, mut wr) = tokio::io::split(server);
                    let mut lines = BufReader::new(rd).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let resp_str = match m.raw_json_request(&line, 1).await {
                            Ok((raw, _)) => raw.get().to_string(),
                            Err(e) => serde_json::json!({"jsonrpc":"2.0","error":{"code":-32700,"message":e.to_string()}}).to_string(),
                        };
                        if wr.write_all(format!("{resp_str}\n").as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&pipe_or_sock_path);
            if let Ok(listener) = tokio::net::UnixListener::bind(&pipe_or_sock_path) {
                while let Ok((stream, _)) = listener.accept().await {
                    let m = methods.clone();
                    tokio::spawn(async move {
                        let (rd, mut wr) = stream.into_split();
                        let mut lines = BufReader::new(rd).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            let resp_str = match m.raw_json_request(&line, 1).await {
                                Ok((raw, _)) => raw.get().to_string(),
                                Err(e) => serde_json::json!({"jsonrpc":"2.0","error":{"code":-32700,"message":e.to_string()}}).to_string(),
                            };
                            if wr.write_all(format!("{resp_str}\n").as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    })
}

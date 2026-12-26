use anyhow::{Context, Result};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use openmft_core::{AuditLedger, OpenMftConfig};
use openmft_crypto::x509_ops::{self, CertificateInfo};
use openmft_migrate::LegacyVendor;
use rust_embed::Embed;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{info, warn};

#[derive(Embed)]
#[folder = "assets/"]
struct Assets;

#[derive(Clone)]
pub struct UiState {
    pub config: Arc<OpenMftConfig>,
    pub ledger: AuditLedger,
}

pub struct UiServerHandle {
    pub local_addr: SocketAddr,
    pub task: tokio::task::JoinHandle<()>,
}

pub fn ui_router(state: UiState) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/api/overview", get(api_overview))
        .route("/api/audit", get(api_audit_list))
        .route("/api/audit/verify", post(api_audit_verify))
        .route("/api/compliance/export", get(api_compliance_export))
        .route("/api/partners", get(api_partners))
        .route("/api/workflows", get(api_workflows))
        .route("/api/migrate", post(api_migrate))
        .route("/api/edi/inspect", post(api_edi_inspect))
        .with_state(state)
}

pub async fn start_ui_server(
    config: Arc<OpenMftConfig>,
    ledger: AuditLedger,
) -> Result<UiServerHandle> {
    let listener = TcpListener::bind(&config.ui.listen_addr)
        .await
        .with_context(|| format!("failed to bind Web Ops UI on {}", config.ui.listen_addr))?;
    let local_addr = listener.local_addr()?;
    info!(%local_addr, "OpenMFT Web Ops Console listening");

    let app = ui_router(UiState { config, ledger });
    let task = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            warn!("UI server exited: {e}");
        }
    });

    Ok(UiServerHandle { local_addr, task })
}

fn check_auth(state: &UiState, headers: &HeaderMap) -> Result<(), StatusCode> {
    let Some(expected) = &state.config.ui.api_token else {
        return Ok(());
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    if provided == Some(expected.as_str()) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn serve_index() -> Response {
    match Assets::get("index.html") {
        Some(content) => Html(String::from_utf8_lossy(&content.data).to_string()).into_response(),
        None => (StatusCode::NOT_FOUND, "embedded UI missing").into_response(),
    }
}

/// Read current process RSS memory in megabytes on Linux (zero dependencies).
pub fn current_rss_mb() -> Option<f64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let rss_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    let bytes = rss_pages * 4096;
    Some(((bytes as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0)
}

async fn api_overview(State(state): State<UiState>, headers: HeaderMap) -> Response {
    if let Err(code) = check_auth(&state, &headers) {
        return code.into_response();
    }
    let stats = match state.ledger.stats() {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let chain = match state.ledger.verify_chain() {
        Ok(c) => c,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    Json(serde_json::json!({
        "product": "OpenMFT",
        "version": env!("CARGO_PKG_VERSION"),
        "node_id": state.config.node_id,
        "rss_mb": current_rss_mb(),
        "endpoints": {
            "sftp": if state.config.sftp.enabled { Some(&state.config.sftp.listen_addr) } else { None },
            "as2": if state.config.as2.enabled { Some(format!("{}{}", state.config.as2.listen_addr, state.config.as2.endpoint_path)) } else { None },
            "ui": &state.config.ui.listen_addr,
        },
        "partners_count": state.config.partners.len(),
        "workflows_count": state.config.workflows.len(),
        "stats": stats,
        "chain": chain,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
    protocol: Option<String>,
    partner: Option<String>,
}

async fn api_audit_list(
    State(state): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Response {
    if let Err(code) = check_auth(&state, &headers) {
        return code.into_response();
    }
    let limit = q.limit.unwrap_or(100).min(500);
    let proto = q.protocol.as_deref().filter(|s| !s.is_empty());
    let partner = q.partner.as_deref().filter(|s| !s.is_empty());
    match state.ledger.list_recent(limit, proto, partner) {
        Ok(events) => Json(events).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn api_audit_verify(State(state): State<UiState>, headers: HeaderMap) -> Response {
    if let Err(code) = check_auth(&state, &headers) {
        return code.into_response();
    }
    match state.ledger.verify_chain() {
        Ok(report) => Json(report).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn api_compliance_export(State(state): State<UiState>, headers: HeaderMap) -> Response {
    if let Err(code) = check_auth(&state, &headers) {
        return code.into_response();
    }
    match state.ledger.export_compliance_bundle(&state.config.node_id) {
        Ok(bundle) => {
            let body = serde_json::to_string_pretty(&bundle).unwrap_or_default();
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/json"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"openmft_compliance_bundle.json\"",
                    ),
                ],
                body,
            )
                .into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Serialize)]
struct PartnerView {
    id: String,
    name: String,
    enabled: bool,
    as2_id: Option<String>,
    as2_url: Option<String>,
    sftp_username: Option<String>,
    as2_sign: bool,
    as2_encrypt: bool,
    certificate: Option<CertificateInfo>,
}

async fn api_partners(State(state): State<UiState>, headers: HeaderMap) -> Response {
    if let Err(code) = check_auth(&state, &headers) {
        return code.into_response();
    }
    let list: Vec<PartnerView> = state
        .config
        .partners
        .iter()
        .map(|p| {
            let cert_info = p
                .as2_cert_path
                .as_ref()
                .and_then(|path| x509_ops::inspect_certificate(path).ok());
            PartnerView {
                id: p.id.clone(),
                name: p.name.clone(),
                enabled: p.enabled,
                as2_id: p.as2_id.clone(),
                as2_url: p.as2_url.clone(),
                sftp_username: p.sftp_username.clone(),
                as2_sign: p.as2_sign,
                as2_encrypt: p.as2_encrypt,
                certificate: cert_info,
            }
        })
        .collect();
    Json(list).into_response()
}

async fn api_workflows(State(state): State<UiState>, headers: HeaderMap) -> Response {
    if let Err(code) = check_auth(&state, &headers) {
        return code.into_response();
    }
    let runs = state.ledger.list_workflow_runs(50).unwrap_or_default();
    Json(serde_json::json!({
        "workflows": state.config.workflows,
        "runs": runs,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct MigrateApiRequest {
    vendor: LegacyVendor,
    xml: String,
}

async fn api_migrate(
    State(state): State<UiState>,
    headers: HeaderMap,
    Json(req): Json<MigrateApiRequest>,
) -> Response {
    if let Err(code) = check_auth(&state, &headers) {
        return code.into_response();
    }
    match openmft_migrate::migrate_xml(req.vendor, &req.xml) {
        Ok(res) => Json(serde_json::json!({
            "report": res.report,
            "yaml": res.yaml,
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct EdiInspectRequest {
    payload: String,
}

async fn api_edi_inspect(
    State(state): State<UiState>,
    headers: HeaderMap,
    Json(req): Json<EdiInspectRequest>,
) -> Response {
    if let Err(code) = check_auth(&state, &headers) {
        return code.into_response();
    }
    let res = openmft_edi::inspect_edi(req.payload.as_bytes());
    Json(res).into_response()
}

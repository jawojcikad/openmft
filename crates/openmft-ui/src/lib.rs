use anyhow::{Context, Result};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as HyperBuilder;
use openmft_core::{AuditLedger, ChainVerificationReport, IpRateLimiter, OpenMftConfig};
use openmft_crypto::tls_ops;
use openmft_crypto::x509_ops::{self, CertificateInfo};
use openmft_migrate::LegacyVendor;
use rust_embed::Embed;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tower::Service;
use tracing::{info, warn};

const MAX_CONCURRENT_UI_TLS: usize = 256;
const UI_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UI_HTTP1_HEADER_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Embed)]
#[folder = "assets/"]
struct Assets;

#[derive(Clone)]
pub struct UiState {
    pub config: Arc<OpenMftConfig>,
    pub ledger: AuditLedger,
    pub last_chain_report: Arc<RwLock<ChainVerificationReport>>,
    pub auth_limiter: IpRateLimiter,
}

impl UiState {
    pub fn new(config: Arc<OpenMftConfig>, ledger: AuditLedger) -> Self {
        let initial_report = ledger.verify_chain().unwrap_or(ChainVerificationReport {
            valid: false,
            total_events: 0,
            first_broken_seq: None,
            reason: Some("initial verification failed".into()),
            head_hash: String::new(),
            verified_at: chrono::Utc::now().to_rfc3339(),
        });
        let auth_limiter = IpRateLimiter::new(
            config.ui.auth_rate_limit_per_min,
            config.ui.auth_rate_limit_burst,
        );
        Self {
            config,
            ledger,
            last_chain_report: Arc::new(RwLock::new(initial_report)),
            auth_limiter,
        }
    }
}

pub struct UiServerHandle {
    pub local_addr: SocketAddr,
    pub tls_enabled: bool,
    pub task: tokio::task::JoinHandle<()>,
}

async fn security_headers_middleware(req: axum::extract::Request, next: Next) -> Response {
    // Defense-in-depth CSRF protection: reject cross-site state-changing browser requests
    if req.method() != axum::http::Method::GET
        && req.method() != axum::http::Method::HEAD
        && let Some(site) = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
        && site.eq_ignore_ascii_case("cross-site")
    {
        return (StatusCode::FORBIDDEN, "Cross-site POST request blocked").into_response();
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
        ),
    );
    resp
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
        .layer(middleware::from_fn(security_headers_middleware))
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

    let tls_acceptor = if let Some(tls) = &config.ui.tls {
        Some(tls_ops::build_tls_acceptor(
            &tls.cert_path,
            &tls.key_path,
            tls.min_tls13,
        )?)
    } else {
        None
    };
    let tls_enabled = tls_acceptor.is_some();

    info!(
        %local_addr,
        tls = tls_enabled,
        "OpenMFT Web Ops Console listening"
    );

    let app = ui_router(UiState::new(config, ledger));
    let task = if let Some(acceptor) = tls_acceptor {
        tokio::spawn(async move {
            let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UI_TLS));
            loop {
                let (tcp_stream, peer_addr) = match listener.accept().await {
                    Ok(conn) => conn,
                    Err(e) => {
                        warn!("UI TCP accept error: {e}");
                        continue;
                    }
                };
                let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                    warn!(%peer_addr, "UI TLS connection rejected: concurrency cap reached");
                    drop(tcp_stream);
                    continue;
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let tls_stream = match tokio::time::timeout(
                        UI_TLS_HANDSHAKE_TIMEOUT,
                        acceptor.accept(tcp_stream),
                    )
                    .await
                    {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            warn!(%peer_addr, "UI TLS handshake failed: {e}");
                            return;
                        }
                        Err(_) => {
                            warn!(%peer_addr, "UI TLS handshake timed out");
                            return;
                        }
                    };
                    let io = TokioIo::new(tls_stream);
                    let service = hyper::service::service_fn(
                        move |mut req: hyper::Request<hyper::body::Incoming>| {
                            req.extensions_mut().insert(ConnectInfo(peer_addr));
                            let mut svc = app.clone();
                            async move { svc.call(req).await }
                        },
                    );
                    let mut builder = HyperBuilder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(UI_HTTP1_HEADER_TIMEOUT);
                    if let Err(e) = builder.serve_connection(io, service).await {
                        warn!(%peer_addr, "UI TLS HTTP error: {e}");
                    }
                });
            }
        })
    } else {
        tokio::spawn(async move {
            if let Err(e) = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            {
                warn!("UI server exited: {e}");
            }
        })
    };

    Ok(UiServerHandle {
        local_addr,
        tls_enabled,
        task,
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn check_auth(
    state: &UiState,
    extensions: &Extensions,
    headers: &HeaderMap,
) -> Result<(), Response> {
    let Some(expected) = &state.config.ui.api_token else {
        return Ok(());
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    if let Some(tok) = provided
        && constant_time_eq(tok.as_bytes(), expected.as_bytes())
    {
        return Ok(());
    }
    if let Some(ConnectInfo(addr)) = extensions.get::<ConnectInfo<SocketAddr>>() {
        let rl = state.auth_limiter.check(addr.ip());
        if !rl.allowed {
            let mut hdrs = HeaderMap::new();
            if let Ok(v) = HeaderValue::from_str(&rl.retry_after_secs.to_string()) {
                hdrs.insert("retry-after", v);
            }
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                hdrs,
                "Too many failed authentication attempts",
            )
                .into_response());
        }
    }
    Err(StatusCode::UNAUTHORIZED.into_response())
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

async fn api_overview(
    State(state): State<UiState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&state, &extensions, &headers) {
        return resp;
    }
    let stats = match state.ledger.stats() {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let chain = state
        .last_chain_report
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| ChainVerificationReport {
            valid: false,
            total_events: 0,
            first_broken_seq: None,
            reason: Some("lock poisoned".into()),
            head_hash: String::new(),
            verified_at: chrono::Utc::now().to_rfc3339(),
        });

    Json(serde_json::json!({
        "product": "OpenMFT",
        "version": env!("CARGO_PKG_VERSION"),
        "node_id": state.config.node_id,
        "rss_mb": current_rss_mb(),
        "tls": {
            "as2": state.config.as2.tls.is_some(),
            "ui": state.config.ui.tls.is_some(),
        },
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
    extensions: Extensions,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Response {
    if let Err(resp) = check_auth(&state, &extensions, &headers) {
        return resp;
    }
    let limit = q.limit.unwrap_or(100).min(500);
    let proto = q.protocol.as_deref().filter(|s| !s.is_empty());
    let partner = q.partner.as_deref().filter(|s| !s.is_empty());
    match state.ledger.list_recent(limit, proto, partner) {
        Ok(events) => Json(events).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn api_audit_verify(
    State(state): State<UiState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&state, &extensions, &headers) {
        return resp;
    }
    // Offload full-chain cryptographic verification off Tokio I/O workers
    let ledger = state.ledger.clone();
    match tokio::task::spawn_blocking(move || ledger.verify_chain()).await {
        Ok(Ok(report)) => {
            if let Ok(mut guard) = state.last_chain_report.write() {
                *guard = report.clone();
            }
            Json(report).into_response()
        }
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn api_compliance_export(
    State(state): State<UiState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&state, &extensions, &headers) {
        return resp;
    }
    let ledger = state.ledger.clone();
    let node_id = state.config.node_id.clone();
    match tokio::task::spawn_blocking(move || ledger.export_compliance_bundle(&node_id)).await {
        Ok(Ok(bundle)) => {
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
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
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

async fn api_partners(
    State(state): State<UiState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&state, &extensions, &headers) {
        return resp;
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

async fn api_workflows(
    State(state): State<UiState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&state, &extensions, &headers) {
        return resp;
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
    extensions: Extensions,
    headers: HeaderMap,
    Json(req): Json<MigrateApiRequest>,
) -> Response {
    if let Err(resp) = check_auth(&state, &extensions, &headers) {
        return resp;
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
    extensions: Extensions,
    headers: HeaderMap,
    Json(req): Json<EdiInspectRequest>,
) -> Response {
    if let Err(resp) = check_auth(&state, &extensions, &headers) {
        return resp;
    }
    let res = openmft_edi::inspect_edi(req.payload.as_bytes());
    Json(res).into_response()
}

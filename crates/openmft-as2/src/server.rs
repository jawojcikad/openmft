use crate::mime;
use anyhow::{Context, Result};
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use chrono::Utc;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as HyperBuilder;
use openmft_core::{
    As2CommitOutcome, AuditLedger, EventBus, IpConnectionTracker, IpRateLimiter, MftEvent,
    NewAuditEvent, OpenMftConfig,
};
use openmft_crypto::{cms_ops, sha256_hex, tls_ops, x509_ops};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tower::Service;
use tracing::{info, warn};

const MAX_CONCURRENT_TLS_CONNECTIONS: usize = 512;
const MAX_CONCURRENT_AS2_PER_IP: usize = 32;
/// Caps concurrent 64 MiB body reads + CMS crypto workers globally AND per-IP so a single IP
/// cannot starve global AS2 body slots via slow-POST connections.
const MAX_CONCURRENT_AS2_BODIES: usize = 8;
const MAX_CONCURRENT_AS2_BODIES_PER_IP: usize = 2;
const AS2_BODY_SLOT_WAIT: Duration = Duration::from_secs(5);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const AS2_BODY_READ_TIMEOUT: Duration = Duration::from_secs(60);
const AS2_BODY_CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const AS2_MAX_CONN_LIFETIME: Duration = Duration::from_secs(180);
const HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP2_MAX_CONCURRENT_STREAMS: u32 = 16;

#[derive(Clone)]
pub struct As2State {
    pub config: Arc<OpenMftConfig>,
    pub ledger: AuditLedger,
    pub events: EventBus,
    pub rate_limiter: IpRateLimiter,
    pub body_sem: Arc<Semaphore>,
    pub per_ip_bodies: IpConnectionTracker,
    /// Serializes filename allocation + atomic SQLite commit + hard_link reveal so uncommitted
    /// or replayed payloads NEVER appear as non-dot files in `partner_inbox`.
    pub inbox_commit_lock: Arc<tokio::sync::Mutex<()>>,
}

impl As2State {
    pub fn new(config: Arc<OpenMftConfig>, ledger: AuditLedger, events: EventBus) -> Self {
        let rate_limiter = IpRateLimiter::new(
            config.as2.rate_limit_per_min,
            config.as2.rate_limit_burst,
        );
        Self {
            config,
            ledger,
            events,
            rate_limiter,
            body_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_AS2_BODIES)),
            per_ip_bodies: IpConnectionTracker::new(MAX_CONCURRENT_AS2_BODIES_PER_IP),
            inbox_commit_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}

/// RAII cleanup guard for staged `.tmp.<uuid>` AS2 files so async cancellation (client disconnect,
/// HTTP/2 stream reset, or `AS2_MAX_CONN_LIFETIME`) never leaks orphaned staging files on disk.
struct StagedTempFileGuard(Option<std::path::PathBuf>);

impl StagedTempFileGuard {
    fn new(path: std::path::PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for StagedTempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn_blocking(move || {
                    let _ = std::fs::remove_file(&p);
                });
            } else {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

async fn record_audit_async(ledger: &AuditLedger, ev: NewAuditEvent) {
    let l = ledger.clone();
    let _ = tokio::task::spawn_blocking(move || l.record(ev)).await;
}

enum BodyReadError {
    TooLarge,
    TimedOut,
    StreamError,
}

/// Incrementally read an HTTP body enforcing BOTH a hard byte limit AND per-chunk idle timeout +
/// overall deadline so stalled slow-POST requests release body/crypto slots within 10 seconds.
async fn read_body_bounded_with_idle_timeout(
    mut body: Body,
    max_bytes: usize,
    total_timeout: Duration,
    chunk_idle_timeout: Duration,
) -> std::result::Result<Vec<u8>, BodyReadError> {
    use hyper::body::Body as HyperBody;

    let deadline = tokio::time::Instant::now() + total_timeout;
    let mut out = Vec::new();
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(BodyReadError::TimedOut);
        }
        let step_wait = chunk_idle_timeout.min(deadline - now);
        let frame_fut = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx));
        match tokio::time::timeout(step_wait, frame_fut).await {
            Ok(Some(Ok(frame))) => {
                if let Some(chunk) = frame.data_ref() {
                    if out.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(BodyReadError::TooLarge);
                    }
                    out.extend_from_slice(chunk);
                }
            }
            Ok(Some(Err(_))) => return Err(BodyReadError::StreamError),
            Ok(None) => return Ok(out),
            Err(_) => return Err(BodyReadError::TimedOut),
        }
    }
}

pub struct As2ServerHandle {
    pub local_addr: SocketAddr,
    pub tls_enabled: bool,
    pub task: tokio::task::JoinHandle<()>,
}

async fn as2_rate_limit_middleware(
    State(state): State<As2State>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    // Enforce per-IP token-bucket rate limiting across ALL methods & routes (including 404/405)
    // BEFORE reading any request body into RAM!
    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        let rl = state.rate_limiter.check(addr.ip());
        if !rl.allowed {
            let mut resp_hdrs = HeaderMap::new();
            if let Ok(v) = HeaderValue::from_str(&rl.retry_after_secs.to_string()) {
                resp_hdrs.insert("retry-after", v);
            }
            return (
                StatusCode::TOO_MANY_REQUESTS,
                resp_hdrs,
                "AS2 rate limit exceeded",
            )
                .into_response();
        }
    }
    next.run(req).await
}

pub fn as2_router(state: As2State) -> Router {
    let endpoint = state.config.as2.endpoint_path.clone();
    Router::new()
        .route(&endpoint, post(handle_as2_inbound))
        .fallback(|| async { (StatusCode::NOT_FOUND, "Not Found") })
        .layer(middleware::from_fn_with_state(
            state.clone(),
            as2_rate_limit_middleware,
        ))
        .with_state(state)
}

pub async fn start_as2_server(
    config: Arc<OpenMftConfig>,
    ledger: AuditLedger,
    events: EventBus,
) -> Result<As2ServerHandle> {
    tokio::fs::create_dir_all(&config.as2.inbox_dir).await?;
    let listener = TcpListener::bind(&config.as2.listen_addr)
        .await
        .with_context(|| format!("failed to bind AS2 on {}", config.as2.listen_addr))?;
    let local_addr = listener.local_addr()?;

    let tls_acceptor = if let Some(tls) = &config.as2.tls {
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
        endpoint = %config.as2.endpoint_path,
        tls = tls_enabled,
        "OpenMFT AS2 gateway listening"
    );

    let app = as2_router(As2State::new(config, ledger, events));

    let task = tokio::spawn(async move {
        let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TLS_CONNECTIONS));
        let per_ip_conns = IpConnectionTracker::new(MAX_CONCURRENT_AS2_PER_IP);
        loop {
            let (tcp_stream, peer_addr) = match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    warn!("AS2 TCP accept error: {e}");
                    // Brief backoff defeats 100% CPU spin loops on transient EMFILE/ENFILE errors
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Some(ip_guard) = per_ip_conns.try_acquire(peer_addr.ip()) else {
                warn!(%peer_addr, "AS2 connection rejected: per-IP concurrency cap reached");
                drop(tcp_stream);
                continue;
            };
            let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                warn!(%peer_addr, "AS2 connection rejected: global concurrency cap reached");
                drop(ip_guard);
                drop(tcp_stream);
                continue;
            };
            let acceptor = tls_acceptor.clone();
            let app = app.clone();
            tokio::spawn(async move {
                let _ip_guard = ip_guard;
                let _permit = permit;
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
                    .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);
                builder
                    .http2()
                    .timer(TokioTimer::new())
                    .max_concurrent_streams(HTTP2_MAX_CONCURRENT_STREAMS)
                    .keep_alive_interval(HTTP2_KEEPALIVE_INTERVAL)
                    .keep_alive_timeout(HTTP2_KEEPALIVE_TIMEOUT);

                if let Some(acceptor) = acceptor {
                    let tls_stream = match tokio::time::timeout(
                        TLS_HANDSHAKE_TIMEOUT,
                        acceptor.accept(tcp_stream),
                    )
                    .await
                    {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            warn!(%peer_addr, "AS2 TLS handshake failed: {e}");
                            return;
                        }
                        Err(_) => {
                            warn!(%peer_addr, "AS2 TLS handshake timed out");
                            return;
                        }
                    };
                    match tokio::time::timeout(
                        AS2_MAX_CONN_LIFETIME,
                        builder.serve_connection(TokioIo::new(tls_stream), service),
                    )
                    .await
                    {
                        Ok(Err(e)) => warn!(%peer_addr, "AS2 TLS HTTP error: {e}"),
                        Err(_) => warn!(%peer_addr, "AS2 TLS connection lifetime limit reached"),
                        Ok(Ok(())) => {}
                    }
                } else {
                    match tokio::time::timeout(
                        AS2_MAX_CONN_LIFETIME,
                        builder.serve_connection(TokioIo::new(tcp_stream), service),
                    )
                    .await
                    {
                        Ok(Err(e)) => warn!(%peer_addr, "AS2 HTTP error: {e}"),
                        Err(_) => warn!(%peer_addr, "AS2 HTTP connection lifetime limit reached"),
                        Ok(Ok(())) => {}
                    }
                }
            });
        }
    });

    Ok(As2ServerHandle {
        local_addr,
        tls_enabled,
        task,
    })
}

async fn handle_as2_inbound(
    State(state): State<As2State>,
    extensions: Extensions,
    headers: HeaderMap,
    raw_body: Body,
) -> Response {
    // 1. Validate mandatory RFC 4130 headers & known enabled partner BEFORE reading body!
    let as2_from = header_str(&headers, "as2-from")
        .map(|s| mime::sanitize_header_value(s.trim_matches('"')))
        .unwrap_or_default();
    let as2_to = header_str(&headers, "as2-to")
        .map(|s| mime::sanitize_header_value(s.trim_matches('"')))
        .unwrap_or_default();
    let Some(message_id) = header_str(&headers, "message-id")
        .map(|s| mime::sanitize_header_value(&s))
        .filter(|s| !s.is_empty())
    else {
        return (StatusCode::BAD_REQUEST, "Missing mandatory AS2 Message-ID header").into_response();
    };
    let content_type = header_str(&headers, "content-type")
        .unwrap_or_else(|| "application/octet-stream".into());
    let dno = header_str(&headers, "disposition-notification-options").unwrap_or_default();
    let wants_signed_mdn = dno.to_ascii_lowercase().contains("pkcs7-signature");

    if as2_from.is_empty() || as2_to.is_empty() {
        return (StatusCode::BAD_REQUEST, "Missing AS2-From or AS2-To header").into_response();
    }
    if as2_to != state.config.as2.local_as2_id {
        return (
            StatusCode::FORBIDDEN,
            format!("AS2-To '{as2_to}' does not match local AS2 ID"),
        )
            .into_response();
    }

    let Some(partner) = state.config.find_partner_by_as2_id(&as2_from).cloned() else {
        record_audit_async(
            &state.ledger,
            NewAuditEvent {
                protocol: "as2".into(),
                action: "receive".into(),
                direction: "inbound".into(),
                partner_id: Some(as2_from.clone()),
                filename: None,
                bytes: None,
                sha256: None,
                mic: None,
                mdn_status: Some("failed/unknown-partner".into()),
                status: "rejected".into(),
                detail: serde_json::json!({"message_id": message_id, "reason": "unknown AS2-From"}),
            },
        )
        .await;
        return (StatusCode::FORBIDDEN, "Unknown AS2 trading partner").into_response();
    };

    if !partner.enabled {
        return (StatusCode::FORBIDDEN, "Trading partner disabled").into_response();
    }

    // 3. Acquire a per-IP body slot BEFORE acquiring a global slot so one IP cannot
    // starve all 8 global AS2 body/crypto permits for other trading partners!
    let _ip_body_guard = if let Some(ConnectInfo(addr)) = extensions.get::<ConnectInfo<SocketAddr>>()
    {
        match state.per_ip_bodies.try_acquire(addr.ip()) {
            Some(g) => Some(g),
            None => {
                let mut hdrs = HeaderMap::new();
                hdrs.insert("retry-after", HeaderValue::from_static("2"));
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    hdrs,
                    "Too many concurrent AS2 uploads from this IP",
                )
                    .into_response();
            }
        }
    } else {
        None
    };

    let body_permit = match tokio::time::timeout(
        AS2_BODY_SLOT_WAIT,
        state.body_sem.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        _ => {
            let mut hdrs = HeaderMap::new();
            hdrs.insert("retry-after", HeaderValue::from_static("2"));
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                hdrs,
                "AS2 gateway busy; retry shortly",
            )
                .into_response();
        }
    };

    // 4. Read bounded request body with BOTH per-chunk idle timeout (10s) and overall deadline (60s)
    let max_bytes = state.config.as2.max_message_bytes;
    let body_vec = match read_body_bounded_with_idle_timeout(
        raw_body,
        max_bytes,
        AS2_BODY_READ_TIMEOUT,
        AS2_BODY_CHUNK_IDLE_TIMEOUT,
    )
    .await
    {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "AS2 payload exceeds maximum allowed size",
            )
                .into_response();
        }
        Err(BodyReadError::TimedOut) => {
            return (StatusCode::REQUEST_TIMEOUT, "AS2 body read timed out").into_response();
        }
        Err(BodyReadError::StreamError) => {
            return (StatusCode::BAD_REQUEST, "AS2 body stream interrupted").into_response();
        }
    };

    // Offload CPU-heavy CMS decryption, S/MIME signature verification, EDI inspection, and MDN signing
    // off Tokio I/O worker threads via `spawn_blocking`.
    let cfg_clone = state.config.clone();
    let partner_clone = partner.clone();
    let msg_id_clone = message_id.clone();
    let ct_clone = content_type.clone();

    let ledger_crypto = state.ledger.clone();
    let crypto_res = tokio::task::spawn_blocking(move || {
        process_as2_crypto(
            &cfg_clone,
            &ledger_crypto,
            &partner_clone,
            &msg_id_clone,
            &ct_clone,
            body_vec,
            wants_signed_mdn,
        )
    })
    .await;
    drop(body_permit);
    drop(_ip_body_guard);

    let processed = match crypto_res {
        Ok(Ok(p)) => p,
        Ok(Err(reason)) => {
            return as2_error_response(&state, &partner.id, &message_id, &reason).await;
        }
        Err(join_err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("AS2 crypto worker failed: {join_err}"),
            )
                .into_response();
        }
    };

    // 5. Stage payload ONLY in a hidden `.tmp.<uuid>` file (invisible to FolderWatch, Schedule,
    // and external pollers) BEFORE running the atomic SQLite commit so rejected/replayed payloads
    // NEVER appear as visible files in `partner_inbox`!
    let safe_fname = processed
        .extracted_filename
        .map(|s| sanitize_filename(&s))
        .unwrap_or_else(|| format!("as2_{}.dat", Utc::now().format("%Y%m%d_%H%M%S_%3f")));

    let partner_inbox = state.config.as2.inbox_dir.join(&partner.id);
    if let Err(e) = tokio::fs::create_dir_all(&partner_inbox).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("inbox mkdir: {e}")).into_response();
    }
    let tmp_path = partner_inbox.join(format!(".tmp.{}", uuid::Uuid::new_v4().simple()));
    let mut tmp_guard = StagedTempFileGuard::new(tmp_path.clone());
    {
        use tokio::io::AsyncWriteExt;
        let mut f = match tokio::fs::File::create(&tmp_path).await {
            Ok(f) => f,
            Err(e) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, format!("inbox create: {e}"))
                    .into_response();
            }
        };
        if let Err(e) = f.write_all(&processed.payload_bytes).await {
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("inbox write: {e}"))
                .into_response();
        }
        if let Err(e) = f.sync_all().await {
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("inbox fsync: {e}"))
                .into_response();
        }
    }

    // 6. Serialize filename selection + single atomic `BEGIN IMMEDIATE` SQLite commit
    //    (which hard_links `tmp_path -> out_path` AFTER replay checks and BEFORE `tx.commit()`)
    let commit_guard = state.inbox_commit_lock.lock().await;
    let candidate = partner_inbox.join(&safe_fname);
    let (stored_fname, out_path) = if tokio::fs::try_exists(&candidate).await.unwrap_or(true) {
        let unique = format!(
            "{}_{}",
            Utc::now().format("%Y%m%d_%H%M%S_%3f"),
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let fname = format!("{unique}_{safe_fname}");
        let path = partner_inbox.join(&fname);
        (fname, path)
    } else {
        (safe_fname.clone(), candidate)
    };

    let audit_ev = NewAuditEvent {
        protocol: "as2".into(),
        action: "receive".into(),
        direction: "inbound".into(),
        partner_id: Some(partner.id.clone()),
        filename: Some(stored_fname),
        bytes: Some(processed.payload_bytes.len() as u64),
        sha256: Some(processed.payload_sha256.clone()),
        mic: Some(processed.mic.clone()),
        mdn_status: Some(processed.disposition.clone()),
        status: "ok".into(),
        detail: serde_json::json!({
            "message_id": message_id,
            "encrypted": processed.was_encrypted,
            "signed": processed.was_signed,
            "signed_mdn": processed.signed_mdn,
            "edi_standard": processed.edi_info.standard,
            "edi_valid": processed.edi_info.valid,
            "edi_messages": processed.edi_info.message_types,
            "local_path": out_path,
        }),
    };
    let jobs = AuditLedger::matching_as2_workflow_jobs(&state.config, &partner.id, &out_path);
    let l_commit = state.ledger.clone();
    let pid_commit = partner.id.clone();
    let mid_commit = message_id.clone();
    let digests_commit = processed.replay_digests.clone();
    let burn_envelopes_on_dup_mid = !processed.was_signed || processed.was_encrypted;
    let tmp_commit = tmp_path.clone();
    let out_commit = out_path.clone();
    let commit_res = tokio::task::spawn_blocking(move || {
        l_commit.commit_as2_receive(
            &pid_commit,
            &mid_commit,
            &digests_commit,
            burn_envelopes_on_dup_mid,
            &tmp_commit,
            &out_commit,
            audit_ev,
            &jobs,
        )
    })
    .await;

    match commit_res {
        Ok(Ok(As2CommitOutcome::Committed)) => {
            // `commit_as2_receive` already unlinked `tmp_path` right after `tx.commit()`
            tmp_guard.disarm();
            drop(commit_guard);
        }
        Ok(Ok(As2CommitOutcome::DuplicateMessageId)) => {
            drop(commit_guard);
            let _ = tokio::fs::remove_file(&tmp_path).await;
            tmp_guard.disarm();
            record_audit_async(
                &state.ledger,
                NewAuditEvent {
                    protocol: "as2".into(),
                    action: "receive".into(),
                    direction: "inbound".into(),
                    partner_id: Some(partner.id.clone()),
                    filename: None,
                    bytes: Some(processed.payload_bytes.len() as u64),
                    sha256: Some(processed.payload_sha256.clone()),
                    mic: None,
                    mdn_status: Some("failed/duplicate-message-id".into()),
                    status: "rejected".into(),
                    detail: serde_json::json!({"message_id": message_id, "reason": "duplicate authenticated Message-ID replay rejected"}),
                },
            )
            .await;
            if !processed.was_signed || processed.was_encrypted {
                return (StatusCode::BAD_REQUEST, "AS2 message processing failed").into_response();
            }
            return (StatusCode::CONFLICT, "Duplicate AS2 Message-ID rejected").into_response();
        }
        Ok(Ok(As2CommitOutcome::ReplayedEnvelope)) => {
            drop(commit_guard);
            let _ = tokio::fs::remove_file(&tmp_path).await;
            tmp_guard.disarm();
            record_audit_async(
                &state.ledger,
                NewAuditEvent {
                    protocol: "as2".into(),
                    action: "receive".into(),
                    direction: "inbound".into(),
                    partner_id: Some(partner.id.clone()),
                    filename: None,
                    bytes: Some(processed.payload_bytes.len() as u64),
                    sha256: Some(processed.payload_sha256.clone()),
                    mic: None,
                    mdn_status: Some("failed/replayed-envelope".into()),
                    status: "rejected".into(),
                    detail: serde_json::json!({"message_id": message_id, "reason": "replayed cryptographic AS2 envelope with mutated Message-ID or re-encoding rejected"}),
                },
            )
            .await;
            if !processed.was_signed || processed.was_encrypted {
                return (StatusCode::BAD_REQUEST, "AS2 message processing failed").into_response();
            }
            return (StatusCode::CONFLICT, "Duplicate AS2 envelope rejected").into_response();
        }
        Ok(Err(e)) => {
            drop(commit_guard);
            warn!(partner = %partner.id, %message_id, "AS2 atomic commit failed: {e}");
            let _ = tokio::fs::remove_file(&tmp_path).await;
            tmp_guard.disarm();
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "AS2 audit persistence failed",
            )
                .into_response();
        }
        Err(join_err) => {
            drop(commit_guard);
            warn!(partner = %partner.id, %message_id, "AS2 commit worker failed: {join_err}");
            let _ = tokio::fs::remove_file(&tmp_path).await;
            tmp_guard.disarm();
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "AS2 audit worker failed",
            )
                .into_response();
        }
    }

    // Emit IN_CLOSE_WRITE ONLY AFTER atomic commit + reveal succeed so Linux FolderWatch triggers cleanly
    if let Ok(f) = tokio::fs::OpenOptions::new().append(true).open(&out_path).await {
        drop(f);
    }

    state.events.publish(MftEvent::As2Received {
        partner_id: partner.id,
        message_id,
        local_path: out_path,
        bytes: processed.payload_bytes.len() as u64,
        sha256: processed.payload_sha256,
        mic: processed.mic,
    });

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert("as2-version", HeaderValue::from_static("1.2"));
    if let Ok(v) = HeaderValue::from_str(&state.config.as2.local_as2_id) {
        resp_headers.insert("as2-from", v);
    }
    if let Ok(v) = HeaderValue::from_str(&as2_from) {
        resp_headers.insert("as2-to", v);
    }
    if let Ok(v) = HeaderValue::from_str(&processed.mdn_ct) {
        resp_headers.insert("content-type", v);
    }

    (StatusCode::OK, resp_headers, processed.mdn_body).into_response()
}

struct ProcessedAs2 {
    payload_bytes: Vec<u8>,
    payload_sha256: String,
    extracted_filename: Option<String>,
    mic: String,
    disposition: String,
    mdn_ct: String,
    mdn_body: Vec<u8>,
    was_encrypted: bool,
    was_signed: bool,
    signed_mdn: bool,
    replay_digests: Vec<String>,
    edi_info: openmft_edi::EdiInspection,
}

fn is_mdn_report_content_type(ct: &str) -> bool {
    let lower = ct.to_ascii_lowercase();
    lower.contains("multipart/report") || lower.contains("disposition-notification")
}

fn process_as2_crypto(
    config: &OpenMftConfig,
    ledger: &AuditLedger,
    partner: &openmft_core::PartnerConfig,
    message_id: &str,
    content_type: &str,
    body: Vec<u8>,
    wants_signed_mdn: bool,
) -> std::result::Result<ProcessedAs2, String> {
    if is_mdn_report_content_type(content_type) {
        return Err("MDN report rejected on inbound AS2 data receive endpoint".to_string());
    }
    let local_cert = x509_ops::load_certificate(&config.as2.cert_path).ok();
    let local_key = x509_ops::load_rsa_private_key(&config.as2.key_path).ok();
    let partner_cert = partner
        .as2_cert_path
        .as_ref()
        .and_then(|p| x509_ops::load_certificate(p).ok());

    let mut current_ct = content_type.to_string();
    let mut current_body = body;
    let mut was_encrypted = false;
    let mut was_signed = false;
    let mut replay_digests = Vec::new();

    let must_encrypt = config.as2.require_encryption || partner.as2_encrypt;
    let must_sign = config.as2.require_signature || partner.as2_sign;

    // Layer 1: Decrypt CMS EnvelopedData if encrypted
    if current_ct.to_ascii_lowercase().contains("application/pkcs7-mime")
        || current_ct.to_ascii_lowercase().contains("enveloped-data")
    {
        let key = local_key
            .as_ref()
            .ok_or_else(|| "local AS2 private key missing for decryption".to_string())?;
        let raw_der = if is_probably_der(&current_body) {
            std::mem::take(&mut current_body)
        } else {
            use base64::Engine;
            let body_owned = std::mem::take(&mut current_body);
            let compact: Vec<u8> = body_owned
                .into_iter()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(&compact)
                .map_err(|e| format!("invalid base64 CMS payload: {e}"))?
        };

        let (decrypted, enc_replay_digest) = if let Some(lcert) = local_cert.as_ref() {
            cms_ops::cms_decrypt_for_recipient(&raw_der, lcert, key)
        } else {
            cms_ops::cms_decrypt_with_replay_digest(&raw_der, key)
        }
        .map_err(|e| format!("CMS decryption failed: {e}"))?;
        was_encrypted = true;
        let enc_key = format!("enc:{enc_replay_digest}");
        // Short-circuit replayed encrypted CEKs BEFORE MIME header parsing or RSA signature
        // verification to prevent adaptive chosen-ciphertext timing & status oracles on CBC headers.
        if ledger
            .is_as2_envelope_seen(&enc_key)
            .map_err(|e| format!("AS2 replay lookup failed: {e}"))?
        {
            return Err("replayed encrypted CMS envelope".to_string());
        }
        replay_digests.push(enc_key);

        let Some((inner_hdrs, inner_body)) = mime::split_headers_body(&decrypted) else {
            return Err("decrypted CMS payload missing required MIME headers".to_string());
        };
        let inner_ct = mime::validate_strict_decrypted_mime_headers(inner_hdrs)
            .map_err(|e| format!("invalid decrypted CMS MIME headers: {e}"))?;
        if inner_ct.to_ascii_lowercase().contains("multipart/signed") {
            current_ct = inner_ct;
            current_body = inner_body.to_vec();
        } else {
            current_ct = "application/x-openmft-mime-entity".into();
            current_body = decrypted;
        }
    } else if must_encrypt {
        return Err("policy requires CMS encryption".to_string());
    }

    // Layer 2: Verify multipart/signed if signed
    let (canonical_for_mic, payload_bytes, extracted_filename) =
        if current_ct.to_ascii_lowercase().contains("multipart/signed") {
            let pcert = partner_cert
                .as_ref()
                .ok_or_else(|| "partner certificate not configured for signature verification".to_string())?;
            let (verified_entity, sig_replay_digest) =
                mime::parse_and_verify_multipart_signed_with_replay_digest(
                    &current_ct,
                    &current_body,
                    pcert,
                    was_encrypted,
                )
                .map_err(|e| format!("AS2 signature verification failed: {e}"))?;
            was_signed = true;
            replay_digests.push(format!("sig:{sig_replay_digest}"));
            // Reject reflected signed MDNs (RFC 4130 multipart/report; disposition-notification)
            // so a partner's synchronous signed MDN can never be replayed as an inbound business payload!
            if let Some((hdrs, _)) = mime::split_headers_body(&verified_entity)
                && let Some(inner_ct) = mime::extract_header_value(hdrs, "content-type")
                && is_mdn_report_content_type(&inner_ct)
            {
                return Err(
                    "reflected MDN/disposition-notification report rejected as inbound AS2 payload"
                        .to_string(),
                );
            }
            // Only fall back to raw payload when no MIME headers are present; NEVER silently swallow
            // malformed Base64/UTF-8 MIME decode errors into false positive signed MDNs!
            if mime::split_headers_body(&verified_entity).is_some() {
                let (p, fname) = mime::extract_payload_from_mime_entity(&verified_entity)
                    .map_err(|e| format!("AS2 signed MIME payload decode failed: {e}"))?;
                (verified_entity, p, fname)
            } else {
                (verified_entity.clone(), verified_entity, None)
            }
        } else if current_ct == "application/x-openmft-mime-entity" {
            if must_sign {
                return Err("policy requires S/MIME digital signature".to_string());
            }
            if let Some((hdrs, _)) = mime::split_headers_body(&current_body)
                && let Some(inner_ct) = mime::extract_header_value(hdrs, "content-type")
                && is_mdn_report_content_type(&inner_ct)
            {
                return Err(
                    "MDN/disposition-notification report rejected as inbound AS2 payload"
                        .to_string(),
                );
            }
            let (p, fname) = mime::extract_payload_from_mime_entity(&current_body)
                .map_err(|e| format!("AS2 decrypted MIME payload decode failed: {e}"))?;
            (current_body, p, fname)
        } else {
            if must_sign {
                return Err("policy requires S/MIME digital signature".to_string());
            }
            (current_body.clone(), current_body.clone(), None)
        };

    let mic = mime::compute_mic_sha256(&canonical_for_mic);
    let payload_sha256 = sha256_hex(&payload_bytes);
    let edi_info = openmft_edi::inspect_edi(&payload_bytes);

    let disposition = "automatic-action/MDN-sent-automatically; processed".to_string();
    // Never silently downgrade a partner-requested signed MDN to unsigned while committing the transfer
    let sign_pair = if wants_signed_mdn {
        let cert = local_cert
            .as_ref()
            .ok_or_else(|| "local AS2 certificate missing for requested signed MDN".to_string())?;
        let key = local_key
            .as_ref()
            .ok_or_else(|| "local AS2 private key missing for requested signed MDN".to_string())?;
        Some((cert, key))
    } else {
        None
    };

    let (mdn_ct, mdn_body) = mime::build_mdn(
        message_id,
        &config.as2.local_as2_id,
        &disposition,
        &mic,
        sign_pair,
    )
    .map_err(|e| format!("MDN build error: {e}"))?;

    Ok(ProcessedAs2 {
        payload_bytes,
        payload_sha256,
        extracted_filename,
        mic,
        disposition,
        mdn_ct,
        mdn_body,
        was_encrypted,
        was_signed,
        signed_mdn: sign_pair.is_some(),
        replay_digests,
        edi_info,
    })
}

async fn as2_error_response(
    state: &As2State,
    partner_id: &str,
    message_id: &str,
    reason: &str,
) -> Response {
    // Log detailed reason internally for operators (offloaded to spawn_blocking),
    // but return a uniform opaque error over HTTP so unauthenticated senders cannot exploit oracles.
    record_audit_async(
        &state.ledger,
        NewAuditEvent {
            protocol: "as2".into(),
            action: "receive".into(),
            direction: "inbound".into(),
            partner_id: Some(partner_id.into()),
            filename: None,
            bytes: None,
            sha256: None,
            mic: None,
            mdn_status: Some(format!("failed: {reason}")),
            status: "rejected".into(),
            detail: serde_json::json!({"message_id": message_id, "error": reason}),
        },
    )
    .await;
    (StatusCode::BAD_REQUEST, "AS2 message processing failed").into_response()
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
}

fn is_probably_der(data: &[u8]) -> bool {
    data.first() == Some(&0x30)
}

fn sanitize_filename(name: &str) -> String {
    let base = std::path::Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("payload.dat");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_start_matches('.');
    let capped: String = trimmed.chars().take(180).collect();
    if capped.is_empty() || capped == "." || capped == ".." {
        "payload.dat".to_string()
    } else {
        capped
    }
}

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
    AuditLedger, EventBus, IpConnectionTracker, IpRateLimiter, MftEvent, NewAuditEvent,
    OpenMftConfig,
};
use openmft_crypto::{cms_ops, sha256_hex, tls_ops, x509_ops};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tower::Service;
use tracing::{info, warn};

const MAX_CONCURRENT_TLS_CONNECTIONS: usize = 512;
const MAX_CONCURRENT_AS2_PER_IP: usize = 32;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const AS2_BODY_READ_TIMEOUT: Duration = Duration::from_secs(60);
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
    _extensions: Extensions,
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
        let _ = state.ledger.record(NewAuditEvent {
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
        });
        return (StatusCode::FORBIDDEN, "Unknown AS2 trading partner").into_response();
    };

    if !partner.enabled {
        return (StatusCode::FORBIDDEN, "Trading partner disabled").into_response();
    }

    // 3. Read bounded request body with an explicit timeout (defeats slow-body DoS)
    let max_bytes = state.config.as2.max_message_bytes;
    let body = match tokio::time::timeout(
        AS2_BODY_READ_TIMEOUT,
        axum::body::to_bytes(raw_body, max_bytes),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "AS2 payload exceeds maximum allowed size",
            )
                .into_response();
        }
        Err(_) => {
            return (StatusCode::REQUEST_TIMEOUT, "AS2 body read timed out").into_response();
        }
    };

    // Offload CPU-heavy CMS decryption, S/MIME signature verification, EDI inspection, and MDN signing
    // off Tokio I/O worker threads via `spawn_blocking`.
    let cfg_clone = state.config.clone();
    let partner_clone = partner.clone();
    let body_vec = body.to_vec();
    let msg_id_clone = message_id.clone();
    let ct_clone = content_type.clone();

    let crypto_res = tokio::task::spawn_blocking(move || {
        process_as2_crypto(
            &cfg_clone,
            &partner_clone,
            &msg_id_clone,
            &ct_clone,
            body_vec,
            wants_signed_mdn,
        )
    })
    .await;

    let processed = match crypto_res {
        Ok(Ok(p)) => p,
        Ok(Err(reason)) => {
            return as2_error_response(&state, &partner.id, &message_id, &reason);
        }
        Err(join_err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("AS2 crypto worker failed: {join_err}"),
            )
                .into_response();
        }
    };

    // RFC 4130 Replay protection: claim BOTH (partner_id, Message-ID) AND the canonical
    // cryptographic envelope digest (in an isolated table) ONLY AFTER decryption & signature
    // verification succeed! Invariant under Base64/whitespace/MIME/ASN.1 re-encoding and
    // unauthenticated Message-ID header mutation.
    match state.ledger.claim_as2_message_id(&partner.id, &message_id) {
        Ok(true) => {}
        Ok(false) => {
            let _ = state.ledger.record(NewAuditEvent {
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
            });
            return (StatusCode::CONFLICT, "Duplicate AS2 Message-ID rejected").into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("replay check failed: {e}"),
            )
                .into_response();
        }
    }
    let mut claimed_envelopes: Vec<&str> = Vec::new();
    for env_digest in &processed.replay_digests {
        match state.ledger.claim_as2_envelope(&partner.id, env_digest) {
            Ok(true) => claimed_envelopes.push(env_digest.as_str()),
            Ok(false) => {
                let _ = state.ledger.release_as2_message_id(&partner.id, &message_id);
                for prev in &claimed_envelopes {
                    let _ = state.ledger.release_as2_envelope(&partner.id, prev);
                }
                let _ = state.ledger.record(NewAuditEvent {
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
                });
                return (StatusCode::CONFLICT, "Duplicate AS2 envelope rejected").into_response();
            }
            Err(e) => {
                let _ = state.ledger.release_as2_message_id(&partner.id, &message_id);
                for prev in &claimed_envelopes {
                    let _ = state.ledger.release_as2_envelope(&partner.id, prev);
                }
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("envelope replay check failed: {e}"),
                )
                    .into_response();
            }
        }
    }

    let release_claims = |ledger: &AuditLedger, pid: &str, mid: &str, envs: &[&str]| {
        let _ = ledger.release_as2_message_id(pid, mid);
        for env_k in envs {
            let _ = ledger.release_as2_envelope(pid, env_k);
        }
    };

    let safe_fname = processed
        .extracted_filename
        .map(|s| sanitize_filename(&s))
        .unwrap_or_else(|| format!("as2_{}.dat", Utc::now().format("%Y%m%d_%H%M%S_%3f")));

    let partner_inbox = state.config.as2.inbox_dir.join(&partner.id);
    if let Err(e) = tokio::fs::create_dir_all(&partner_inbox).await {
        release_claims(&state.ledger, &partner.id, &message_id, &claimed_envelopes);
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("inbox mkdir: {e}")).into_response();
    }
    // Atomic, race-free, non-overwriting inbox commit using tmp + hard_link + unlink
    let tmp_path = partner_inbox.join(format!(".tmp.{}", uuid::Uuid::new_v4().simple()));
    if let Err(e) = tokio::fs::write(&tmp_path, &processed.payload_bytes).await {
        release_claims(&state.ledger, &partner.id, &message_id, &claimed_envelopes);
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("inbox write: {e}")).into_response();
    }
    let mut stored_fname = safe_fname.clone();
    let mut out_path = partner_inbox.join(&stored_fname);
    let linked = match tokio::fs::hard_link(&tmp_path, &out_path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let unique = format!(
                "{}_{}",
                Utc::now().format("%Y%m%d_%H%M%S_%3f"),
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            );
            stored_fname = format!("{unique}_{safe_fname}");
            out_path = partner_inbox.join(&stored_fname);
            tokio::fs::hard_link(&tmp_path, &out_path).await
        }
        Err(e) => Err(e),
    };
    let _ = tokio::fs::remove_file(&tmp_path).await;
    if let Err(e) = linked {
        release_claims(&state.ledger, &partner.id, &message_id, &claimed_envelopes);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("inbox atomic commit: {e}"),
        )
            .into_response();
    }
    // Emit IN_CLOSE_WRITE without modifying file contents so Linux FolderWatch triggers on hard_link commits
    if let Ok(f) = tokio::fs::OpenOptions::new().append(true).open(&out_path).await {
        drop(f);
    }

    let _ = state.ledger.record(NewAuditEvent {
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
    });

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

fn process_as2_crypto(
    config: &OpenMftConfig,
    partner: &openmft_core::PartnerConfig,
    message_id: &str,
    content_type: &str,
    body: Vec<u8>,
    wants_signed_mdn: bool,
) -> std::result::Result<ProcessedAs2, String> {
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
            current_body.clone()
        } else {
            use base64::Engine;
            let compact: String = String::from_utf8_lossy(&current_body)
                .chars()
                .filter(|c| !c.is_whitespace())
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
        replay_digests.push(format!("enc:{enc_replay_digest}"));

        if let Some((inner_hdrs, inner_body)) = mime::split_headers_body(&decrypted) {
            if let Some(inner_ct) = mime::extract_header_value(inner_hdrs, "content-type") {
                if inner_ct.to_ascii_lowercase().contains("multipart/signed") {
                    current_ct = inner_ct;
                    current_body = inner_body.to_vec();
                } else {
                    current_ct = "application/x-openmft-mime-entity".into();
                    current_body = decrypted;
                }
            } else {
                current_ct = "application/octet-stream".into();
                current_body = decrypted;
            }
        } else {
            current_ct = "application/octet-stream".into();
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
                )
                .map_err(|e| format!("AS2 signature verification failed: {e}"))?;
            was_signed = true;
            replay_digests.push(format!("sig:{sig_replay_digest}"));
            match mime::extract_payload_from_mime_entity(&verified_entity) {
                Ok((p, fname)) => (verified_entity, p, fname),
                Err(_) => (verified_entity.clone(), verified_entity, None),
            }
        } else if current_ct == "application/x-openmft-mime-entity" {
            if must_sign {
                return Err("policy requires S/MIME digital signature".to_string());
            }
            match mime::extract_payload_from_mime_entity(&current_body) {
                Ok((p, fname)) => (current_body.clone(), p, fname),
                Err(_) => (current_body.clone(), current_body.clone(), None),
            }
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
    let sign_pair = if wants_signed_mdn {
        local_cert.as_ref().zip(local_key.as_ref())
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

fn as2_error_response(
    state: &As2State,
    partner_id: &str,
    message_id: &str,
    reason: &str,
) -> Response {
    // Log detailed reason internally for operators, but return a uniform opaque error
    // over HTTP so unauthenticated senders cannot exploit CMS/CBC decryption oracles.
    let _ = state.ledger.record(NewAuditEvent {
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
    });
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

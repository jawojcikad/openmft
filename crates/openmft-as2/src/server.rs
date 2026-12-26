use crate::mime;
use anyhow::{Context, Result};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use chrono::Utc;
use openmft_core::{AuditLedger, EventBus, MftEvent, NewAuditEvent, OpenMftConfig};
use openmft_crypto::{cms_ops, sha256_hex, x509_ops};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{info, warn};

#[derive(Clone)]
pub struct As2State {
    pub config: Arc<OpenMftConfig>,
    pub ledger: AuditLedger,
    pub events: EventBus,
}

pub struct As2ServerHandle {
    pub local_addr: SocketAddr,
    pub task: tokio::task::JoinHandle<()>,
}

pub fn as2_router(state: As2State) -> Router {
    let endpoint = state.config.as2.endpoint_path.clone();
    let max_bytes = state.config.as2.max_message_bytes;
    Router::new()
        .route(&endpoint, post(handle_as2_inbound))
        .layer(DefaultBodyLimit::max(max_bytes))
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
    info!(%local_addr, endpoint = %config.as2.endpoint_path, "OpenMFT AS2 gateway listening");

    let app = as2_router(As2State {
        config,
        ledger,
        events,
    });
    let task = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            warn!("AS2 server exited: {e}");
        }
    });

    Ok(As2ServerHandle { local_addr, task })
}

async fn handle_as2_inbound(
    State(state): State<As2State>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let as2_from = header_str(&headers, "as2-from")
        .map(|s| mime::sanitize_header_value(s.trim_matches('"')))
        .unwrap_or_default();
    let as2_to = header_str(&headers, "as2-to")
        .map(|s| mime::sanitize_header_value(s.trim_matches('"')))
        .unwrap_or_default();
    let message_id = header_str(&headers, "message-id")
        .map(|s| mime::sanitize_header_value(&s))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("<{}@openmft>", uuid::Uuid::new_v4()));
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
            bytes: Some(body.len() as u64),
            sha256: Some(sha256_hex(&body)),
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

    // Load local cert/key if present (NOTE: replay claim happens ONLY AFTER crypto authentication
    // succeeds so unauthenticated callers cannot poison the replay table!)
    let local_cert = x509_ops::load_certificate(&state.config.as2.cert_path).ok();
    let local_key = x509_ops::load_rsa_private_key(&state.config.as2.key_path).ok();
    let partner_cert = partner
        .as2_cert_path
        .as_ref()
        .and_then(|p| x509_ops::load_certificate(p).ok());

    let mut current_ct = content_type.clone();
    let mut current_body = body.to_vec();
    let mut was_encrypted = false;
    let mut was_signed = false;

    // Layer 1: Decrypt CMS EnvelopedData if encrypted
    if current_ct.to_ascii_lowercase().contains("application/pkcs7-mime")
        || current_ct.to_ascii_lowercase().contains("enveloped-data")
    {
        let Some(key) = &local_key else {
            return as2_error_response(
                &state,
                &partner.id,
                &message_id,
                "local AS2 private key missing for decryption",
            );
        };
        let raw_der = if is_probably_der(&current_body) {
            current_body.clone()
        } else {
            use base64::Engine;
            let compact: String = String::from_utf8_lossy(&current_body)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            match base64::engine::general_purpose::STANDARD.decode(&compact) {
                Ok(d) => d,
                Err(e) => {
                    return as2_error_response(
                        &state,
                        &partner.id,
                        &message_id,
                        &format!("invalid base64 CMS payload: {e}"),
                    );
                }
            }
        };

        let decrypted = match cms_ops::cms_decrypt(&raw_der, key) {
            Ok(pt) => pt,
            Err(e) => {
                return as2_error_response(
                    &state,
                    &partner.id,
                    &message_id,
                    &format!("CMS decryption failed: {e}"),
                );
            }
        };
        was_encrypted = true;

        // Decrypted inner bytes are either `multipart/signed` (with Content-Type header) or a payload MIME entity
        if let Some((inner_hdrs, inner_body)) = mime::split_headers_body(&decrypted) {
            let hdr_text = String::from_utf8_lossy(inner_hdrs);
            if let Some(ct_line) = hdr_text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-type:"))
            {
                let inner_ct = ct_line[13..].trim().to_string();
                if inner_ct.to_ascii_lowercase().contains("multipart/signed") {
                    current_ct = inner_ct;
                    current_body = inner_body.to_vec();
                } else {
                    // Encrypted-only MIME entity: preserve full canonical entity for MIC & base64 extraction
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
    } else if state.config.as2.require_encryption {
        return as2_error_response(
            &state,
            &partner.id,
            &message_id,
            "policy requires CMS encryption",
        );
    }

    // Layer 2: Verify multipart/signed if signed
    let (canonical_for_mic, payload_bytes, extracted_filename) =
        if current_ct.to_ascii_lowercase().contains("multipart/signed") {
            let Some(pcert) = &partner_cert else {
                return as2_error_response(
                    &state,
                    &partner.id,
                    &message_id,
                    "partner certificate not configured for signature verification",
                );
            };
            let verified_entity =
                match mime::parse_and_verify_multipart_signed(&current_ct, &current_body, pcert) {
                    Ok(v) => v,
                    Err(e) => {
                        return as2_error_response(
                            &state,
                            &partner.id,
                            &message_id,
                            &format!("AS2 signature verification failed: {e}"),
                        );
                    }
                };
            was_signed = true;
            match mime::extract_payload_from_mime_entity(&verified_entity) {
                Ok((p, fname)) => (verified_entity, p, fname),
                Err(_) => (verified_entity.clone(), verified_entity, None),
            }
        } else if current_ct == "application/x-openmft-mime-entity" {
            if state.config.as2.require_signature {
                return as2_error_response(
                    &state,
                    &partner.id,
                    &message_id,
                    "policy requires S/MIME digital signature",
                );
            }
            match mime::extract_payload_from_mime_entity(&current_body) {
                Ok((p, fname)) => (current_body.clone(), p, fname),
                Err(_) => (current_body.clone(), current_body.clone(), None),
            }
        } else {
            if state.config.as2.require_signature {
                return as2_error_response(
                    &state,
                    &partner.id,
                    &message_id,
                    "policy requires S/MIME digital signature",
                );
            }
            (current_body.clone(), current_body.clone(), None)
        };

    // RFC 4130 Replay protection: claim (partner_id, Message-ID) ONLY AFTER decryption & signature verification!
    match state.ledger.claim_as2_message_id(&partner.id, &message_id) {
        Ok(true) => {}
        Ok(false) => {
            let _ = state.ledger.record(NewAuditEvent {
                protocol: "as2".into(),
                action: "receive".into(),
                direction: "inbound".into(),
                partner_id: Some(partner.id.clone()),
                filename: None,
                bytes: Some(payload_bytes.len() as u64),
                sha256: Some(sha256_hex(&payload_bytes)),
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

    let mic = mime::compute_mic_sha256(&canonical_for_mic);
    let payload_sha256 = sha256_hex(&payload_bytes);
    let edi_info = openmft_edi::inspect_edi(&payload_bytes);

    let safe_fname = extracted_filename
        .map(|s| sanitize_filename(&s))
        .unwrap_or_else(|| format!("as2_{}.dat", Utc::now().format("%Y%m%d_%H%M%S_%3f")));

    let partner_inbox = state.config.as2.inbox_dir.join(&partner.id);
    if let Err(e) = tokio::fs::create_dir_all(&partner_inbox).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("inbox mkdir: {e}")).into_response();
    }
    // Avoid silently overwriting an existing file with the same name, and write atomically
    let mut out_path = partner_inbox.join(&safe_fname);
    let mut stored_fname = safe_fname.clone();
    if out_path.exists() {
        let unique = format!("{}_{}", Utc::now().format("%Y%m%d_%H%M%S_%3f"), &uuid::Uuid::new_v4().simple().to_string()[..8]);
        stored_fname = format!("{unique}_{safe_fname}");
        out_path = partner_inbox.join(&stored_fname);
    }
    let tmp_path = partner_inbox.join(format!(".tmp.{}", uuid::Uuid::new_v4().simple()));
    if let Err(e) = tokio::fs::write(&tmp_path, &payload_bytes).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("inbox write: {e}")).into_response();
    }
    if let Err(e) = tokio::fs::rename(&tmp_path, &out_path).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("inbox atomic rename: {e}")).into_response();
    }
    let safe_fname = stored_fname;

    let disposition = "automatic-action/MDN-sent-automatically; processed";
    let sign_pair = if wants_signed_mdn {
        local_cert.as_ref().zip(local_key.as_ref())
    } else {
        None
    };

    let (mdn_ct, mdn_body) = match mime::build_mdn(
        &message_id,
        &state.config.as2.local_as2_id,
        disposition,
        &mic,
        sign_pair,
    ) {
        Ok(m) => m,
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("MDN build error: {e}"))
                .into_response();
        }
    };

    let _ = state.ledger.record(NewAuditEvent {
        protocol: "as2".into(),
        action: "receive".into(),
        direction: "inbound".into(),
        partner_id: Some(partner.id.clone()),
        filename: Some(safe_fname.clone()),
        bytes: Some(payload_bytes.len() as u64),
        sha256: Some(payload_sha256.clone()),
        mic: Some(mic.clone()),
        mdn_status: Some(disposition.into()),
        status: "ok".into(),
        detail: serde_json::json!({
            "message_id": message_id,
            "encrypted": was_encrypted,
            "signed": was_signed,
            "signed_mdn": sign_pair.is_some(),
            "edi_standard": edi_info.standard,
            "edi_valid": edi_info.valid,
            "edi_messages": edi_info.message_types,
            "local_path": out_path,
        }),
    });

    state.events.publish(MftEvent::As2Received {
        partner_id: partner.id,
        message_id: message_id.clone(),
        local_path: out_path,
        bytes: payload_bytes.len() as u64,
        sha256: payload_sha256,
        mic,
    });

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert("as2-version", HeaderValue::from_static("1.2"));
    if let Ok(v) = HeaderValue::from_str(&state.config.as2.local_as2_id) {
        resp_headers.insert("as2-from", v);
    }
    if let Ok(v) = HeaderValue::from_str(&as2_from) {
        resp_headers.insert("as2-to", v);
    }
    if let Ok(v) = HeaderValue::from_str(&mdn_ct) {
        resp_headers.insert("content-type", v);
    }

    (StatusCode::OK, resp_headers, mdn_body).into_response()
}

fn as2_error_response(
    state: &As2State,
    partner_id: &str,
    message_id: &str,
    reason: &str,
) -> Response {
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
    (StatusCode::BAD_REQUEST, reason.to_string()).into_response()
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
    base.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

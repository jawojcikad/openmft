use crate::mime;
use anyhow::{Context, Result, anyhow};
use openmft_core::{AuditLedger, NewAuditEvent, OpenMftConfig, PartnerConfig};
use openmft_crypto::{cms_ops, sha256_hex, x509_ops};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct As2SendRequest {
    pub filename: String,
    pub content_type: String,
    pub payload: Vec<u8>,
    pub subject: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct As2SendOutcome {
    pub message_id: String,
    pub http_status: u16,
    pub expected_mic: String,
    pub returned_mic: Option<String>,
    pub mic_matched: bool,
    pub mdn_disposition: String,
    pub mdn_signature_verified: bool,
}

/// Send an RFC 4130 AS2 message (optionally signed + encrypted) and verify the returned synchronous MDN.
pub async fn send_as2_message(
    config: &OpenMftConfig,
    partner: &PartnerConfig,
    req: As2SendRequest,
    ledger: Option<&AuditLedger>,
) -> Result<As2SendOutcome> {
    let partner_as2_id = partner
        .as2_id
        .as_deref()
        .ok_or_else(|| anyhow!("partner '{}' missing as2_id", partner.id))?;
    let partner_url = partner
        .as2_url
        .as_deref()
        .ok_or_else(|| anyhow!("partner '{}' missing as2_url", partner.id))?;

    let message_id = format!("<{}.{}@openmft>", Uuid::new_v4(), config.as2.local_as2_id);
    let payload_sha256 = sha256_hex(&req.payload);

    // 1. Canonical MIME payload entity
    let entity = mime::build_payload_mime_entity(&req.content_type, &req.filename, &req.payload);
    let expected_mic = if partner.as2_sign || partner.as2_encrypt {
        mime::compute_mic_sha256(&entity)
    } else {
        mime::compute_mic_sha256(&req.payload)
    };

    // 2. Optional S/MIME signing
    let (mut wire_ct, mut wire_body) = if partner.as2_sign {
        let cert = x509_ops::load_certificate(&config.as2.cert_path)
            .context("load local AS2 cert for signing")?;
        let key = x509_ops::load_rsa_private_key(&config.as2.key_path)
            .context("load local AS2 key for signing")?;
        mime::build_multipart_signed(&entity, &cert, &key)?
    } else {
        (req.content_type.clone(), req.payload.clone())
    };

    // 3. Optional CMS encryption (wrapping signed or plain MIME entity)
    if partner.as2_encrypt {
        let cert_path = partner
            .as2_cert_path
            .as_ref()
            .ok_or_else(|| anyhow!("partner '{}' missing as2_cert_path for encryption", partner.id))?;
        let pcert = x509_ops::load_certificate(cert_path)?;
        let inner_mime = if partner.as2_sign {
            let mut m = format!("Content-Type: {wire_ct}\r\n\r\n").into_bytes();
            m.extend_from_slice(&wire_body);
            m
        } else {
            entity.clone()
        };
        wire_body = cms_ops::cms_encrypt(&inner_mime, &pcert)?;
        wire_ct = "application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m".to_string();
    }

    let client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .context("build AS2 HTTP client")?;
    let mut http_req = client
        .post(partner_url)
        .header("AS2-Version", "1.2")
        .header("AS2-From", &config.as2.local_as2_id)
        .header("AS2-To", partner_as2_id)
        .header("Message-ID", &message_id)
        .header("Content-Type", &wire_ct)
        .header("Disposition-Notification-To", &config.as2.local_as2_id)
        .header(
            "Subject",
            req.subject.as_deref().unwrap_or("OpenMFT AS2 Transfer"),
        );

    if partner.as2_request_signed_mdn {
        http_req = http_req.header(
            "Disposition-Notification-Options",
            "signed-receipt-protocol=optional, pkcs7-signature; signed-receipt-micalg=optional, sha-256",
        );
    }

    let resp = http_req
        .body(wire_body)
        .send()
        .await
        .with_context(|| format!("HTTP POST to AS2 partner {partner_url} failed"))?;

    let status_code = resp.status().as_u16();
    let resp_ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let resp_body = resp.bytes().await?.to_vec();

    if status_code >= 400 {
        let err_text = String::from_utf8_lossy(&resp_body);
        if let Some(l) = ledger {
            let _ = l.record(NewAuditEvent {
                protocol: "as2".into(),
                action: "send".into(),
                direction: "outbound".into(),
                partner_id: Some(partner.id.clone()),
                filename: Some(req.filename),
                bytes: Some(req.payload.len() as u64),
                sha256: Some(payload_sha256),
                mic: Some(expected_mic),
                mdn_status: Some(format!("http_{status_code}")),
                status: "failed".into(),
                detail: serde_json::json!({"message_id": message_id, "error": err_text}),
            });
        }
        return Err(anyhow!("AS2 partner returned HTTP {status_code}: {err_text}"));
    }

    let partner_cert = partner
        .as2_cert_path
        .as_ref()
        .and_then(|p| x509_ops::load_certificate(p).ok());
    let parsed_mdn = mime::parse_mdn(&resp_ct, &resp_body, partner_cert.as_ref())?;
    let mic_matched = parsed_mdn.received_mic.as_deref() == Some(expected_mic.as_str());

    if !parsed_mdn.is_processed {
        if let Some(l) = ledger {
            let _ = l.record(NewAuditEvent {
                protocol: "as2".into(),
                action: "send".into(),
                direction: "outbound".into(),
                partner_id: Some(partner.id.clone()),
                filename: Some(req.filename),
                bytes: Some(req.payload.len() as u64),
                sha256: Some(payload_sha256),
                mic: Some(expected_mic),
                mdn_status: Some(parsed_mdn.disposition.clone()),
                status: "failed".into(),
                detail: serde_json::json!({"message_id": message_id, "reason": "partner returned negative MDN"}),
            });
        }
        return Err(anyhow!(
            "AS2 partner returned non-processed MDN disposition: {}",
            parsed_mdn.disposition
        ));
    }

    if partner.as2_request_signed_mdn && !parsed_mdn.signature_verified {
        return Err(anyhow!("requested signed MDN, but partner returned unsigned MDN"));
    }
    if let Some(orig_id) = &parsed_mdn.original_message_id
        && orig_id != &message_id
    {
        return Err(anyhow!(
            "AS2 MDN Original-Message-ID mismatch: sent={message_id}, returned={orig_id}"
        ));
    }
    if !mic_matched {
        return Err(anyhow!(
            "AS2 MIC mismatch! sent={}, returned={:?}",
            expected_mic,
            parsed_mdn.received_mic
        ));
    }

    if let Some(l) = ledger {
        let _ = l.record(NewAuditEvent {
            protocol: "as2".into(),
            action: "send".into(),
            direction: "outbound".into(),
            partner_id: Some(partner.id.clone()),
            filename: Some(req.filename),
            bytes: Some(req.payload.len() as u64),
            sha256: Some(payload_sha256),
            mic: Some(expected_mic.clone()),
            mdn_status: Some(parsed_mdn.disposition.clone()),
            status: "ok".into(),
            detail: serde_json::json!({
                "message_id": message_id,
                "signed": partner.as2_sign,
                "encrypted": partner.as2_encrypt,
                "mdn_signature_verified": parsed_mdn.signature_verified,
                "mic_matched": mic_matched,
            }),
        });
    }

    Ok(As2SendOutcome {
        message_id,
        http_status: status_code,
        expected_mic,
        returned_mic: parsed_mdn.received_mic,
        mic_matched,
        mdn_disposition: parsed_mdn.disposition,
        mdn_signature_verified: parsed_mdn.signature_verified,
    })
}

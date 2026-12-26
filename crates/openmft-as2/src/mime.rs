use anyhow::{Result, anyhow};
use base64::Engine;
use openmft_crypto::{RsaPrivateKey as PrivateKey, X509Certificate as Certificate, cms_ops, sha256_base64};
use uuid::Uuid;

/// Canonicalize line endings to CRLF for S/MIME & RFC 4130 MIC calculation.
pub fn to_crlf(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 32);
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'\r' && i + 1 < input.len() && input[i + 1] == b'\n' {
            out.push(b'\r');
            out.push(b'\n');
            i += 2;
        } else if input[i] == b'\n' {
            out.push(b'\r');
            out.push(b'\n');
            i += 1;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

/// Strip CR, LF, NUL, and quotes to prevent MIME/MDN header injection.
pub fn sanitize_header_value(input: &str) -> String {
    input
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0' | '"'))
        .collect()
}

/// Wrap raw payload bytes into a canonical MIME entity with Content-Type and Content-Disposition.
pub fn build_payload_mime_entity(content_type: &str, filename: &str, payload: &[u8]) -> Vec<u8> {
    let safe_ct = sanitize_header_value(content_type);
    let safe_fname = sanitize_header_value(filename);
    let encoded = wrap_base64_76(payload);
    let header = format!(
        "Content-Type: {safe_ct}\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"{safe_fname}\"\r\n\r\n"
    );
    let mut out = header.into_bytes();
    out.extend_from_slice(encoded.as_bytes());
    out
}

/// Unfold RFC 5322 / RFC 2045 multiline folded header blocks (`\r\n ` / `\r\n\t` -> single space).
pub fn unfold_headers(raw_headers: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(raw_headers);
    let mut out: Vec<String> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t'))
            && let Some(prev) = out.last_mut()
        {
            prev.push(' ');
            prev.push_str(line.trim());
        } else if !line.is_empty() {
            out.push(line.to_string());
        }
    }
    out
}

/// Extract a header's full unfolded value by case-insensitive header name (UTF-8 panic-free).
pub fn extract_header_value(raw_headers: &[u8], header_name: &str) -> Option<String> {
    for line in unfold_headers(raw_headers) {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case(header_name)
        {
            return Some(val.trim().to_string());
        }
    }
    None
}

/// Extract payload bytes and optional filename from a MIME entity.
pub fn extract_payload_from_mime_entity(entity: &[u8]) -> Result<(Vec<u8>, Option<String>)> {
    let (headers_raw, body) = split_headers_body(entity)
        .ok_or_else(|| anyhow!("MIME entity missing header/body CRLF separator"))?;
    let mut is_base64 = false;
    let mut filename = None;

    for line in unfold_headers(headers_raw) {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("content-transfer-encoding:") && lower.contains("base64") {
            is_base64 = true;
        }
        if lower.starts_with("content-disposition:")
            && let Some(name) = extract_param(&line, "filename")
            && !name.is_empty()
        {
            filename = Some(name);
        }
    }

    if is_base64 {
        let body_str = std::str::from_utf8(body)
            .map_err(|e| anyhow!("base64 MIME body is not valid UTF-8/ASCII: {e}"))?;
        let compact: String = body_str.chars().filter(|c| !c.is_whitespace()).collect();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&compact)
            .map_err(|e| anyhow!("base64 decode MIME payload: {e}"))?;
        Ok((decoded, filename))
    } else {
        Ok((body.to_vec(), filename))
    }
}

/// Build an RFC 5751 / RFC 4130 `multipart/signed` message (returns Content-Type header value + body bytes).
pub fn build_multipart_signed(
    canonical_entity: &[u8],
    signer_cert: &Certificate,
    signer_key: &PrivateKey,
) -> Result<(String, Vec<u8>)> {
    let boundary = format!("----=_OpenMFT_Sig_{}", Uuid::new_v4().simple());
    let sig_der = cms_ops::cms_sign_detached(canonical_entity, signer_cert, signer_key)?;
    let sig_b64 = wrap_base64_76(&sig_der);

    let mut body = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(canonical_entity);
    body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        b"Content-Type: application/pkcs7-signature; name=smime.p7s; smime-type=signed-data\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n",
    );
    body.extend_from_slice(sig_b64.as_bytes());
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let content_type = format!(
        "multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"{boundary}\""
    );
    Ok((content_type, body))
}

/// Parse & verify a `multipart/signed` body; returns the exact verified signed part bytes.
pub fn parse_and_verify_multipart_signed(
    content_type: &str,
    body: &[u8],
    expected_signer_cert: &Certificate,
) -> Result<Vec<u8>> {
    parse_and_verify_multipart_signed_with_replay_digest(content_type, body, expected_signer_cert)
        .map(|(entity, _)| entity)
}

/// Parse & verify a `multipart/signed` body; returns `(verified_signed_entity, canonical_sig_replay_digest)`.
pub fn parse_and_verify_multipart_signed_with_replay_digest(
    content_type: &str,
    body: &[u8],
    expected_signer_cert: &Certificate,
) -> Result<(Vec<u8>, String)> {
    let boundary = extract_param(content_type, "boundary")
        .ok_or_else(|| anyhow!("multipart/signed missing boundary parameter"))?;
    let parts = split_multipart_parts(body, &boundary)?;
    if parts.len() < 2 {
        return Err(anyhow!(
            "multipart/signed expected 2 parts, found {}",
            parts.len()
        ));
    }
    let signed_entity = &parts[0];
    let sig_part = &parts[1];
    let (sig_der, _) = extract_payload_from_mime_entity(sig_part)?;

    let replay_digest =
        cms_ops::cms_verify_detached_with_replay_digest(signed_entity, &sig_der, expected_signer_cert)?;
    Ok((signed_entity.clone(), replay_digest))
}

/// Build an RFC 4130 `multipart/report` MDN (optionally signed with CMS `multipart/signed`).
pub fn build_mdn(
    original_message_id: &str,
    local_as2_id: &str,
    disposition: &str,
    mic_sha256_b64: &str,
    sign_with: Option<(&Certificate, &PrivateKey)>,
) -> Result<(String, Vec<u8>)> {
    let safe_msg_id = sanitize_header_value(original_message_id);
    let safe_as2_id = sanitize_header_value(local_as2_id);
    let safe_disp = sanitize_header_value(disposition);
    let safe_mic = sanitize_header_value(mic_sha256_b64);
    let boundary = format!("----=_OpenMFT_MDN_{}", Uuid::new_v4().simple());
    let human = format!(
        "OpenMFT AS2 Gateway processed message {safe_msg_id}.\r\nDisposition: {safe_disp}\r\n"
    );
    let machine = format!(
        "Reporting-UA: OpenMFT/0.1\r\nOriginal-Recipient: rfc822; {safe_as2_id}\r\nFinal-Recipient: rfc822; {safe_as2_id}\r\nOriginal-Message-ID: {safe_msg_id}\r\nDisposition: {safe_disp}\r\nReceived-Content-MIC: {safe_mic}, sha-256\r\n"
    );

    let report_body = format!(
        "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{human}\r\n--{boundary}\r\nContent-Type: message/disposition-notification\r\n\r\n{machine}\r\n--{boundary}--\r\n"
    );
    let report_ct = format!(
        "multipart/report; report-type=disposition-notification; boundary=\"{boundary}\""
    );

    if let Some((cert, key)) = sign_with {
        let report_entity = format!("Content-Type: {report_ct}\r\n\r\n{report_body}");
        build_multipart_signed(report_entity.as_bytes(), cert, key)
    } else {
        Ok((report_ct, report_body.into_bytes()))
    }
}

#[derive(Debug, Clone)]
pub struct ParsedMdn {
    pub disposition: String,
    pub received_mic: Option<String>,
    pub original_message_id: Option<String>,
    pub signature_verified: bool,
    pub is_processed: bool,
}

/// Parse (and optionally verify CMS signature of) an incoming RFC 4130 MDN response.
/// Strictly extracts the `message/disposition-notification` MIME part (ignoring human text part).
pub fn parse_mdn(
    content_type: &str,
    body: &[u8],
    partner_cert: Option<&Certificate>,
) -> Result<ParsedMdn> {
    let ct_lower = content_type.to_ascii_lowercase();
    let (report_ct, report_body, sig_verified) = if ct_lower.contains("multipart/signed") {
        let cert = partner_cert
            .ok_or_else(|| anyhow!("received signed MDN but no partner certificate configured"))?;
        let inner_entity = parse_and_verify_multipart_signed(content_type, body, cert)?;
        if let Some((hdrs, b)) = split_headers_body(&inner_entity) {
            let inner_ct = extract_header_value(hdrs, "content-type").unwrap_or_default();
            (inner_ct, b.to_vec(), true)
        } else {
            (String::new(), inner_entity, true)
        }
    } else {
        (content_type.to_string(), body.to_vec(), false)
    };

    // Locate the machine-readable `message/disposition-notification` part if multipart/report
    let notification_bytes = if let Some(boundary) = extract_param(&report_ct, "boundary") {
        let parts = split_multipart_parts(&report_body, &boundary)?;
        let mut found = None;
        for part in parts {
            if let Some((hdrs, pbody)) = split_headers_body(&part) {
                let hdr_lower = String::from_utf8_lossy(hdrs).to_ascii_lowercase();
                if hdr_lower.contains("message/disposition-notification") {
                    found = Some(pbody.to_vec());
                    break;
                }
            }
        }
        found.ok_or_else(|| anyhow!("MDN multipart/report missing message/disposition-notification part"))?
    } else {
        report_body
    };

    let text = String::from_utf8_lossy(&notification_bytes);
    let mut disposition = String::new();
    let mut received_mic = None;
    let mut original_message_id = None;

    for line in text.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("disposition:") {
            disposition = trimmed[12..].trim().to_string();
        } else if lower.starts_with("received-content-mic:") {
            let val = trimmed[21..].trim();
            received_mic = Some(val.split(',').next().unwrap_or("").trim().to_string());
        } else if lower.starts_with("original-message-id:") {
            original_message_id = Some(trimmed[20..].trim().to_string());
        }
    }

    if disposition.is_empty() {
        return Err(anyhow!("MDN response missing Disposition header"));
    }

    let disp_lower = disposition.to_ascii_lowercase();
    let is_processed = disp_lower.contains("processed")
        && !disp_lower.contains("failed")
        && !disp_lower.contains("error");

    Ok(ParsedMdn {
        disposition,
        received_mic,
        original_message_id,
        signature_verified: sig_verified,
        is_processed,
    })
}

pub fn compute_mic_sha256(canonical_bytes: &[u8]) -> String {
    sha256_base64(canonical_bytes)
}

pub fn extract_param(header_val: &str, key: &str) -> Option<String> {
    let target = format!("{}=", key.to_ascii_lowercase());
    for part in header_val.split(';') {
        let trimmed = part.trim();
        if trimmed.to_ascii_lowercase().starts_with(&target) {
            let val = &trimmed[target.len()..];
            return Some(val.trim().trim_matches('"').trim_matches('\'').to_string());
        }
    }
    None
}

pub fn split_headers_body(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let lf = find_subslice(data, b"\n\n");
    let crlf_search_end = lf.map(|l| l.saturating_add(4).min(data.len())).unwrap_or(data.len());
    let crlf = find_subslice(&data[..crlf_search_end], b"\r\n\r\n");
    match (crlf, lf) {
        (Some(c), Some(l)) if l < c => Some((&data[..l], &data[l + 2..])),
        (Some(c), _) => Some((&data[..c], &data[c + 4..])),
        (None, Some(l)) => Some((&data[..l], &data[l + 2..])),
        (None, None) => None,
    }
}

fn split_multipart_parts(body: &[u8], boundary: &str) -> Result<Vec<Vec<u8>>> {
    // RFC 2046 §5.1.1: boundary must be 1..=70 printable ASCII characters, not ending with space.
    if boundary.is_empty() || boundary.len() > 70 {
        return Err(anyhow!(
            "multipart boundary length {} outside RFC 2046 limit (1..=70)",
            boundary.len()
        ));
    }
    if boundary.ends_with(' ')
        || !boundary
            .bytes()
            .all(|b| (0x20..=0x7E).contains(&b) && b != b'\r' && b != b'\n')
    {
        return Err(anyhow!("multipart boundary contains invalid characters"));
    }

    let delim = format!("--{boundary}").into_bytes();
    let lps = build_kmp_lps(&delim);
    // Each accepted boundary stores: (start_pos, is_closing, next_part_content_start)
    let mut markers: Vec<(usize, bool, usize)> = Vec::new();
    let mut idx = 0;
    while idx + delim.len() <= body.len() {
        if let Some(rel) = find_subslice_kmp(&body[idx..], &delim, &lps) {
            let pos = idx + rel;
            let after = pos + delim.len();
            // Per RFC 2046 §5.1.1: boundary delimiter MUST start at beginning of a line,
            // optionally end with `--` (closing delimiter), followed ONLY by linear whitespace
            // (transport padding: space/tab) up to CRLF, LF, or EOF.
            let at_line_start = pos == 0 || body[pos - 1] == b'\n';
            if at_line_start {
                let is_closing = body[after..].starts_with(b"--");
                let mut scan = if is_closing { after + 2 } else { after };
                while scan < body.len() && matches!(body[scan], b' ' | b'\t') {
                    scan += 1;
                }
                let content_start = if scan == body.len() {
                    Some(scan)
                } else if body[scan..].starts_with(b"\r\n") {
                    Some(scan + 2)
                } else if body[scan..].starts_with(b"\n") {
                    Some(scan + 1)
                } else {
                    None
                };
                if let Some(cstart) = content_start {
                    markers.push((pos, is_closing, cstart));
                    idx = cstart.max(pos + 1);
                    continue;
                }
            }
            idx = pos + 1;
        } else {
            break;
        }
    }
    if markers.len() < 2 {
        return Err(anyhow!("could not locate multipart boundary markers"));
    }

    let mut parts = Vec::new();
    for pair in markers.windows(2) {
        let (_pos0, is_closing0, start) = pair[0];
        if is_closing0 {
            break;
        }
        let mut end = pair[1].0;
        if end >= 2 && &body[end - 2..end] == b"\r\n" {
            end -= 2;
        } else if end >= 1 && body[end - 1] == b'\n' {
            end -= 1;
        }
        if start <= end {
            parts.push(body[start..end].to_vec());
        }
    }
    Ok(parts)
}

fn build_kmp_lps(needle: &[u8]) -> Vec<usize> {
    let mut lps = vec![0usize; needle.len()];
    let mut len = 0usize;
    let mut i = 1usize;
    while i < needle.len() {
        if needle[i] == needle[len] {
            len += 1;
            lps[i] = len;
            i += 1;
        } else if len != 0 {
            len = lps[len - 1];
        } else {
            lps[i] = 0;
            i += 1;
        }
    }
    lps
}

fn find_subslice_kmp(haystack: &[u8], needle: &[u8], lps: &[usize]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    let mut i = 0usize;
    let mut j = 0usize;
    while i < haystack.len() {
        if haystack[i] == needle[j] {
            i += 1;
            j += 1;
            if j == needle.len() {
                return Some(i - j);
            }
        } else if j != 0 {
            j = lps[j - 1];
        } else {
            i += 1;
        }
    }
    None
}

/// Linear-time O(N + M) byte subslice search (Knuth-Morris-Pratt).
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    let lps = build_kmp_lps(needle);
    find_subslice_kmp(haystack, needle, &lps)
}

fn wrap_base64_76(data: &[u8]) -> String {
    let raw = base64::engine::general_purpose::STANDARD.encode(data);
    let mut out = String::with_capacity(raw.len() + raw.len() / 38);
    for (i, chunk) in raw.as_bytes().chunks(76).enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
    }
    out
}

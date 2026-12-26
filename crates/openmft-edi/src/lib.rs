use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum EdiStandard {
    Edifact,
    X12,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdiInspection {
    pub standard: EdiStandard,
    pub valid: bool,
    pub sender_id: Option<String>,
    pub receiver_id: Option<String>,
    pub interchange_control_number: Option<String>,
    pub message_types: Vec<String>,
    pub message_count: usize,
    pub segment_count: usize,
    pub errors: Vec<String>,
}

/// Inspect and structurally validate UN/EDIFACT or ANSI X12 payloads.
pub fn inspect_edi(payload: &[u8]) -> EdiInspection {
    let text = match std::str::from_utf8(payload) {
        Ok(s) => s.trim_start_matches('\u{feff}').trim(),
        Err(_) => {
            return EdiInspection {
                standard: EdiStandard::Unknown,
                valid: false,
                sender_id: None,
                receiver_id: None,
                interchange_control_number: None,
                message_types: Vec::new(),
                message_count: 0,
                segment_count: 0,
                errors: vec!["payload is not valid UTF-8/ASCII text".into()],
            };
        }
    };

    if text.starts_with("UNA") || text.starts_with("UNB") {
        inspect_edifact(text)
    } else if text.starts_with("ISA") {
        inspect_x12(text)
    } else {
        EdiInspection {
            standard: EdiStandard::Unknown,
            valid: false,
            sender_id: None,
            receiver_id: None,
            interchange_control_number: None,
            message_types: Vec::new(),
            message_count: 0,
            segment_count: 0,
            errors: vec!["unrecognized EDI header (expected UNA/UNB for EDIFACT or ISA for X12)".into()],
        }
    }
}

fn inspect_edifact(text: &str) -> EdiInspection {
    let mut component_sep = ':';
    let mut element_sep = '+';
    let mut release_char = '?';
    let mut segment_term = '\'';

    let body_owned: String;
    let body = if text.starts_with("UNA") {
        let mut char_indices = text.char_indices();
        let mut chars = Vec::with_capacity(9);
        let mut byte_after_9 = text.len();
        for _ in 0..9 {
            if let Some((_, ch)) = char_indices.next() {
                chars.push(ch);
            }
        }
        if chars.len() < 9 {
            return EdiInspection {
                standard: EdiStandard::Edifact,
                valid: false,
                sender_id: None,
                receiver_id: None,
                interchange_control_number: None,
                message_types: Vec::new(),
                message_count: 0,
                segment_count: 0,
                errors: vec!["truncated UNA service string advice".into()],
            };
        }
        if let Some((idx, _)) = char_indices.next() {
            byte_after_9 = idx;
        }
        component_sep = chars[3];
        element_sep = chars[4];
        release_char = chars[6];
        segment_term = chars[8];
        body_owned = text[byte_after_9..].to_string();
        body_owned.as_str()
    } else {
        text
    };

    let segments = split_edifact_segments(body, segment_term, release_char);
    let mut errors = Vec::new();
    let mut sender_id = None;
    let mut receiver_id = None;
    let mut icn = None;
    let mut message_types = Vec::new();
    let mut message_count = 0usize;
    let mut in_message = false;
    let mut current_msg_ref: Option<String> = None;
    let mut current_msg_segments = 0usize;
    let mut saw_unb = false;
    let mut saw_unz = false;

    for seg in &segments {
        let clean = seg.trim_matches(|c| c == '\r' || c == '\n');
        if clean.is_empty() {
            continue;
        }
        let elements = split_edifact_elements(clean, element_sep, release_char);
        let tag = elements.first().map(|s| s.as_str()).unwrap_or("");
        if saw_unz {
            errors.push(format!("unexpected trailing segment '{tag}' after UNZ"));
            continue;
        }
        if in_message {
            current_msg_segments += 1;
        }
        match tag {
            "UNB" => {
                if saw_unb {
                    errors.push("duplicate UNB interchange header in single payload".into());
                } else {
                    saw_unb = true;
                    sender_id = elements
                        .get(2)
                        .map(|s| s.split(component_sep).next().unwrap_or("").trim().to_string());
                    receiver_id = elements
                        .get(3)
                        .map(|s| s.split(component_sep).next().unwrap_or("").trim().to_string());
                    icn = elements
                        .get(5)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    if icn.is_none() {
                        errors.push("UNB missing mandatory interchange control reference".into());
                    }
                }
            }
            "UNH" => {
                if !saw_unb {
                    errors.push("UNH encountered before UNB".into());
                }
                if in_message {
                    errors.push("nested UNH without closing UNT".into());
                }
                in_message = true;
                current_msg_segments = 1;
                current_msg_ref = elements
                    .get(1)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                if current_msg_ref.is_none() {
                    errors.push("UNH missing mandatory message reference number".into());
                }
                if let Some(msg_id) = elements.get(2) {
                    let msg_type = msg_id.split(component_sep).next().unwrap_or("").trim();
                    if !msg_type.is_empty() {
                        message_types.push(msg_type.to_string());
                    }
                }
            }
            "UNT" => {
                if !saw_unb {
                    errors.push("UNT encountered before UNB".into());
                }
                if !in_message {
                    errors.push("UNT encountered without matching UNH".into());
                } else {
                    message_count += 1;
                    match elements.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                        Some(declared_str) => match declared_str.parse::<usize>() {
                            Ok(declared) if declared != current_msg_segments => {
                                errors.push(format!(
                                    "UNT segment count mismatch: declared {declared}, actual {current_msg_segments}"
                                ));
                            }
                            Ok(_) => {}
                            Err(_) => {
                                errors.push(format!("invalid UNT segment count '{declared_str}'"));
                            }
                        },
                        None => errors.push("UNT missing mandatory segment count".into()),
                    }
                    match (
                        &current_msg_ref,
                        elements.get(2).map(|s| s.trim()).filter(|s| !s.is_empty()),
                    ) {
                        (Some(unh_ref), Some(unt_ref)) if unh_ref == unt_ref => {}
                        (Some(unh_ref), Some(unt_ref)) => {
                            errors.push(format!(
                                "UNH/UNT reference mismatch: {unh_ref} vs {unt_ref}"
                            ));
                        }
                        (None, Some(_)) => {
                            errors.push("UNT cannot match missing UNH message reference".into());
                        }
                        (_, None) => {
                            errors.push("UNT missing mandatory message reference number".into());
                        }
                    }
                    in_message = false;
                    current_msg_ref = None;
                }
            }
            "UNZ" => {
                if !saw_unb {
                    errors.push("UNZ encountered before UNB".into());
                }
                if in_message {
                    errors.push("unclosed UNH message before UNZ".into());
                }
                saw_unz = true;
                match elements.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    Some(declared_count) => match declared_count.parse::<usize>() {
                        Ok(declared) if declared != message_count => {
                            errors.push(format!(
                                "UNZ message count mismatch: declared {declared}, actual {message_count}"
                            ));
                        }
                        Ok(_) => {}
                        Err(_) => {
                            errors.push(format!("invalid UNZ message count '{declared_count}'"));
                        }
                    },
                    None => errors.push("UNZ missing mandatory message count".into()),
                }
                match (
                    &icn,
                    elements.get(2).map(|s| s.trim()).filter(|s| !s.is_empty()),
                ) {
                    (Some(unb_icn), Some(unz_icn)) if unb_icn == unz_icn => {}
                    (Some(unb_icn), Some(unz_icn)) => {
                        errors.push(format!(
                            "UNB/UNZ control reference mismatch: {unb_icn} vs {unz_icn}"
                        ));
                    }
                    (None, Some(_)) => {
                        errors.push("UNZ cannot match missing UNB control reference".into());
                    }
                    (_, None) => {
                        errors.push("UNZ missing mandatory interchange control reference".into());
                    }
                }
            }
            _ => {}
        }
    }

    if !saw_unb {
        errors.push("missing UNB interchange header".into());
    }
    if in_message {
        errors.push("unterminated UNH message (missing UNT)".into());
    }
    if !saw_unz {
        errors.push("missing UNZ interchange trailer".into());
    }

    EdiInspection {
        standard: EdiStandard::Edifact,
        valid: errors.is_empty(),
        sender_id,
        receiver_id,
        interchange_control_number: icn,
        message_types,
        message_count,
        segment_count: segments.len(),
        errors,
    }
}

fn split_edifact_segments(input: &str, term: char, release: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in input.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
        } else if ch == release {
            escaped = true;
            cur.push(ch);
        } else if ch == term {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn split_edifact_elements(seg: &str, sep: char, release: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in seg.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
        } else if ch == release {
            escaped = true;
        } else if ch == sep {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    out.push(cur);
    out
}

fn inspect_x12(text: &str) -> EdiInspection {
    // Only take the first 106 chars (ISA header) to avoid allocating a Vec<char> over the entire payload
    let chars: Vec<char> = text.chars().take(106).collect();
    if chars.len() < 106 {
        return EdiInspection {
            standard: EdiStandard::X12,
            valid: false,
            sender_id: None,
            receiver_id: None,
            interchange_control_number: None,
            message_types: Vec::new(),
            message_count: 0,
            segment_count: 0,
            errors: vec!["ISA header shorter than 106 characters".into()],
        };
    }

    let element_sep = chars[3];
    let segment_term = chars[105];
    if element_sep == segment_term {
        return EdiInspection {
            standard: EdiStandard::X12,
            valid: false,
            sender_id: None,
            receiver_id: None,
            interchange_control_number: None,
            message_types: Vec::new(),
            message_count: 0,
            segment_count: 0,
            errors: vec!["X12 ISA element separator and segment terminator cannot be identical".into()],
        };
    }

    let segments: Vec<&str> = text
        .split(segment_term)
        .map(|s| s.trim_matches(|c| c == '\r' || c == '\n' || c == ' '))
        .filter(|s| !s.is_empty())
        .collect();

    let mut errors = Vec::new();
    let mut sender_id = None;
    let mut receiver_id = None;
    let mut icn = None;
    let mut message_types = Vec::new();
    let mut group_count = 0usize;
    let mut in_gs = false;
    let mut current_gs_ctrl: Option<String> = None;
    let mut current_gs_st_count = 0usize;
    let mut message_count = 0usize;
    let mut in_st = false;
    let mut current_st_ctrl: Option<String> = None;
    let mut current_st_segments = 0usize;
    let mut saw_isa = false;
    let mut saw_iea = false;

    for seg in &segments {
        let elements: Vec<&str> = seg.split(element_sep).collect();
        let tag = *elements.first().unwrap_or(&"");
        if saw_iea {
            errors.push(format!("unexpected trailing segment '{tag}' after IEA"));
            continue;
        }
        if in_st {
            current_st_segments += 1;
        }
        match tag {
            "ISA" => {
                if saw_isa {
                    errors.push("duplicate ISA interchange header".into());
                } else {
                    saw_isa = true;
                    sender_id = elements.get(6).map(|s| s.trim().to_string());
                    receiver_id = elements.get(8).map(|s| s.trim().to_string());
                    icn = elements
                        .get(13)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    if icn.is_none() {
                        errors.push("ISA missing mandatory interchange control number".into());
                    }
                }
            }
            "GS" => {
                if !saw_isa {
                    errors.push("GS encountered before ISA".into());
                }
                if in_gs {
                    errors.push("nested GS functional group without closing GE".into());
                }
                in_gs = true;
                current_gs_ctrl = elements
                    .get(6)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                if current_gs_ctrl.is_none() {
                    errors.push("GS missing mandatory group control number".into());
                }
                current_gs_st_count = 0;
            }
            "GE" => {
                if !saw_isa {
                    errors.push("GE encountered before ISA".into());
                }
                if in_st {
                    errors.push("GE encountered before closing open ST transaction set".into());
                }
                if !in_gs {
                    errors.push("GE encountered without matching GS".into());
                } else {
                    group_count += 1;
                    match elements.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                        Some(decl_str) => match decl_str.parse::<usize>() {
                            Ok(declared) if declared != current_gs_st_count => {
                                errors.push(format!(
                                    "GE transaction set count mismatch: declared {declared}, actual {current_gs_st_count}"
                                ));
                            }
                            Ok(_) => {}
                            Err(_) => {
                                errors.push(format!("invalid GE transaction count '{decl_str}'"));
                            }
                        },
                        None => errors.push("GE missing mandatory transaction set count".into()),
                    }
                    match (
                        &current_gs_ctrl,
                        elements.get(2).map(|s| s.trim()).filter(|s| !s.is_empty()),
                    ) {
                        (Some(gs_c), Some(ge_c)) if gs_c == ge_c => {}
                        (Some(gs_c), Some(ge_c)) => {
                            errors.push(format!(
                                "GS/GE control number mismatch: {gs_c} vs {ge_c}"
                            ));
                        }
                        (None, Some(_)) => {
                            errors.push("GE cannot match missing GS group control number".into());
                        }
                        (_, None) => {
                            errors.push("GE missing mandatory group control number".into());
                        }
                    }
                    in_gs = false;
                    current_gs_ctrl = None;
                }
            }
            "ST" => {
                if !saw_isa {
                    errors.push("ST encountered before ISA".into());
                }
                if !in_gs {
                    errors.push("ST encountered outside GS/GE functional group".into());
                }
                if in_st {
                    errors.push("nested ST without SE".into());
                }
                in_st = true;
                current_st_segments = 1;
                if let Some(t) = elements.get(1) {
                    message_types.push(t.trim().to_string());
                }
                current_st_ctrl = elements
                    .get(2)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                if current_st_ctrl.is_none() {
                    errors.push("ST missing mandatory transaction control number".into());
                }
            }
            "SE" => {
                if !saw_isa {
                    errors.push("SE encountered before ISA".into());
                }
                if !in_gs {
                    errors.push("SE encountered outside GS/GE functional group".into());
                }
                if !in_st {
                    errors.push("SE without matching ST".into());
                } else {
                    message_count += 1;
                    if in_gs {
                        current_gs_st_count += 1;
                    }
                    match elements.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                        Some(decl_str) => match decl_str.parse::<usize>() {
                            Ok(declared) if declared != current_st_segments => {
                                errors.push(format!(
                                    "SE segment count mismatch: declared {declared}, actual {current_st_segments}"
                                ));
                            }
                            Ok(_) => {}
                            Err(_) => errors.push(format!("invalid SE segment count '{decl_str}'")),
                        },
                        None => errors.push("SE missing mandatory segment count".into()),
                    }
                    match (
                        &current_st_ctrl,
                        elements.get(2).map(|s| s.trim()).filter(|s| !s.is_empty()),
                    ) {
                        (Some(st_c), Some(se_c)) if st_c == se_c => {}
                        (Some(st_c), Some(se_c)) => {
                            errors.push(format!(
                                "ST/SE control number mismatch: {st_c} vs {se_c}"
                            ));
                        }
                        (None, Some(_)) => {
                            errors.push("SE cannot match missing ST transaction control number".into());
                        }
                        (_, None) => {
                            errors.push("SE missing mandatory transaction control number".into());
                        }
                    }
                    in_st = false;
                    current_st_ctrl = None;
                }
            }
            "IEA" => {
                if !saw_isa {
                    errors.push("IEA encountered before ISA".into());
                }
                if in_st {
                    errors.push("unclosed ST transaction set before IEA".into());
                }
                if in_gs {
                    errors.push("unclosed GS functional group before IEA".into());
                }
                saw_iea = true;
                match elements.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    Some(decl_groups) => match decl_groups.parse::<usize>() {
                        Ok(declared) if declared != group_count => {
                            errors.push(format!(
                                "IEA functional group count mismatch: declared {declared}, actual {group_count}"
                            ));
                        }
                        Ok(_) => {}
                        Err(_) => errors.push(format!("invalid IEA group count '{decl_groups}'")),
                    },
                    None => errors.push("IEA missing mandatory functional group count".into()),
                }
                match (&icn, elements.get(2).map(|s| s.trim()).filter(|s| !s.is_empty())) {
                    (Some(isa_icn), Some(iea_icn)) if isa_icn == iea_icn => {}
                    (Some(isa_icn), Some(iea_icn)) => {
                        errors.push(format!(
                            "ISA/IEA control number mismatch: {isa_icn} vs {iea_icn}"
                        ));
                    }
                    (None, Some(_)) => {
                        errors.push("IEA cannot match missing ISA interchange control number".into());
                    }
                    (_, None) => {
                        errors.push("IEA missing mandatory interchange control number".into());
                    }
                }
            }
            _ => {}
        }
    }

    if in_st {
        errors.push("unterminated ST transaction set (missing SE)".into());
    }
    if in_gs {
        errors.push("unterminated GS functional group (missing GE)".into());
    }
    if !saw_iea {
        errors.push("missing IEA interchange trailer".into());
    }

    EdiInspection {
        standard: EdiStandard::X12,
        valid: errors.is_empty(),
        sender_id,
        receiver_id,
        interchange_control_number: icn,
        message_types,
        message_count,
        segment_count: segments.len(),
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_edifact_invoice() {
        let sample = concat!(
            "UNA:+.? '",
            "UNB+UNOA:3+ACME_SUPPLIER:14+RETAIL_BUYER:14+261226:1200+000001'",
            "UNH+1+INVOIC:D:96A:UN'",
            "BGM+380+INV2026001+9'",
            "DTM+137:20261226:102'",
            "UNT+4+1'",
            "UNZ+1+000001'"
        );
        let res = inspect_edi(sample.as_bytes());
        assert_eq!(res.standard, EdiStandard::Edifact);
        assert!(res.valid, "errors: {:?}", res.errors);
        assert_eq!(res.sender_id.as_deref(), Some("ACME_SUPPLIER"));
        assert_eq!(res.receiver_id.as_deref(), Some("RETAIL_BUYER"));
        assert_eq!(res.message_types, vec!["INVOIC"]);
        assert_eq!(res.message_count, 1);
    }

    #[test]
    fn detects_edifact_segment_count_error() {
        let bad = "UNB+UNOA:3+A+B+261226:1200+1'UNH+1+ORDERS:D:96A:UN'BGM+220+PO1'UNT+99+1'UNZ+1+1'";
        let res = inspect_edi(bad.as_bytes());
        assert!(!res.valid);
        assert!(res.errors.iter().any(|e| e.contains("UNT segment count")));
    }

    #[test]
    fn handles_malformed_multibyte_utf8_una_without_panic() {
        let evil = "UNA€€€€€€UNB+UNOA:3'";
        let res = inspect_edi(evil.as_bytes());
        assert_eq!(res.standard, EdiStandard::Edifact);
        assert!(!res.valid);
    }

    #[test]
    fn validates_x12_850_purchase_order() {
        let sample = concat!(
            "ISA*00*          *00*          *ZZ*SENDERID       *ZZ*RECEIVERID     *261226*1200*U*00401*000000001*0*P*:~",
            "GS*PO*SENDERID*RECEIVERID*20261226*1200*1*X*004010~",
            "ST*850*0001~",
            "BEG*00*SA*PO-9991**20261226~",
            "SE*3*0001~",
            "GE*1*1~",
            "IEA*1*000000001~"
        );
        let res = inspect_edi(sample.as_bytes());
        assert_eq!(res.standard, EdiStandard::X12);
        assert!(res.valid, "errors: {:?}", res.errors);
        assert_eq!(res.sender_id.as_deref(), Some("SENDERID"));
        assert_eq!(res.receiver_id.as_deref(), Some("RECEIVERID"));
        assert_eq!(res.message_types, vec!["850"]);
    }
}

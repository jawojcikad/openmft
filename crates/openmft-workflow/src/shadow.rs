use crate::engine::execute_workflow_on_file;
use anyhow::Result;
use openmft_core::{AuditLedger, OpenMftConfig, WorkflowConfig, WorkflowStep};
use openmft_crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowDiffEntry {
    pub filename: String,
    pub status: String,
    pub openmft_sha256: Option<String>,
    pub baseline_sha256: Option<String>,
    pub openmft_bytes: Option<u64>,
    pub baseline_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowDiffReport {
    pub workflow_id: String,
    pub total_files_compared: usize,
    pub exact_matches: usize,
    pub mismatches: usize,
    pub missing_in_baseline: usize,
    pub missing_in_openmft: usize,
    pub parity_percent: f64,
    pub non_deterministic_warnings: Vec<String>,
    pub entries: Vec<ShadowDiffEntry>,
}

/// Run a workflow in Shadow Mode over `input_dir` and compare output files 1:1 (SHA-256)
/// against legacy MFT outputs in `baseline_dir`.
pub async fn run_shadow_diff(
    config: &OpenMftConfig,
    workflow: &WorkflowConfig,
    input_dir: &Path,
    baseline_dir: &Path,
    shadow_output_dir: &Path,
    ledger: &AuditLedger,
) -> Result<ShadowDiffReport> {
    tokio::fs::create_dir_all(shadow_output_dir).await?;

    let mut openmft_outputs: BTreeMap<String, (String, u64)> = BTreeMap::new();
    for entry in WalkDir::new(input_dir)
        .max_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if entry.file_type().is_file() {
            let res = execute_workflow_on_file(
                config,
                workflow,
                entry.path(),
                None,
                Some(shadow_output_dir),
                ledger,
                None,
            )
            .await?;
            openmft_outputs.insert(
                res.final_filename,
                (res.output_sha256, res.output_bytes.len() as u64),
            );
        }
    }

    let mut baseline_outputs: BTreeMap<String, (String, u64)> = BTreeMap::new();
    if baseline_dir.exists() {
        for entry in WalkDir::new(baseline_dir)
            .max_depth(1)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if entry.file_type().is_file() {
                let fname = entry.file_name().to_string_lossy().to_string();
                let data = tokio::fs::read(entry.path()).await?;
                baseline_outputs.insert(fname, (sha256_hex(&data), data.len() as u64));
            }
        }
    }

    let all_names: BTreeSet<String> = openmft_outputs
        .keys()
        .chain(baseline_outputs.keys())
        .cloned()
        .collect();

    let mut exact_matches = 0usize;
    let mut mismatches = 0usize;
    let mut missing_in_baseline = 0usize;
    let mut missing_in_openmft = 0usize;
    let mut entries = Vec::new();

    for name in all_names {
        match (openmft_outputs.get(&name), baseline_outputs.get(&name)) {
            (Some((o_hash, o_len)), Some((b_hash, b_len))) => {
                let status = if o_hash == b_hash {
                    exact_matches += 1;
                    "match"
                } else {
                    mismatches += 1;
                    "mismatch"
                };
                entries.push(ShadowDiffEntry {
                    filename: name,
                    status: status.into(),
                    openmft_sha256: Some(o_hash.clone()),
                    baseline_sha256: Some(b_hash.clone()),
                    openmft_bytes: Some(*o_len),
                    baseline_bytes: Some(*b_len),
                });
            }
            (Some((o_hash, o_len)), None) => {
                missing_in_baseline += 1;
                entries.push(ShadowDiffEntry {
                    filename: name,
                    status: "missing_in_baseline".into(),
                    openmft_sha256: Some(o_hash.clone()),
                    baseline_sha256: None,
                    openmft_bytes: Some(*o_len),
                    baseline_bytes: None,
                });
            }
            (None, Some((b_hash, b_len))) => {
                missing_in_openmft += 1;
                entries.push(ShadowDiffEntry {
                    filename: name,
                    status: "missing_in_openmft".into(),
                    openmft_sha256: None,
                    baseline_sha256: Some(b_hash.clone()),
                    openmft_bytes: None,
                    baseline_bytes: Some(*b_len),
                });
            }
            (None, None) => {}
        }
    }

    let total = entries.len();
    let parity_percent = if total == 0 {
        100.0
    } else {
        ((exact_matches as f64 / total as f64) * 1000.0).round() / 10.0
    };

    let mut non_deterministic_warnings = Vec::new();
    for step in &workflow.steps {
        match step {
            WorkflowStep::PgpEncrypt { .. } => non_deterministic_warnings.push(
                "pgp_encrypt uses random session keys; raw ciphertext SHA-256 will differ from legacy baseline (compare decrypted plaintext)".into(),
            ),
            WorkflowStep::PgpSign { .. } => non_deterministic_warnings.push(
                "pgp_sign embeds signing timestamps; raw signed output SHA-256 may differ from legacy baseline".into(),
            ),
            WorkflowStep::Rename { template } if template.contains("{uuid}") || template.contains("{timestamp}") => {
                non_deterministic_warnings.push(format!(
                    "rename template '{template}' contains non-deterministic placeholder"
                ));
            }
            _ => {}
        }
    }

    Ok(ShadowDiffReport {
        workflow_id: workflow.id.clone(),
        total_files_compared: total,
        exact_matches,
        mismatches,
        missing_in_baseline,
        missing_in_openmft,
        parity_percent,
        non_deterministic_warnings,
        entries,
    })
}

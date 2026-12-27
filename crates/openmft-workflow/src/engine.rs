use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use openmft_as2::{As2SendRequest, send_as2_message};
use openmft_core::{
    AuditLedger, EventBus, MftEvent, NewAuditEvent, OpenMftConfig, WorkflowConfig, WorkflowRunRecord,
    WorkflowStep,
};
use openmft_crypto::{pgp_ops, sha256_hex};
use openmft_sftp::{SftpPushTarget, sftp_upload_bytes};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

const MAX_DECOMPRESS_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB zip-bomb protection
const MAX_WORKFLOW_INPUT_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB OOM protection
const MAX_OUTPUT_FILENAME_LEN: usize = 180; // Leaves safe headroom under NAME_MAX (255) for prefixes/suffixes

/// Returned (wrapped in `anyhow::Error`) when a workflow failed AND persisting the payload
/// to its configured `dead_letter_dir` also failed, signalling the runner NOT to delete the job.
#[derive(Debug, thiserror::Error)]
#[error("workflow failed ({workflow_err}) and dead-letter write also failed ({dlq_err})")]
pub struct DlqPersistenceError {
    pub workflow_err: String,
    pub dlq_err: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepExecutionLog {
    pub index: usize,
    pub step_type: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowExecutionResult {
    pub run_id: String,
    pub workflow_id: String,
    pub shadow_mode: bool,
    pub input_file: PathBuf,
    pub input_sha256: String,
    pub final_filename: String,
    pub output_path: Option<PathBuf>,
    pub output_bytes: Vec<u8>,
    pub output_sha256: String,
    pub steps: Vec<StepExecutionLog>,
}

/// Execute a workflow pipeline on a single input file with retry, dead-lettering, and optional Shadow Mode.
pub async fn execute_workflow_on_file(
    config: &OpenMftConfig,
    workflow: &WorkflowConfig,
    input_path: &Path,
    partner_id: Option<&str>,
    force_shadow_dir: Option<&Path>,
    ledger: &AuditLedger,
    events: Option<&EventBus>,
) -> Result<WorkflowExecutionResult> {
    let run_id = Uuid::new_v4().to_string();
    let started_at = Utc::now().to_rfc3339();
    let shadow_mode = workflow.shadow_mode || force_shadow_dir.is_some();
    let shadow_dir = force_shadow_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| config.data_dir.join("shadow").join(&workflow.id));

    let initial_name = input_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("payload.dat")
        .to_string();

    // Single-open bounded read prevents TOCTOU OOM if the file grows between stat() and read().
    // Record any pre-execution input error in both `workflow_runs` and the hash-chained audit ledger!
    let read_input_res: Result<Vec<u8>> = async {
        let file = tokio::fs::File::open(input_path)
            .await
            .with_context(|| format!("failed to open workflow input {:?}", input_path))?;
        let mut buf = Vec::new();
        let mut limited = tokio::io::AsyncReadExt::take(file, MAX_WORKFLOW_INPUT_BYTES + 1);
        tokio::io::AsyncReadExt::read_to_end(&mut limited, &mut buf)
            .await
            .with_context(|| format!("failed to read workflow input {:?}", input_path))?;
        if buf.len() as u64 > MAX_WORKFLOW_INPUT_BYTES {
            return Err(anyhow!(
                "workflow input {:?} exceeds maximum limit ({MAX_WORKFLOW_INPUT_BYTES} bytes)",
                input_path
            ));
        }
        Ok(buf)
    }
    .await;

    let initial_bytes = match read_input_res {
        Ok(b) => b,
        Err(err) => {
            let finished_at = Utc::now().to_rfc3339();
            let fail_run = WorkflowRunRecord {
                run_id: run_id.clone(),
                workflow_id: workflow.id.clone(),
                started_at,
                finished_at,
                status: "failed".into(),
                shadow_mode,
                input_file: input_path.display().to_string(),
                input_sha256: String::new(),
                output_file: None,
                output_sha256: None,
                steps_json: "[]".into(),
                error_message: Some(err.to_string()),
            };
            let fail_ev = NewAuditEvent {
                protocol: "workflow".into(),
                action: "run".into(),
                direction: "internal".into(),
                partner_id: partner_id.map(str::to_string),
                filename: Some(initial_name),
                bytes: None,
                sha256: None,
                mic: None,
                mdn_status: None,
                status: "failed".into(),
                detail: serde_json::json!({
                    "run_id": run_id,
                    "workflow_id": workflow.id,
                    "stage": "input_read",
                    "error": err.to_string(),
                }),
            };
            let l_bg = ledger.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = l_bg.record_workflow_run(&fail_run);
                let _ = l_bg.record(fail_ev);
            })
            .await;
            return Err(err);
        }
    };
    let input_sha256 = sha256_hex(&initial_bytes);

    let max_attempts = workflow.retry.max_attempts.max(1);
    let mut backoff = workflow.retry.initial_backoff_ms.max(50);
    let mut last_err: Option<anyhow::Error> = None;

    for attempt in 1..=max_attempts {
        match run_steps_once(
            config,
            workflow,
            &initial_name,
            &initial_bytes,
            partner_id,
            shadow_mode,
            &shadow_dir,
            ledger,
        )
        .await
        {
            Ok((final_filename, output_bytes, output_path, step_logs)) => {
                let finished_at = Utc::now().to_rfc3339();
                let output_sha256 = sha256_hex(&output_bytes);
                let status = if shadow_mode { "shadow" } else { "ok" }.to_string();

                let record = WorkflowRunRecord {
                    run_id: run_id.clone(),
                    workflow_id: workflow.id.clone(),
                    started_at,
                    finished_at,
                    status: status.clone(),
                    shadow_mode,
                    input_file: input_path.display().to_string(),
                    input_sha256: input_sha256.clone(),
                    output_file: output_path.as_ref().map(|p| p.display().to_string()),
                    output_sha256: Some(output_sha256.clone()),
                    steps_json: serde_json::to_string(&step_logs)?,
                    error_message: None,
                };
                let audit_ev = NewAuditEvent {
                    protocol: "workflow".into(),
                    action: if shadow_mode { "shadow_run" } else { "run" }.into(),
                    direction: "internal".into(),
                    partner_id: partner_id.map(str::to_string),
                    filename: Some(final_filename.clone()),
                    bytes: Some(output_bytes.len() as u64),
                    sha256: Some(output_sha256.clone()),
                    mic: None,
                    mdn_status: None,
                    status: status.clone(),
                    detail: serde_json::json!({
                        "run_id": run_id,
                        "workflow_id": workflow.id,
                        "attempts": attempt,
                        "shadow_mode": shadow_mode,
                        "steps": step_logs,
                    }),
                };
                let l_bg = ledger.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = l_bg.record_workflow_run(&record);
                    let _ = l_bg.record(audit_ev);
                })
                .await;
                if let Some(bus) = events {
                    bus.publish(MftEvent::WorkflowCompleted {
                        workflow_id: workflow.id.clone(),
                        run_id: run_id.clone(),
                        status,
                        shadow_mode,
                    });
                }

                return Ok(WorkflowExecutionResult {
                    run_id,
                    workflow_id: workflow.id.clone(),
                    shadow_mode,
                    input_file: input_path.to_path_buf(),
                    input_sha256,
                    final_filename,
                    output_path,
                    output_bytes,
                    output_sha256,
                    steps: step_logs,
                });
            }
            Err(e) => {
                last_err = Some(e);
                if attempt < max_attempts {
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                    backoff = (backoff * 2).min(workflow.retry.max_backoff_ms.max(backoff));
                }
            }
        }
    }

    let err = last_err.unwrap_or_else(|| anyhow!("workflow failed without error detail"));
    // Write to dead-letter directory atomically if configured; NEVER silently discard DLQ write failures!
    let mut dlq_saved_path: Option<PathBuf> = None;
    let mut dlq_error: Option<String> = None;
    if let Some(dlq) = &workflow.retry.dead_letter_dir {
        let safe_dlq_name = sanitize_output_filename(&initial_name);
        let dlq_path = dlq.join(format!("{}_{}", run_id, safe_dlq_name));
        let dlq_res: Result<()> = async {
            tokio::fs::create_dir_all(dlq).await?;
            atomic_write_file(dlq, &dlq_path, &initial_bytes).await
        }
        .await;
        match dlq_res {
            Ok(()) => dlq_saved_path = Some(dlq_path),
            Err(e) => {
                dlq_error = Some(e.to_string());
            }
        }
    }

    let finished_at = Utc::now().to_rfc3339();
    let fail_run = WorkflowRunRecord {
        run_id: run_id.clone(),
        workflow_id: workflow.id.clone(),
        started_at,
        finished_at,
        status: "failed".into(),
        shadow_mode,
        input_file: input_path.display().to_string(),
        input_sha256,
        output_file: dlq_saved_path.as_ref().map(|p| p.display().to_string()),
        output_sha256: None,
        steps_json: "[]".into(),
        error_message: Some(match &dlq_error {
            Some(de) => format!("{err}; DLQ write failed: {de}"),
            None => err.to_string(),
        }),
    };
    let fail_ev = NewAuditEvent {
        protocol: "workflow".into(),
        action: "run".into(),
        direction: "internal".into(),
        partner_id: partner_id.map(str::to_string),
        filename: Some(initial_name),
        bytes: Some(initial_bytes.len() as u64),
        sha256: None,
        mic: None,
        mdn_status: None,
        status: "failed".into(),
        detail: serde_json::json!({
            "run_id": run_id,
            "workflow_id": workflow.id,
            "error": err.to_string(),
            "dlq_path": dlq_saved_path,
            "dlq_error": dlq_error,
        }),
    };
    let l_bg = ledger.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let _ = l_bg.record_workflow_run(&fail_run);
        let _ = l_bg.record(fail_ev);
    })
    .await;

    if let Some(de) = dlq_error {
        return Err(anyhow::Error::new(DlqPersistenceError {
            workflow_err: err.to_string(),
            dlq_err: de,
        }));
    }
    Err(err)
}

#[allow(clippy::too_many_arguments)]
async fn run_steps_once(
    config: &OpenMftConfig,
    workflow: &WorkflowConfig,
    initial_name: &str,
    initial_bytes: &[u8],
    partner_id: Option<&str>,
    shadow_mode: bool,
    shadow_dir: &Path,
    ledger: &AuditLedger,
) -> Result<(String, Vec<u8>, Option<PathBuf>, Vec<StepExecutionLog>)> {
    let mut current_name = initial_name.to_string();
    let mut current_bytes = initial_bytes.to_vec();
    let mut last_output_path: Option<PathBuf> = None;
    let mut logs = Vec::new();

    for (idx, step) in workflow.steps.iter().enumerate() {
        match step {
            WorkflowStep::EdiValidate {
                expected_standard,
                fail_on_error,
            } => {
                let info = openmft_edi::inspect_edi(&current_bytes);
                let std_name = format!("{:?}", info.standard).to_uppercase();
                let mut ok = info.valid;
                let mut err_msgs = info.errors.clone();
                if let Some(exp) = expected_standard
                    && !std_name.eq_ignore_ascii_case(exp)
                {
                    ok = false;
                    err_msgs.push(format!("expected EDI standard {exp}, got {std_name}"));
                }
                if !ok && *fail_on_error {
                    return Err(anyhow!("EDI validation failed: {}", err_msgs.join("; ")));
                }
                logs.push(StepExecutionLog {
                    index: idx,
                    step_type: "edi_validate".into(),
                    status: if ok { "ok" } else { "warn" }.into(),
                    detail: format!(
                        "{std_name} messages={:?} valid={ok}",
                        info.message_types
                    ),
                });
            }
            WorkflowStep::PgpEncrypt {
                recipient_key_path,
                armor,
            } => {
                let key_path = recipient_key_path.clone();
                let data = current_bytes;
                let armor_flag = *armor;
                current_bytes = tokio::task::spawn_blocking(move || {
                    let pub_key = pgp_ops::load_public_key(&key_path)?;
                    pgp_ops::encrypt_bytes(&pub_key, &data, armor_flag)
                })
                .await
                .context("PGP encrypt worker panicked")??;
                logs.push(StepExecutionLog {
                    index: idx,
                    step_type: "pgp_encrypt".into(),
                    status: "ok".into(),
                    detail: format!("encrypted {} bytes (armor={armor})", current_bytes.len()),
                });
            }
            WorkflowStep::PgpDecrypt {
                secret_key_path,
                passphrase,
            } => {
                let key_path = secret_key_path.clone();
                let pw = passphrase.clone();
                let data = current_bytes;
                current_bytes = tokio::task::spawn_blocking(move || {
                    let sec_key = pgp_ops::load_secret_key(&key_path)?;
                    pgp_ops::decrypt_bytes(&sec_key, pw.as_deref(), &data)
                })
                .await
                .context("PGP decrypt worker panicked")??;
                logs.push(StepExecutionLog {
                    index: idx,
                    step_type: "pgp_decrypt".into(),
                    status: "ok".into(),
                    detail: format!("decrypted {} bytes", current_bytes.len()),
                });
            }
            WorkflowStep::PgpSign {
                secret_key_path,
                passphrase,
            } => {
                let key_path = secret_key_path.clone();
                let pw = passphrase.clone();
                let data = current_bytes;
                current_bytes = tokio::task::spawn_blocking(move || {
                    let sec_key = pgp_ops::load_secret_key(&key_path)?;
                    pgp_ops::sign_bytes(&sec_key, pw.as_deref(), &data, true)
                })
                .await
                .context("PGP sign worker panicked")??;
                logs.push(StepExecutionLog {
                    index: idx,
                    step_type: "pgp_sign".into(),
                    status: "ok".into(),
                    detail: format!("signed {} bytes", current_bytes.len()),
                });
            }
            WorkflowStep::PgpVerify { public_key_path } => {
                let key_path = public_key_path.clone();
                let data = current_bytes;
                current_bytes = tokio::task::spawn_blocking(move || {
                    let pub_key = pgp_ops::load_public_key(&key_path)?;
                    pgp_ops::verify_bytes(&pub_key, &data)
                })
                .await
                .context("PGP verify worker panicked")??;
                logs.push(StepExecutionLog {
                    index: idx,
                    step_type: "pgp_verify".into(),
                    status: "ok".into(),
                    detail: format!("verified {} bytes", current_bytes.len()),
                });
            }
            WorkflowStep::GzipCompress => {
                let data = current_bytes;
                current_bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
                    encoder.write_all(&data)?;
                    Ok(encoder.finish()?)
                })
                .await
                .context("gzip compress worker panicked")??;
                if !current_name.ends_with(".gz") {
                    current_name.push_str(".gz");
                }
                logs.push(StepExecutionLog {
                    index: idx,
                    step_type: "gzip_compress".into(),
                    status: "ok".into(),
                    detail: format!("compressed to {} bytes", current_bytes.len()),
                });
            }
            WorkflowStep::GzipDecompress => {
                let data = current_bytes;
                current_bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                    // Use MultiGzDecoder per RFC 1952 §2.2 so multi-member `.gz` streams never truncate
                    let decoder = MultiGzDecoder::new(data.as_slice());
                    let mut limited = decoder.take(MAX_DECOMPRESS_BYTES + 1);
                    let mut out = Vec::new();
                    limited.read_to_end(&mut out)?;
                    if out.len() as u64 > MAX_DECOMPRESS_BYTES {
                        return Err(anyhow!(
                            "gzip decompression exceeded maximum safety limit ({MAX_DECOMPRESS_BYTES} bytes)"
                        ));
                    }
                    Ok(out)
                })
                .await
                .context("gzip decompress worker panicked")??;
                if let Some(stripped) = current_name.strip_suffix(".gz") {
                    current_name = stripped.to_string();
                }
                logs.push(StepExecutionLog {
                    index: idx,
                    step_type: "gzip_decompress".into(),
                    status: "ok".into(),
                    detail: format!("decompressed to {} bytes", current_bytes.len()),
                });
            }
            WorkflowStep::Rename { template } => {
                current_name = sanitize_output_filename(&render_filename_template(
                    template,
                    &current_name,
                    partner_id,
                ));
                logs.push(StepExecutionLog {
                    index: idx,
                    step_type: "rename".into(),
                    status: "ok".into(),
                    detail: format!("renamed to {current_name}"),
                });
            }
            WorkflowStep::CopyLocal {
                destination_dir,
                overwrite,
            } => {
                let target_dir = if shadow_mode {
                    shadow_dir.to_path_buf()
                } else {
                    destination_dir.clone()
                };
                tokio::fs::create_dir_all(&target_dir).await?;
                let safe_name = sanitize_output_filename(&current_name);
                let dest_path = target_dir.join(&safe_name);
                if *overwrite {
                    atomic_write_file(&target_dir, &dest_path, &current_bytes).await?;
                } else {
                    atomic_write_file_no_overwrite(&target_dir, &dest_path, &current_bytes).await?;
                }
                last_output_path = Some(dest_path.clone());
                logs.push(StepExecutionLog {
                    index: idx,
                    step_type: "copy_local".into(),
                    status: if shadow_mode { "shadow" } else { "ok" }.into(),
                    detail: format!("wrote {:?}", dest_path),
                });
            }
            WorkflowStep::SftpPush {
                host,
                port,
                username,
                password,
                private_key_path,
                host_key_fingerprint,
                allow_insecure_host_key,
                remote_dir,
            } => {
                let safe_name = sanitize_output_filename(&current_name);
                let remote_path = format!(
                    "{}/{}",
                    remote_dir.trim_end_matches('/'),
                    safe_name
                );
                if shadow_mode {
                    tokio::fs::create_dir_all(shadow_dir).await?;
                    let shadow_out = shadow_dir.join(&safe_name);
                    atomic_write_file(shadow_dir, &shadow_out, &current_bytes).await?;
                    last_output_path = Some(shadow_out);
                    logs.push(StepExecutionLog {
                        index: idx,
                        step_type: "sftp_push".into(),
                        status: "shadow".into(),
                        detail: format!(
                            "SHADOW simulated SFTP push to {username}@{host}:{port}{remote_path}"
                        ),
                    });
                } else {
                    let target = SftpPushTarget {
                        host: host.clone(),
                        port: *port,
                        username: username.clone(),
                        password: password.clone(),
                        private_key_path: private_key_path.clone(),
                        host_key_fingerprint: host_key_fingerprint.clone(),
                        allow_insecure_host_key: *allow_insecure_host_key,
                    };
                    sftp_upload_bytes(&target, &remote_path, &current_bytes).await?;
                    logs.push(StepExecutionLog {
                        index: idx,
                        step_type: "sftp_push".into(),
                        status: "ok".into(),
                        detail: format!("uploaded to {username}@{host}:{port}{remote_path}"),
                    });
                }
            }
            WorkflowStep::As2Send {
                partner_id: target_pid,
                subject,
            } => {
                let safe_name = sanitize_output_filename(&current_name);
                if shadow_mode {
                    tokio::fs::create_dir_all(shadow_dir).await?;
                    let shadow_out = shadow_dir.join(&safe_name);
                    atomic_write_file(shadow_dir, &shadow_out, &current_bytes).await?;
                    last_output_path = Some(shadow_out);
                    logs.push(StepExecutionLog {
                        index: idx,
                        step_type: "as2_send".into(),
                        status: "shadow".into(),
                        detail: format!(
                            "SHADOW simulated AS2 send to partner '{target_pid}' ({} bytes)",
                            current_bytes.len()
                        ),
                    });
                } else {
                    let partner = config
                        .find_partner(target_pid)
                        .ok_or_else(|| anyhow!("AS2 partner '{target_pid}' not found"))?;
                    let outcome = send_as2_message(
                        config,
                        partner,
                        As2SendRequest {
                            filename: current_name.clone(),
                            content_type: "application/octet-stream".into(),
                            payload: current_bytes.clone(),
                            subject: subject.clone(),
                        },
                        Some(ledger),
                    )
                    .await?;
                    logs.push(StepExecutionLog {
                        index: idx,
                        step_type: "as2_send".into(),
                        status: "ok".into(),
                        detail: format!(
                            "AS2 delivered msg={} mic_matched={} mdn_signed={}",
                            outcome.message_id, outcome.mic_matched, outcome.mdn_signature_verified
                        ),
                    });
                }
            }
            WorkflowStep::HttpWebhook {
                url,
                method,
                include_metadata,
            } => {
                if shadow_mode {
                    logs.push(StepExecutionLog {
                        index: idx,
                        step_type: "http_webhook".into(),
                        status: "shadow".into(),
                        detail: format!("SHADOW simulated {method} webhook to {url}"),
                    });
                } else {
                    let client = reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .connect_timeout(Duration::from_secs(15))
                        .timeout(Duration::from_secs(60))
                        .build()?;
                    let mut req = match method.to_ascii_uppercase().as_str() {
                        "PUT" => client.put(url),
                        _ => client.post(url),
                    };
                    if *include_metadata {
                        req = req
                            .header("X-OpenMFT-Filename", sanitize_output_filename(&current_name))
                            .header("X-OpenMFT-Workflow", &workflow.id)
                            .header("X-OpenMFT-SHA256", sha256_hex(&current_bytes));
                    }
                    let resp = req.body(current_bytes.clone()).send().await?;
                    if !resp.status().is_success() {
                        return Err(anyhow!("webhook {url} returned HTTP {}", resp.status()));
                    }
                    logs.push(StepExecutionLog {
                        index: idx,
                        step_type: "http_webhook".into(),
                        status: "ok".into(),
                        detail: format!("{method} {url} -> HTTP {}", resp.status()),
                    });
                }
            }
        }
    }

    // In shadow mode, always persist final output artifact even if no terminal copy/push step ran
    if shadow_mode && last_output_path.is_none() {
        tokio::fs::create_dir_all(shadow_dir).await?;
        let out = shadow_dir.join(sanitize_output_filename(&current_name));
        atomic_write_file(shadow_dir, &out, &current_bytes).await?;
        last_output_path = Some(out);
    }

    Ok((current_name, current_bytes, last_output_path, logs))
}

async fn write_and_sync_temp_file(dir: &Path, data: &[u8]) -> Result<PathBuf> {
    use tokio::io::AsyncWriteExt;
    let tmp = dir.join(format!(".tmp.{}", Uuid::new_v4().simple()));
    let write_res: Result<()> = async {
        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .await?;
        f.write_all(data).await?;
        f.sync_all().await?;
        Ok(())
    }
    .await;
    if let Err(e) = write_res {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e);
    }
    Ok(tmp)
}

async fn sync_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(d) = tokio::fs::File::open(dir).await {
            let _ = d.sync_all().await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

async fn atomic_write_file(dir: &Path, dest: &Path, data: &[u8]) -> Result<()> {
    let tmp = write_and_sync_temp_file(dir, data).await?;
    if let Err(e) = tokio::fs::rename(&tmp, dest).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e.into());
    }
    sync_dir_best_effort(dir).await;
    Ok(())
}

/// Race-free non-overwriting atomic write using temp file + `hard_link` + unlink.
async fn atomic_write_file_no_overwrite(dir: &Path, dest: &Path, data: &[u8]) -> Result<()> {
    let tmp = write_and_sync_temp_file(dir, data).await?;
    let res = tokio::fs::hard_link(&tmp, dest).await;
    let _ = tokio::fs::remove_file(&tmp).await;
    match res {
        Ok(()) => {
            sync_dir_best_effort(dir).await;
            // Emit IN_CLOSE_WRITE without modifying file contents so Linux FolderWatch sees hard_link commits
            if let Ok(f) = tokio::fs::OpenOptions::new().append(true).open(dest).await {
                drop(f);
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(anyhow!("destination file already exists: {:?}", dest))
        }
        Err(e) => Err(e.into()),
    }
}

/// Strip directory components, unsafe characters, and excessive length so untrusted
/// filenames/templates can never escape directories or fail with `ENAMETOOLONG`.
pub fn sanitize_output_filename(name: &str) -> String {
    let base = Path::new(name)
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
    let capped: String = trimmed.chars().take(MAX_OUTPUT_FILENAME_LEN).collect();
    if capped.is_empty() || capped == "." || capped == ".." {
        "payload.dat".to_string()
    } else {
        capped
    }
}

fn render_filename_template(template: &str, current: &str, partner: Option<&str>) -> String {
    let path = Path::new(current);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or(current);
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    let now = Utc::now();
    template
        .replace("{stem}", stem)
        .replace("{ext}", ext)
        .replace("{filename}", current)
        .replace("{date}", &now.format("%Y%m%d").to_string())
        .replace("{timestamp}", &now.format("%Y%m%dT%H%M%SZ").to_string())
        .replace("{partner}", partner.unwrap_or("local"))
        .replace("{uuid}", &Uuid::new_v4().simple().to_string())
}

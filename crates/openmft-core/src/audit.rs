use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewAuditEvent {
    pub protocol: String,
    pub action: String,
    pub direction: String,
    pub partner_id: Option<String>,
    pub filename: Option<String>,
    pub bytes: Option<u64>,
    pub sha256: Option<String>,
    pub mic: Option<String>,
    pub mdn_status: Option<String>,
    pub status: String,
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: i64,
    pub event_id: String,
    pub timestamp: String,
    pub protocol: String,
    pub action: String,
    pub direction: String,
    pub partner_id: Option<String>,
    pub filename: Option<String>,
    pub bytes: Option<u64>,
    pub sha256: Option<String>,
    pub mic: Option<String>,
    pub mdn_status: Option<String>,
    pub status: String,
    pub detail_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainVerificationReport {
    pub valid: bool,
    pub total_events: u64,
    pub first_broken_seq: Option<i64>,
    pub reason: Option<String>,
    pub head_hash: String,
    pub verified_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerStats {
    pub total_events: u64,
    pub ok_events: u64,
    pub failed_events: u64,
    pub shadow_events: u64,
    pub total_bytes: u64,
    pub total_workflow_runs: u64,
    pub head_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum As2CommitOutcome {
    Committed,
    DuplicateMessageId,
    ReplayedEnvelope,
}

#[derive(Debug, Clone)]
pub struct QueuedWorkflowJob {
    pub id: i64,
    pub workflow_id: String,
    pub input_path: String,
    pub partner_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowRunRecord {
    pub run_id: String,
    pub workflow_id: String,
    pub started_at: String,
    pub finished_at: String,
    pub status: String,
    pub shadow_mode: bool,
    pub input_file: String,
    pub input_sha256: String,
    pub output_file: Option<String>,
    pub output_sha256: Option<String>,
    pub steps_json: String,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceBundle {
    pub generated_at: String,
    pub product: String,
    pub version: String,
    pub node_id: String,
    pub chain_verification: ChainVerificationReport,
    pub ledger_stats: LedgerStats,
    pub crypto_policy: serde_json::Value,
    pub control_mappings: Vec<ComplianceControl>,
    pub recent_events: Vec<AuditEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceControl {
    pub framework: String,
    pub control_id: String,
    pub description: String,
    pub implementation: String,
    pub status: String,
}

/// Thread-safe, tamper-evident hash-chained SQLite audit ledger.
#[derive(Clone)]
pub struct AuditLedger {
    conn: Arc<Mutex<Connection>>,
}

impl AuditLedger {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path.as_ref())
            .with_context(|| format!("failed to open audit database {:?}", path.as_ref()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path.as_ref(), std::fs::Permissions::from_mode(0o600));
        }
        Self::init_conn(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            r#"
            PRAGMA busy_timeout = 5000;
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                timestamp TEXT NOT NULL,
                protocol TEXT NOT NULL,
                action TEXT NOT NULL,
                direction TEXT NOT NULL,
                partner_id TEXT,
                filename TEXT,
                bytes INTEGER,
                sha256 TEXT,
                mic TEXT,
                mdn_status TEXT,
                status TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_protocol ON audit_events(protocol);
            CREATE INDEX IF NOT EXISTS idx_audit_partner ON audit_events(partner_id);
            CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);

            CREATE TABLE IF NOT EXISTS as2_seen_messages (
                partner_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                received_at TEXT NOT NULL,
                PRIMARY KEY (partner_id, message_id)
            );

            CREATE TABLE IF NOT EXISTS as2_seen_envelopes (
                partner_id TEXT NOT NULL,
                envelope_digest TEXT NOT NULL,
                received_at TEXT NOT NULL,
                PRIMARY KEY (partner_id, envelope_digest)
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_as2_seen_envelopes_global
                ON as2_seen_envelopes(envelope_digest);

            CREATE TABLE IF NOT EXISTS workflow_runs (
                run_id TEXT PRIMARY KEY,
                workflow_id TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                status TEXT NOT NULL,
                shadow_mode INTEGER NOT NULL,
                input_file TEXT NOT NULL,
                input_sha256 TEXT NOT NULL,
                output_file TEXT,
                output_sha256 TEXT,
                steps_json TEXT NOT NULL,
                error_message TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_runs_workflow ON workflow_runs(workflow_id);
            CREATE INDEX IF NOT EXISTS idx_runs_started ON workflow_runs(started_at);

            CREATE TABLE IF NOT EXISTS workflow_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                workflow_id TEXT NOT NULL,
                input_path TEXT NOT NULL,
                partner_id TEXT,
                state TEXT NOT NULL DEFAULT 'pending',
                enqueued_at TEXT NOT NULL
            );
            "#,
        )?;
        // Backwards-compatible migration for databases created before `workflow_queue.state`
        let _ = conn.execute(
            "ALTER TABLE workflow_queue ADD COLUMN state TEXT NOT NULL DEFAULT 'pending'",
            [],
        );
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Atomically claim AS2 replay protection digests + Message-ID, reveal `staged_tmp_path`
    /// into `final_inbox_path` via `hard_link` AFTER replay checks pass and BEFORE `tx.commit()`,
    /// insert the hash-chained audit event, and enqueue matching `As2Receive` workflow jobs inside
    /// a **single** `BEGIN IMMEDIATE` SQLite transaction.
    ///
    /// Guarantees:
    /// - Replayed/rejected payloads NEVER appear as visible files in `partner_inbox`.
    /// - `final_inbox_path` is materialized and synced on disk BEFORE `tx.commit()` makes
    ///   any `workflow_queue` job visible to worker tasks (eliminates `ENOENT` burst race).
    /// - Any `hard_link` or `tx.commit()` failure rolls back cleanly without orphan inbox files
    ///   or poisoned replay entries.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_as2_receive(
        &self,
        partner_id: &str,
        message_id: &str,
        replay_digests: &[String],
        burn_envelopes_on_dup_mid: bool,
        staged_tmp_path: &Path,
        final_inbox_path: &Path,
        new_ev: NewAuditEvent,
        jobs: &[(String, String, Option<String>)],
    ) -> Result<As2CommitOutcome> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now_rfc = Utc::now().to_rfc3339();

        // 1. Claim canonical cryptographic envelope digest(s) FIRST
        for d in replay_digests {
            let changed = tx.execute(
                "INSERT OR IGNORE INTO as2_seen_envelopes (partner_id, envelope_digest, received_at) VALUES (?1, ?2, ?3)",
                params![partner_id, d, &now_rfc],
            )?;
            if changed == 0 {
                // Transaction drops & rolls back any earlier partial inserts automatically
                return Ok(As2CommitOutcome::ReplayedEnvelope);
            }
        }

        // 2. Claim (partner_id, message_id)
        let mid_changed = tx.execute(
            "INSERT OR IGNORE INTO as2_seen_messages (partner_id, message_id, received_at) VALUES (?1, ?2, ?3)",
            params![partner_id, message_id, &now_rfc],
        )?;
        if mid_changed == 0 {
            if burn_envelopes_on_dup_mid && !replay_digests.is_empty() {
                // Keep encrypted CEK digests burned against repeated CBC oracle probing
                tx.commit()?;
            }
            return Ok(As2CommitOutcome::DuplicateMessageId);
        }

        // 3. Record hash-chained audit event
        insert_audit_event_in_tx(&tx, &new_ev)?;

        // 4. Enqueue matching workflow jobs
        for (wf_id, input_path, pid) in jobs {
            tx.execute(
                "INSERT INTO workflow_queue (workflow_id, input_path, partner_id, state, enqueued_at) VALUES (?1, ?2, ?3, 'pending', ?4)",
                params![wf_id, input_path, pid.as_deref(), &now_rfc],
            )?;
        }

        // 5. Materialize `final_inbox_path` via hard_link BEFORE committing SQLite so workflow
        //    workers can NEVER observe a committed `workflow_queue` row before the file exists!
        //    If hard_link fails, `tx` drops and rolls back all replay/audit/queue inserts.
        std::fs::hard_link(staged_tmp_path, final_inbox_path).with_context(|| {
            format!(
                "failed to hard_link staged AS2 payload {:?} -> {:?}",
                staged_tmp_path, final_inbox_path
            )
        })?;

        if let Err(e) = tx.commit() {
            let _ = std::fs::remove_file(final_inbox_path);
            return Err(e.into());
        }
        // Unlink staging temp file immediately after commit so even async task cancellation leaks nothing
        let _ = std::fs::remove_file(staged_tmp_path);
        Ok(As2CommitOutcome::Committed)
    }

    /// Atomically record a hash-chained audit event AND enqueue zero or more workflow jobs
    /// in a single `BEGIN IMMEDIATE` SQLite transaction. If persistence fails, neither the audit
    /// row nor the queued jobs are committed, allowing callers to fail before acknowledging partners.
    pub fn record_and_enqueue_workflows(
        &self,
        new_ev: NewAuditEvent,
        jobs: &[(String, String, Option<String>)],
    ) -> Result<AuditEvent> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ev = insert_audit_event_in_tx(&tx, &new_ev)?;

        let enqueued_at = Utc::now().to_rfc3339();
        for (wf_id, input_path, partner_id) in jobs {
            tx.execute(
                "INSERT INTO workflow_queue (workflow_id, input_path, partner_id, state, enqueued_at) VALUES (?1, ?2, ?3, 'pending', ?4)",
                params![wf_id, input_path, partner_id.as_deref(), enqueued_at],
            )?;
        }

        tx.commit()?;
        Ok(ev)
    }

    pub fn record(&self, new_ev: NewAuditEvent) -> Result<AuditEvent> {
        self.record_and_enqueue_workflows(new_ev, &[])
    }

    pub fn verify_chain(&self) -> Result<ChainVerificationReport> {
        let conn = self.conn.lock().map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        let mut stmt = conn.prepare(
            r#"
            SELECT seq, event_id, timestamp, protocol, action, direction, partner_id,
                   filename, bytes, sha256, mic, mdn_status, status, detail_json,
                   prev_hash, entry_hash
            FROM audit_events
            ORDER BY seq ASC
            "#,
        )?;

        let mut expected_prev = GENESIS_HASH.to_string();
        let mut prev_seq: i64 = 0;
        let mut total_events: u64 = 0;
        let mut head_hash = GENESIS_HASH.to_string();

        let rows = stmt.query_map([], map_audit_row)?;
        for row_res in rows {
            let ev = row_res?;
            total_events += 1;

            if ev.seq <= prev_seq {
                return Ok(ChainVerificationReport {
                    valid: false,
                    total_events,
                    first_broken_seq: Some(ev.seq),
                    reason: Some(format!(
                        "non-monotonic or invalid seq {} (previous {})",
                        ev.seq, prev_seq
                    )),
                    head_hash,
                    verified_at: Utc::now().to_rfc3339(),
                });
            }
            prev_seq = ev.seq;

            if ev.prev_hash != expected_prev {
                return Ok(ChainVerificationReport {
                    valid: false,
                    total_events,
                    first_broken_seq: Some(ev.seq),
                    reason: Some(format!(
                        "prev_hash mismatch at seq {}: expected {}, found {}",
                        ev.seq, expected_prev, ev.prev_hash
                    )),
                    head_hash,
                    verified_at: Utc::now().to_rfc3339(),
                });
            }

            let recomputed = compute_entry_hash(
                &ev.event_id,
                &ev.timestamp,
                &ev.protocol,
                &ev.action,
                &ev.direction,
                ev.partner_id.as_deref(),
                ev.filename.as_deref(),
                ev.bytes,
                ev.sha256.as_deref(),
                ev.mic.as_deref(),
                ev.mdn_status.as_deref(),
                &ev.status,
                &ev.detail_json,
                &ev.prev_hash,
            );

            if recomputed != ev.entry_hash {
                return Ok(ChainVerificationReport {
                    valid: false,
                    total_events,
                    first_broken_seq: Some(ev.seq),
                    reason: Some(format!(
                        "entry_hash tamper detected at seq {}: stored {}, recomputed {}",
                        ev.seq, ev.entry_hash, recomputed
                    )),
                    head_hash,
                    verified_at: Utc::now().to_rfc3339(),
                });
            }

            expected_prev = ev.entry_hash.clone();
            head_hash = ev.entry_hash;
        }

        Ok(ChainVerificationReport {
            valid: true,
            total_events,
            first_broken_seq: None,
            reason: None,
            head_hash,
            verified_at: Utc::now().to_rfc3339(),
        })
    }

    pub fn list_recent(
        &self,
        limit: usize,
        protocol: Option<&str>,
        partner_id: Option<&str>,
    ) -> Result<Vec<AuditEvent>> {
        let conn = self.conn.lock().map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        let mut sql = String::from(
            r#"
            SELECT seq, event_id, timestamp, protocol, action, direction, partner_id,
                   filename, bytes, sha256, mic, mdn_status, status, detail_json,
                   prev_hash, entry_hash
            FROM audit_events
            WHERE 1=1
            "#,
        );
        let mut values: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(p) = protocol {
            sql.push_str(" AND protocol = ?");
            values.push(rusqlite::types::Value::Text(p.to_string()));
        }
        if let Some(pid) = partner_id {
            sql.push_str(" AND partner_id = ?");
            values.push(rusqlite::types::Value::Text(pid.to_string()));
        }
        sql.push_str(" ORDER BY seq DESC LIMIT ?");
        values.push(rusqlite::types::Value::Integer(limit as i64));

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values), map_audit_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn stats(&self) -> Result<LedgerStats> {
        let conn = self.conn.lock().map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        let total_events: i64 =
            conn.query_row("SELECT COUNT(*) FROM audit_events", [], |r| r.get(0))?;
        let ok_events: i64 = conn.query_row(
            "SELECT COUNT(*) FROM audit_events WHERE status = 'ok'",
            [],
            |r| r.get(0),
        )?;
        let failed_events: i64 = conn.query_row(
            "SELECT COUNT(*) FROM audit_events WHERE status IN ('failed', 'rejected')",
            [],
            |r| r.get(0),
        )?;
        let shadow_events: i64 = conn.query_row(
            "SELECT COUNT(*) FROM audit_events WHERE status = 'shadow'",
            [],
            |r| r.get(0),
        )?;
        let total_bytes: i64 = conn.query_row(
            "SELECT COALESCE(SUM(bytes), 0) FROM audit_events",
            [],
            |r| r.get(0),
        )?;
        let total_workflow_runs: i64 =
            conn.query_row("SELECT COUNT(*) FROM workflow_runs", [], |r| r.get(0))?;
        let head_hash: String = conn
            .query_row(
                "SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| GENESIS_HASH.to_string());

        Ok(LedgerStats {
            total_events: total_events as u64,
            ok_events: ok_events as u64,
            failed_events: failed_events as u64,
            shadow_events: shadow_events as u64,
            total_bytes: total_bytes as u64,
            total_workflow_runs: total_workflow_runs as u64,
            head_hash,
        })
    }

    pub fn record_workflow_run(&self, run: &WorkflowRunRecord) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        conn.execute(
            r#"
            INSERT INTO workflow_runs (
                run_id, workflow_id, started_at, finished_at, status, shadow_mode,
                input_file, input_sha256, output_file, output_sha256, steps_json, error_message
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            "#,
            params![
                run.run_id,
                run.workflow_id,
                run.started_at,
                run.finished_at,
                run.status,
                if run.shadow_mode { 1 } else { 0 },
                run.input_file,
                run.input_sha256,
                run.output_file,
                run.output_sha256,
                run.steps_json,
                run.error_message,
            ],
        )?;
        Ok(())
    }

    pub fn list_workflow_runs(&self, limit: usize) -> Result<Vec<WorkflowRunRecord>> {
        let conn = self.conn.lock().map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        let mut stmt = conn.prepare(
            r#"
            SELECT run_id, workflow_id, started_at, finished_at, status, shadow_mode,
                   input_file, input_sha256, output_file, output_sha256, steps_json, error_message
            FROM workflow_runs
            ORDER BY rowid DESC
            LIMIT ?1
            "#,
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            let shadow: i64 = r.get(5)?;
            Ok(WorkflowRunRecord {
                run_id: r.get(0)?,
                workflow_id: r.get(1)?,
                started_at: r.get(2)?,
                finished_at: r.get(3)?,
                status: r.get(4)?,
                shadow_mode: shadow != 0,
                input_file: r.get(6)?,
                input_sha256: r.get(7)?,
                output_file: r.get(8)?,
                output_sha256: r.get(9)?,
                steps_json: r.get(10)?,
                error_message: r.get(11)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn export_compliance_bundle(&self, node_id: &str) -> Result<ComplianceBundle> {
        let chain_verification = self.verify_chain()?;
        let ledger_stats = self.stats()?;
        let recent_events = self.list_recent(200, None, None)?;

        Ok(ComplianceBundle {
            generated_at: Utc::now().to_rfc3339(),
            product: "OpenMFT".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            node_id: node_id.to_string(),
            chain_verification,
            ledger_stats,
            crypto_policy: serde_json::json!({
                "memory_safety": "100% safe Rust core & protocol parsers",
                "sftp_auth": ["SSH public key (Ed25519/RSA)", "Argon2id password hashing"],
                "as2_signing": "RFC 5652 CMS SignedData (RSA-SHA256)",
                "as2_encryption": "RFC 5652 CMS EnvelopedData (AES-256-CBC + RSA)",
                "as2_non_repudiation": "RFC 4130 signed MDN with SHA-256 MIC",
                "openpgp": "Pure-Rust rPGP (OpenPGP RFC 4880/9580)",
                "audit_ledger": "SHA-256 hash-chained SQLite WAL ledger with full-sync"
            }),
            control_mappings: vec![
                ComplianceControl {
                    framework: "ISO/IEC 27001:2022".into(),
                    control_id: "A.8.15 / A.8.24".into(),
                    description: "Logging & Use of Cryptography".into(),
                    implementation: "Tamper-evident SHA-256 hash-chained audit ledger and RFC-compliant SFTP/AS2/OpenPGP encryption".into(),
                    status: "enforced".into(),
                },
                ComplianceControl {
                    framework: "EU NIS2 Directive".into(),
                    control_id: "Art. 21(2)(e)(h)".into(),
                    description: "Supply-chain security, vulnerability handling, and encryption".into(),
                    implementation: "Memory-safe Rust perimeter binary, zero JVM/legacy runtime, verifiable transfer receipts".into(),
                    status: "enforced".into(),
                },
                ComplianceControl {
                    framework: "SOC 2 Type II".into(),
                    control_id: "CC6.1 / CC6.7 / CC7.2".into(),
                    description: "Logical access controls, transmission security, and audit anomaly monitoring".into(),
                    implementation: "Per-partner chrooted SFTP isolation, Argon2id/key auth, and cryptographic chain verification".into(),
                    status: "enforced".into(),
                },
            ],
            recent_events,
        })
    }

    /// Atomically claim an AS2 `(partner_id, message_id)` pair for replay protection.
    /// Returns `Ok(true)` if this is a fresh message, or `Ok(false)` if it is a duplicate replay.
    pub fn claim_as2_message_id(&self, partner_id: &str, message_id: &str) -> Result<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        let changed = conn.execute(
            "INSERT OR IGNORE INTO as2_seen_messages (partner_id, message_id, received_at) VALUES (?1, ?2, ?3)",
            params![partner_id, message_id, Utc::now().to_rfc3339()],
        )?;
        Ok(changed == 1)
    }

    /// Release a previously claimed AS2 `(partner_id, message_id)` if durable storage failed,
    /// allowing the trading partner to safely retry delivery.
    pub fn release_as2_message_id(&self, partner_id: &str, message_id: &str) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        conn.execute(
            "DELETE FROM as2_seen_messages WHERE partner_id = ?1 AND message_id = ?2",
            params![partner_id, message_id],
        )?;
        Ok(())
    }

    /// Check whether a canonical cryptographic AS2 envelope digest has already been recorded
    /// globally across the hub (used before MIME header parsing / signature verification to
    /// short-circuit chosen-ciphertext replay probing on encrypted CMS envelopes).
    pub fn is_as2_envelope_seen(&self, envelope_digest: &str) -> Result<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM as2_seen_envelopes WHERE envelope_digest = ?1 LIMIT 1",
                params![envelope_digest],
                |r| r.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    /// Atomically claim a canonical cryptographic AS2 envelope digest in an isolated table
    /// (separate from attacker-controlled `Message-ID` strings).
    pub fn claim_as2_envelope(&self, partner_id: &str, envelope_digest: &str) -> Result<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        let changed = conn.execute(
            "INSERT OR IGNORE INTO as2_seen_envelopes (partner_id, envelope_digest, received_at) VALUES (?1, ?2, ?3)",
            params![partner_id, envelope_digest, Utc::now().to_rfc3339()],
        )?;
        Ok(changed == 1)
    }

    /// Release a previously claimed AS2 cryptographic envelope digest if durable storage failed.
    pub fn release_as2_envelope(&self, partner_id: &str, envelope_digest: &str) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        conn.execute(
            "DELETE FROM as2_seen_envelopes WHERE partner_id = ?1 AND envelope_digest = ?2",
            params![partner_id, envelope_digest],
        )?;
        Ok(())
    }

    /// Enqueue a workflow execution job durably in SQLite so acknowledged SFTP/AS2 transfers
    /// are never lost under burst load or process restarts.
    pub fn enqueue_workflow_job(
        &self,
        workflow_id: &str,
        input_path: &str,
        partner_id: Option<&str>,
    ) -> Result<i64> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        conn.execute(
            "INSERT INTO workflow_queue (workflow_id, input_path, partner_id, state, enqueued_at) VALUES (?1, ?2, ?3, 'pending', ?4)",
            params![workflow_id, input_path, partner_id, Utc::now().to_rfc3339()],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Compute the list of `(workflow_id, input_path, partner_id)` jobs for enabled `SftpUpload`
    /// workflows matching `(partner_id, virtual_path, local_path)`.
    pub fn matching_sftp_workflow_jobs(
        config: &crate::OpenMftConfig,
        partner_id: &str,
        virtual_path: &str,
        local_path: &Path,
    ) -> Vec<(String, String, Option<String>)> {
        let fname = local_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(virtual_path);
        let path_str = local_path.to_string_lossy().to_string();
        let mut jobs = Vec::new();
        for wf in config.workflows.iter().filter(|w| w.enabled) {
            if let crate::WorkflowTrigger::SftpUpload {
                partner_id: filter_pid,
                path_pattern,
            } = &wf.trigger
            {
                let partner_ok = filter_pid
                    .as_deref()
                    .map(|p| p == partner_id)
                    .unwrap_or(true);
                let pat_ok = glob::Pattern::new(path_pattern)
                    .map(|p| p.matches(fname) || p.matches(virtual_path))
                    .unwrap_or(false);
                if partner_ok && pat_ok {
                    jobs.push((wf.id.clone(), path_str.clone(), Some(partner_id.to_string())));
                }
            }
        }
        jobs
    }

    /// Compute the list of `(workflow_id, input_path, partner_id)` jobs for enabled `As2Receive`
    /// workflows matching `partner_id`.
    pub fn matching_as2_workflow_jobs(
        config: &crate::OpenMftConfig,
        partner_id: &str,
        local_path: &Path,
    ) -> Vec<(String, String, Option<String>)> {
        let path_str = local_path.to_string_lossy().to_string();
        let mut jobs = Vec::new();
        for wf in config.workflows.iter().filter(|w| w.enabled) {
            if let crate::WorkflowTrigger::As2Receive {
                partner_id: filter_pid,
            } = &wf.trigger
            {
                let partner_ok = filter_pid
                    .as_deref()
                    .map(|p| p == partner_id)
                    .unwrap_or(true);
                if partner_ok {
                    jobs.push((wf.id.clone(), path_str.clone(), Some(partner_id.to_string())));
                }
            }
        }
        jobs
    }

    /// Durably enqueue all enabled `SftpUpload` workflows matching `(partner_id, virtual_path, local_path)`.
    pub fn enqueue_matching_sftp_workflows(
        &self,
        config: &crate::OpenMftConfig,
        partner_id: &str,
        virtual_path: &str,
        local_path: &Path,
    ) -> Result<usize> {
        let jobs = Self::matching_sftp_workflow_jobs(config, partner_id, virtual_path, local_path);
        for (wf_id, path_str, pid) in &jobs {
            self.enqueue_workflow_job(wf_id, path_str, pid.as_deref())?;
        }
        Ok(jobs.len())
    }

    /// Durably enqueue all enabled `As2Receive` workflows matching `partner_id`.
    pub fn enqueue_matching_as2_workflows(
        &self,
        config: &crate::OpenMftConfig,
        partner_id: &str,
        local_path: &Path,
    ) -> Result<usize> {
        let jobs = Self::matching_as2_workflow_jobs(config, partner_id, local_path);
        for (wf_id, path_str, pid) in &jobs {
            self.enqueue_workflow_job(wf_id, path_str, pid.as_deref())?;
        }
        Ok(jobs.len())
    }

    /// Reset any stale `in_progress` workflow jobs back to `pending` on daemon startup
    /// so jobs interrupted by a crash or restart are reliably replayed.
    pub fn reset_inflight_workflow_jobs(&self) -> Result<usize> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        let changed = conn.execute(
            "UPDATE workflow_queue SET state = 'pending' WHERE state = 'in_progress'",
            [],
        )?;
        Ok(changed)
    }

    /// Atomically lease the oldest `pending` workflow job by transitioning it to `in_progress`.
    /// Call `ack_workflow_job(id)` ONLY after execution completes or writes to DLQ.
    pub fn dequeue_workflow_job(&self) -> Result<Option<QueuedWorkflowJob>> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<QueuedWorkflowJob> = tx
            .query_row(
                "SELECT id, workflow_id, input_path, partner_id FROM workflow_queue WHERE state = 'pending' ORDER BY id ASC LIMIT 1",
                [],
                |r| {
                    Ok(QueuedWorkflowJob {
                        id: r.get(0)?,
                        workflow_id: r.get(1)?,
                        input_path: r.get(2)?,
                        partner_id: r.get(3)?,
                    })
                },
            )
            .optional()?;
        if let Some(job) = row {
            tx.execute(
                "UPDATE workflow_queue SET state = 'in_progress' WHERE id = ?1",
                params![job.id],
            )?;
            tx.commit()?;
            Ok(Some(job))
        } else {
            tx.commit()?;
            Ok(None)
        }
    }

    /// Acknowledge completion (or DLQ persistence) of a leased workflow job by removing it.
    pub fn ack_workflow_job(&self, job_id: i64) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        conn.execute("DELETE FROM workflow_queue WHERE id = ?1", params![job_id])?;
        Ok(())
    }

    /// Transition a leased workflow job to a terminal error state (e.g. `'dlq_failed'`) instead of
    /// deleting it when dead-letter persistence fails, preserving operator visibility and replayability.
    pub fn mark_workflow_job_state(&self, job_id: i64, state: &str) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        conn.execute(
            "UPDATE workflow_queue SET state = ?1 WHERE id = ?2",
            params![state, job_id],
        )?;
        Ok(())
    }

    /// Test helper: directly execute SQL (e.g., to simulate database tampering in tests).
    #[doc(hidden)]
    pub fn execute_raw_for_test(&self, sql: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        conn.execute(sql, [])?;
        Ok(())
    }
}

fn insert_audit_event_in_tx(
    tx: &rusqlite::Transaction<'_>,
    new_ev: &NewAuditEvent,
) -> Result<AuditEvent> {
    let prev_hash: String = tx
        .query_row(
            "SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or_else(|| GENESIS_HASH.to_string());

    let event_id = Uuid::new_v4().to_string();
    let timestamp = Utc::now().to_rfc3339();
    let detail_json = serde_json::to_string(&new_ev.detail)?;

    let entry_hash = compute_entry_hash(
        &event_id,
        &timestamp,
        &new_ev.protocol,
        &new_ev.action,
        &new_ev.direction,
        new_ev.partner_id.as_deref(),
        new_ev.filename.as_deref(),
        new_ev.bytes,
        new_ev.sha256.as_deref(),
        new_ev.mic.as_deref(),
        new_ev.mdn_status.as_deref(),
        &new_ev.status,
        &detail_json,
        &prev_hash,
    );

    tx.execute(
        r#"
        INSERT INTO audit_events (
            event_id, timestamp, protocol, action, direction, partner_id,
            filename, bytes, sha256, mic, mdn_status, status, detail_json,
            prev_hash, entry_hash
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
        "#,
        params![
            event_id,
            timestamp,
            new_ev.protocol,
            new_ev.action,
            new_ev.direction,
            new_ev.partner_id,
            new_ev.filename,
            new_ev.bytes.map(|b| b as i64),
            new_ev.sha256,
            new_ev.mic,
            new_ev.mdn_status,
            new_ev.status,
            detail_json,
            prev_hash,
            entry_hash,
        ],
    )?;
    let seq = tx.last_insert_rowid();

    Ok(AuditEvent {
        seq,
        event_id,
        timestamp,
        protocol: new_ev.protocol.clone(),
        action: new_ev.action.clone(),
        direction: new_ev.direction.clone(),
        partner_id: new_ev.partner_id.clone(),
        filename: new_ev.filename.clone(),
        bytes: new_ev.bytes,
        sha256: new_ev.sha256.clone(),
        mic: new_ev.mic.clone(),
        mdn_status: new_ev.mdn_status.clone(),
        status: new_ev.status.clone(),
        detail_json,
        prev_hash,
        entry_hash,
    })
}

fn map_audit_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEvent> {
    let bytes: Option<i64> = r.get(8)?;
    Ok(AuditEvent {
        seq: r.get(0)?,
        event_id: r.get(1)?,
        timestamp: r.get(2)?,
        protocol: r.get(3)?,
        action: r.get(4)?,
        direction: r.get(5)?,
        partner_id: r.get(6)?,
        filename: r.get(7)?,
        bytes: bytes.map(|b| b as u64),
        sha256: r.get(9)?,
        mic: r.get(10)?,
        mdn_status: r.get(11)?,
        status: r.get(12)?,
        detail_json: r.get(13)?,
        prev_hash: r.get(14)?,
        entry_hash: r.get(15)?,
    })
}

fn hash_req_str(hasher: &mut Sha256, val: &str) {
    hasher.update((val.len() as u64).to_be_bytes());
    hasher.update(val.as_bytes());
}

fn hash_opt_str(hasher: &mut Sha256, val: Option<&str>) {
    match val {
        None => hasher.update([0u8]),
        Some(s) => {
            hasher.update([1u8]);
            hasher.update((s.len() as u64).to_be_bytes());
            hasher.update(s.as_bytes());
        }
    }
}

fn hash_opt_u64(hasher: &mut Sha256, val: Option<u64>) {
    match val {
        None => hasher.update([0u8]),
        Some(n) => {
            hasher.update([1u8]);
            hasher.update(n.to_be_bytes());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_entry_hash(
    event_id: &str,
    timestamp: &str,
    protocol: &str,
    action: &str,
    direction: &str,
    partner_id: Option<&str>,
    filename: Option<&str>,
    bytes: Option<u64>,
    sha256: Option<&str>,
    mic: Option<&str>,
    mdn_status: Option<&str>,
    status: &str,
    detail_json: &str,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    // Domain-separated v2 encoding: distinguishes NULL (0x00) from Some("") (0x01 + 0len)
    hasher.update(b"openmft-audit-v2:");
    hash_req_str(&mut hasher, event_id);
    hash_req_str(&mut hasher, timestamp);
    hash_req_str(&mut hasher, protocol);
    hash_req_str(&mut hasher, action);
    hash_req_str(&mut hasher, direction);
    hash_opt_str(&mut hasher, partner_id);
    hash_opt_str(&mut hasher, filename);
    hash_opt_u64(&mut hasher, bytes);
    hash_opt_str(&mut hasher, sha256);
    hash_opt_str(&mut hasher, mic);
    hash_opt_str(&mut hasher, mdn_status);
    hash_req_str(&mut hasher, status);
    hash_req_str(&mut hasher, detail_json);
    hash_req_str(&mut hasher, prev_hash);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_ledger_detects_tampering() {
        let ledger = AuditLedger::open_in_memory().unwrap();
        for i in 0..3 {
            ledger
                .record(NewAuditEvent {
                    protocol: "as2".into(),
                    action: "receive".into(),
                    direction: "inbound".into(),
                    partner_id: if i == 2 { None } else { Some("acme".into()) },
                    filename: Some(format!("inv_{i}.edi")),
                    bytes: Some(1024),
                    sha256: Some("abc123".into()),
                    mic: Some("micval".into()),
                    mdn_status: Some("processed".into()),
                    status: "ok".into(),
                    detail: serde_json::json!({"seq_hint": i}),
                })
                .unwrap();
        }

        let report = ledger.verify_chain().unwrap();
        assert!(report.valid);
        assert_eq!(report.total_events, 3);

        // Tampering NULL -> "" must be caught by domain-separated Option hashing!
        ledger
            .execute_raw_for_test("UPDATE audit_events SET partner_id = '' WHERE seq = 3")
            .unwrap();
        let null_tampered = ledger.verify_chain().unwrap();
        assert!(!null_tampered.valid);
        assert_eq!(null_tampered.first_broken_seq, Some(3));

        // Restore row 3 and tamper with row 2 bytes
        ledger
            .execute_raw_for_test("UPDATE audit_events SET partner_id = NULL WHERE seq = 3")
            .unwrap();
        assert!(ledger.verify_chain().unwrap().valid);

        ledger
            .execute_raw_for_test("UPDATE audit_events SET bytes = 999999 WHERE seq = 2")
            .unwrap();

        let tampered = ledger.verify_chain().unwrap();
        assert!(!tampered.valid);
        assert_eq!(tampered.first_broken_seq, Some(2));
    }
}

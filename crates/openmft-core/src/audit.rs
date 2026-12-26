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
                enqueued_at TEXT NOT NULL
            );
            "#,
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn record(&self, new_ev: NewAuditEvent) -> Result<AuditEvent> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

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
        tx.commit()?;

        Ok(AuditEvent {
            seq,
            event_id,
            timestamp,
            protocol: new_ev.protocol,
            action: new_ev.action,
            direction: new_ev.direction,
            partner_id: new_ev.partner_id,
            filename: new_ev.filename,
            bytes: new_ev.bytes,
            sha256: new_ev.sha256,
            mic: new_ev.mic,
            mdn_status: new_ev.mdn_status,
            status: new_ev.status,
            detail_json,
            prev_hash,
            entry_hash,
        })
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
            "INSERT INTO workflow_queue (workflow_id, input_path, partner_id, enqueued_at) VALUES (?1, ?2, ?3, ?4)",
            params![workflow_id, input_path, partner_id, Utc::now().to_rfc3339()],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Atomically pop the oldest pending workflow job from the durable SQLite queue.
    pub fn dequeue_workflow_job(&self) -> Result<Option<(String, String, Option<String>)>> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(i64, String, String, Option<String>)> = tx
            .query_row(
                "SELECT id, workflow_id, input_path, partner_id FROM workflow_queue ORDER BY id ASC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        if let Some((id, workflow_id, input_path, partner_id)) = row {
            tx.execute("DELETE FROM workflow_queue WHERE id = ?1", params![id])?;
            tx.commit()?;
            Ok(Some((workflow_id, input_path, partner_id)))
        } else {
            tx.commit()?;
            Ok(None)
        }
    }

    /// Test helper: directly execute SQL (e.g., to simulate database tampering in tests).
    #[doc(hidden)]
    pub fn execute_raw_for_test(&self, sql: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow::anyhow!("ledger mutex poisoned"))?;
        conn.execute(sql, [])?;
        Ok(())
    }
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

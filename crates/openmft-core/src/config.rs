use anyhow::{Context, Result};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenMftConfig {
    #[serde(default = "default_node_id")]
    pub node_id: String,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default = "default_db_path")]
    pub database_path: PathBuf,
    #[serde(default)]
    pub sftp: SftpConfig,
    #[serde(default)]
    pub as2: As2Config,
    #[serde(default)]
    pub ui: UiConfig,
    #[serde(default)]
    pub partners: Vec<PartnerConfig>,
    #[serde(default)]
    pub business_calendars: Vec<BusinessCalendar>,
    #[serde(default)]
    pub workflows: Vec<WorkflowConfig>,
}

fn default_node_id() -> String {
    "openmft-node-1".to_string()
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}

fn default_db_path() -> PathBuf {
    PathBuf::from("./data/openmft_audit.db")
}

impl Default for OpenMftConfig {
    fn default() -> Self {
        Self {
            node_id: default_node_id(),
            data_dir: default_data_dir(),
            database_path: default_db_path(),
            sftp: SftpConfig::default(),
            as2: As2Config::default(),
            ui: UiConfig::default(),
            partners: Vec::new(),
            business_calendars: vec![BusinessCalendar::default()],
            workflows: Vec::new(),
        }
    }
}

impl OpenMftConfig {
    pub fn load_yaml(path: impl AsRef<Path>) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref())
            .with_context(|| format!("failed to read config {:?}", path.as_ref()))?;
        let cfg: Self = serde_yaml::from_str(&raw)
            .with_context(|| format!("failed to parse YAML config {:?}", path.as_ref()))?;
        Ok(cfg)
    }

    pub fn save_yaml(&self, path: impl AsRef<Path>) -> Result<()> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let yaml = serde_yaml::to_string(self)?;
        std::fs::write(path.as_ref(), yaml)?;
        Ok(())
    }

    pub fn find_partner(&self, id: &str) -> Option<&PartnerConfig> {
        self.partners.iter().find(|p| p.id == id)
    }

    pub fn find_partner_by_as2_id(&self, as2_id: &str) -> Option<&PartnerConfig> {
        self.partners
            .iter()
            .find(|p| p.as2_id.as_deref() == Some(as2_id))
    }

    pub fn find_partner_by_sftp_user(&self, user: &str) -> Option<&PartnerConfig> {
        self.partners
            .iter()
            .find(|p| p.sftp_username.as_deref() == Some(user))
    }

    pub fn find_calendar(&self, name: &str) -> Option<&BusinessCalendar> {
        self.business_calendars.iter().find(|c| c.name == name)
    }

    /// Validate structural integrity of the configuration before starting network listeners.
    pub fn validate(&self) -> Result<()> {
        use std::collections::HashSet;
        let mut partner_ids = HashSet::new();
        let mut as2_ids = HashSet::new();
        let mut sftp_users = HashSet::new();

        for p in &self.partners {
            if p.id.trim().is_empty() {
                anyhow::bail!("partner id cannot be empty");
            }
            if !partner_ids.insert(&p.id) {
                anyhow::bail!("duplicate partner id '{}'", p.id);
            }
            if let Some(aid) = &p.as2_id
                && !aid.is_empty()
                && !as2_ids.insert(aid)
            {
                anyhow::bail!("duplicate partner as2_id '{aid}'");
            }
            if let Some(u) = &p.sftp_username
                && !u.is_empty()
                && !sftp_users.insert(u)
            {
                anyhow::bail!("duplicate partner sftp_username '{u}'");
            }
        }

        let mut wf_ids = HashSet::new();
        for wf in &self.workflows {
            if !wf_ids.insert(&wf.id) {
                anyhow::bail!("duplicate workflow id '{}'", wf.id);
            }
            for step in &wf.steps {
                if let WorkflowStep::As2Send { partner_id, .. } = step
                    && !partner_ids.contains(partner_id)
                {
                    anyhow::bail!(
                        "workflow '{}' references unknown AS2 partner '{}'",
                        wf.id,
                        partner_id
                    );
                }
            }
        }

        if self.sftp.enabled && self.sftp.max_connections == 0 {
            anyhow::bail!("sftp.max_connections must be >= 1");
        }
        if self.as2.enabled && self.as2.max_message_bytes == 0 {
            anyhow::bail!("as2.max_message_bytes must be >= 1");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    /// Require TLS 1.3 minimum (disables TLS 1.2) when true
    #[serde(default)]
    pub min_tls13: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SftpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_sftp_addr")]
    pub listen_addr: String,
    #[serde(default = "default_host_key")]
    pub host_key_path: PathBuf,
    #[serde(default = "default_sftp_root")]
    pub root_dir: PathBuf,
    #[serde(default = "default_max_conn")]
    pub max_connections: usize,
    /// Max auth attempts per IP per minute (default: 30)
    #[serde(default = "default_auth_rpm")]
    pub auth_rate_limit_per_min: u32,
    /// Burst auth attempts per IP (default: 10)
    #[serde(default = "default_auth_burst")]
    pub auth_rate_limit_burst: u32,
}

fn default_auth_rpm() -> u32 {
    30
}
fn default_auth_burst() -> u32 {
    10
}

fn default_true() -> bool {
    true
}
fn default_sftp_addr() -> String {
    "127.0.0.1:2222".to_string()
}
fn default_host_key() -> PathBuf {
    PathBuf::from("./data/keys/sftp_host_ed25519")
}
fn default_sftp_root() -> PathBuf {
    PathBuf::from("./data/sftp")
}
fn default_max_conn() -> usize {
    256
}

impl Default for SftpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: default_sftp_addr(),
            host_key_path: default_host_key(),
            root_dir: default_sftp_root(),
            max_connections: default_max_conn(),
            auth_rate_limit_per_min: default_auth_rpm(),
            auth_rate_limit_burst: default_auth_burst(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct As2Config {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_as2_addr")]
    pub listen_addr: String,
    #[serde(default = "default_as2_path")]
    pub endpoint_path: String,
    #[serde(default = "default_as2_id")]
    pub local_as2_id: String,
    #[serde(default = "default_as2_cert")]
    pub cert_path: PathBuf,
    #[serde(default = "default_as2_key")]
    pub key_path: PathBuf,
    #[serde(default = "default_as2_inbox")]
    pub inbox_dir: PathBuf,
    #[serde(default)]
    pub require_signature: bool,
    #[serde(default)]
    pub require_encryption: bool,
    /// Maximum accepted AS2 request body size in bytes (default: 64 MiB)
    #[serde(default = "default_as2_max_bytes")]
    pub max_message_bytes: usize,
    /// Optional native rustls TLS configuration for HTTPS AS2 termination
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// Max inbound AS2 requests per IP per minute (default: 120)
    #[serde(default = "default_as2_rpm")]
    pub rate_limit_per_min: u32,
    /// Burst inbound AS2 requests per IP (default: 30)
    #[serde(default = "default_as2_burst")]
    pub rate_limit_burst: u32,
}

fn default_as2_max_bytes() -> usize {
    64 * 1024 * 1024
}
fn default_as2_rpm() -> u32 {
    120
}
fn default_as2_burst() -> u32 {
    30
}

fn default_as2_addr() -> String {
    "127.0.0.1:8080".to_string()
}
fn default_as2_path() -> String {
    "/as2".to_string()
}
fn default_as2_id() -> String {
    "OPENMFT_LOCAL".to_string()
}
fn default_as2_cert() -> PathBuf {
    PathBuf::from("./data/keys/as2_local.crt.pem")
}
fn default_as2_key() -> PathBuf {
    PathBuf::from("./data/keys/as2_local.key.pem")
}
fn default_as2_inbox() -> PathBuf {
    PathBuf::from("./data/as2/inbox")
}

impl Default for As2Config {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: default_as2_addr(),
            endpoint_path: default_as2_path(),
            local_as2_id: default_as2_id(),
            cert_path: default_as2_cert(),
            key_path: default_as2_key(),
            inbox_dir: default_as2_inbox(),
            require_signature: false,
            require_encryption: false,
            max_message_bytes: default_as2_max_bytes(),
            tls: None,
            rate_limit_per_min: default_as2_rpm(),
            rate_limit_burst: default_as2_burst(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_ui_addr")]
    pub listen_addr: String,
    #[serde(default)]
    pub api_token: Option<String>,
    /// Optional native rustls TLS configuration for HTTPS Ops UI
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// Max failed auth attempts per IP per minute (default: 20)
    #[serde(default = "default_ui_auth_rpm")]
    pub auth_rate_limit_per_min: u32,
    #[serde(default = "default_ui_auth_burst")]
    pub auth_rate_limit_burst: u32,
}

fn default_ui_addr() -> String {
    "127.0.0.1:8443".to_string()
}
fn default_ui_auth_rpm() -> u32 {
    20
}
fn default_ui_auth_burst() -> u32 {
    10
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: default_ui_addr(),
            api_token: None,
            tls: None,
            auth_rate_limit_per_min: default_ui_auth_rpm(),
            auth_rate_limit_burst: default_ui_auth_burst(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartnerConfig {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub as2_id: Option<String>,
    #[serde(default)]
    pub as2_url: Option<String>,
    #[serde(default)]
    pub as2_cert_path: Option<PathBuf>,
    /// Optional CA certificate PEM to trust when sending outbound HTTPS AS2 requests to this partner
    #[serde(default)]
    pub as2_ca_cert_path: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub as2_sign: bool,
    #[serde(default = "default_true")]
    pub as2_encrypt: bool,
    #[serde(default = "default_true")]
    pub as2_request_signed_mdn: bool,
    #[serde(default)]
    pub sftp_username: Option<String>,
    /// Argon2id PHC hash string (never store plaintext passwords in production)
    #[serde(default)]
    pub sftp_password_hash: Option<String>,
    /// OpenSSH public keys (e.g., "ssh-ed25519 AAAA...")
    #[serde(default)]
    pub sftp_authorized_keys: Vec<String>,
    #[serde(default)]
    pub sftp_home_subdir: Option<String>,
    #[serde(default)]
    pub pgp_public_key_path: Option<PathBuf>,
    #[serde(default)]
    pub pgp_secret_key_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BusinessCalendar {
    pub name: String,
    /// ISO weekday numbers: 1=Mon .. 7=Sun
    #[serde(default = "default_weekdays")]
    pub active_weekdays: Vec<u32>,
    /// Holidays in YYYY-MM-DD format
    #[serde(default)]
    pub holidays: Vec<String>,
}

fn default_weekdays() -> Vec<u32> {
    vec![1, 2, 3, 4, 5]
}

impl Default for BusinessCalendar {
    fn default() -> Self {
        Self {
            name: "eu_business_days".to_string(),
            active_weekdays: default_weekdays(),
            holidays: vec![
                "2026-01-01".to_string(),
                "2026-12-25".to_string(),
                "2026-12-26".to_string(),
            ],
        }
    }
}

impl BusinessCalendar {
    pub fn is_business_day(&self, date: NaiveDate) -> bool {
        use chrono::Datelike;
        let weekday = date.weekday().number_from_monday();
        if !self.active_weekdays.contains(&weekday) {
            return false;
        }
        let iso = date.format("%Y-%m-%d").to_string();
        !self.holidays.contains(&iso)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowConfig {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// When true, outbound delivery steps (sftp_push, as2_send, http_webhook) are simulated
    /// and output artifacts are written to a shadow verification directory for 1:1 diffing.
    #[serde(default)]
    pub shadow_mode: bool,
    pub trigger: WorkflowTrigger,
    pub steps: Vec<WorkflowStep>,
    #[serde(default)]
    pub retry: RetryPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkflowTrigger {
    FolderWatch {
        path: PathBuf,
        #[serde(default = "default_glob")]
        pattern: String,
    },
    SftpUpload {
        #[serde(default)]
        partner_id: Option<String>,
        #[serde(default = "default_glob")]
        path_pattern: String,
    },
    As2Receive {
        #[serde(default)]
        partner_id: Option<String>,
    },
    Schedule {
        cron: String,
        #[serde(default)]
        calendar: Option<String>,
        source_dir: PathBuf,
        #[serde(default = "default_glob")]
        pattern: String,
    },
    Manual,
}

fn default_glob() -> String {
    "*".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkflowStep {
    EdiValidate {
        #[serde(default)]
        expected_standard: Option<String>,
        #[serde(default = "default_true")]
        fail_on_error: bool,
    },
    PgpEncrypt {
        recipient_key_path: PathBuf,
        #[serde(default = "default_true")]
        armor: bool,
    },
    PgpDecrypt {
        secret_key_path: PathBuf,
        #[serde(default)]
        passphrase: Option<String>,
    },
    PgpSign {
        secret_key_path: PathBuf,
        #[serde(default)]
        passphrase: Option<String>,
    },
    PgpVerify {
        public_key_path: PathBuf,
    },
    GzipCompress,
    GzipDecompress,
    Rename {
        template: String,
    },
    CopyLocal {
        destination_dir: PathBuf,
        #[serde(default = "default_true")]
        overwrite: bool,
    },
    SftpPush {
        host: String,
        #[serde(default = "default_ssh_port")]
        port: u16,
        username: String,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        private_key_path: Option<PathBuf>,
        /// Optional pinned SSH host key fingerprint (e.g., "SHA256:...") to prevent MITM
        #[serde(default)]
        host_key_fingerprint: Option<String>,
        remote_dir: String,
    },
    As2Send {
        partner_id: String,
        #[serde(default)]
        subject: Option<String>,
    },
    HttpWebhook {
        url: String,
        #[serde(default = "default_post")]
        method: String,
        #[serde(default = "default_true")]
        include_metadata: bool,
    },
}

fn default_ssh_port() -> u16 {
    22
}
fn default_post() -> String {
    "POST".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryPolicy {
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    #[serde(default = "default_backoff_ms")]
    pub initial_backoff_ms: u64,
    #[serde(default = "default_max_backoff_ms")]
    pub max_backoff_ms: u64,
    #[serde(default)]
    pub dead_letter_dir: Option<PathBuf>,
}

fn default_max_attempts() -> u32 {
    3
}
fn default_backoff_ms() -> u64 {
    500
}
fn default_max_backoff_ms() -> u64 {
    30_000
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: default_max_attempts(),
            initial_backoff_ms: default_backoff_ms(),
            max_backoff_ms: default_max_backoff_ms(),
            dead_letter_dir: None,
        }
    }
}

/// Hash a password using Argon2id with a random salt.
pub fn hash_password(password: &str) -> Result<String> {
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow::anyhow!("argon2 hash error: {e}"))?
        .to_string();
    Ok(hash)
}

/// Verify a plaintext password against a stored Argon2id PHC hash.
pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hashing_roundtrip() {
        let hash = hash_password("s3cr3t-partner-pass").unwrap();
        assert!(verify_password("s3cr3t-partner-pass", &hash));
        assert!(!verify_password("wrong-password", &hash));
    }

    #[test]
    fn business_calendar_checks_weekends_and_holidays() {
        let cal = BusinessCalendar::default();
        // 2026-12-25 is Friday (holiday)
        assert!(!cal.is_business_day(NaiveDate::from_ymd_opt(2026, 12, 25).unwrap()));
        // 2026-12-27 is Sunday
        assert!(!cal.is_business_day(NaiveDate::from_ymd_opt(2026, 12, 27).unwrap()));
        // 2026-12-28 is Monday (business day)
        assert!(cal.is_business_day(NaiveDate::from_ymd_opt(2026, 12, 28).unwrap()));
    }
}

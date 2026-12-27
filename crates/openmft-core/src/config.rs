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
        // Config files may contain ui.api_token, password hashes, or step credentials — write 0o600 atomically!
        write_secret_file(path.as_ref(), yaml.as_bytes())?;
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
            validate_safe_identifier("partner.id", &p.id)?;
            if !partner_ids.insert(&p.id) {
                anyhow::bail!("duplicate partner id '{}'", p.id);
            }
            if let Some(sub) = &p.sftp_home_subdir {
                validate_safe_identifier("partner.sftp_home_subdir", sub)?;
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

        let cal_names: HashSet<&String> =
            self.business_calendars.iter().map(|c| &c.name).collect();
        let mut wf_ids = HashSet::new();
        for wf in &self.workflows {
            validate_safe_identifier("workflow.id", &wf.id)?;
            if !wf_ids.insert(&wf.id) {
                anyhow::bail!("duplicate workflow id '{}'", wf.id);
            }
            match &wf.trigger {
                WorkflowTrigger::FolderWatch { pattern, .. }
                    if glob::Pattern::new(pattern).is_err() =>
                {
                    anyhow::bail!(
                        "workflow '{}' has invalid folder_watch glob pattern '{}'",
                        wf.id,
                        pattern
                    );
                }
                WorkflowTrigger::SftpUpload { path_pattern, .. }
                    if glob::Pattern::new(path_pattern).is_err() =>
                {
                    anyhow::bail!(
                        "workflow '{}' has invalid sftp_upload glob pattern '{}'",
                        wf.id,
                        path_pattern
                    );
                }
                WorkflowTrigger::Schedule {
                    cron,
                    calendar,
                    pattern,
                    ..
                } => {
                    let fields: Vec<&str> = cron.split_whitespace().collect();
                    if fields.len() != 5 && fields.len() != 6 && fields.len() != 7 {
                        anyhow::bail!(
                            "workflow '{}' has invalid cron expression '{}' (expected 5, 6, or 7 fields)",
                            wf.id,
                            cron
                        );
                    }
                    let normalized = normalize_cron_expr(cron);
                    if std::str::FromStr::from_str(&normalized)
                        .map(|_: cron::Schedule| ())
                        .is_err()
                    {
                        anyhow::bail!(
                            "workflow '{}' has invalid cron expression '{}' (normalized: '{}')",
                            wf.id,
                            cron,
                            normalized
                        );
                    }
                    if glob::Pattern::new(pattern).is_err() {
                        anyhow::bail!(
                            "workflow '{}' has invalid schedule glob pattern '{}'",
                            wf.id,
                            pattern
                        );
                    }
                    if let Some(cal_name) = calendar
                        && !cal_names.contains(cal_name)
                    {
                        anyhow::bail!(
                            "workflow '{}' references unknown business calendar '{cal_name}'",
                            wf.id
                        );
                    }
                }
                _ => {}
            }
            for step in &wf.steps {
                match step {
                    WorkflowStep::As2Send { partner_id, .. }
                        if !partner_ids.contains(partner_id) =>
                    {
                        anyhow::bail!(
                            "workflow '{}' references unknown AS2 partner '{}'",
                            wf.id,
                            partner_id
                        );
                    }
                    WorkflowStep::Rename { template } if template.trim().is_empty() => {
                        anyhow::bail!("workflow '{}' has empty rename template", wf.id);
                    }
                    WorkflowStep::SftpPush { host, username, .. }
                        if host.trim().is_empty() || username.trim().is_empty() =>
                    {
                        anyhow::bail!(
                            "workflow '{}' has sftp_push with empty host or username",
                            wf.id
                        );
                    }
                    WorkflowStep::HttpWebhook { url, .. } if url.trim().is_empty() => {
                        anyhow::bail!("workflow '{}' has http_webhook with empty url", wf.id);
                    }
                    _ => {}
                }
            }
        }

        if self.sftp.enabled {
            if self.sftp.max_connections == 0 {
                anyhow::bail!("sftp.max_connections must be >= 1");
            }
            if self.sftp.auth_rate_limit_per_min == 0 || self.sftp.auth_rate_limit_burst == 0 {
                anyhow::bail!("sftp auth rate limit settings must be >= 1");
            }
        }
        if self.as2.enabled {
            if !self.as2.endpoint_path.starts_with('/') {
                anyhow::bail!(
                    "as2.endpoint_path '{}' must start with '/'",
                    self.as2.endpoint_path
                );
            }
            if self.as2.max_message_bytes == 0 {
                anyhow::bail!("as2.max_message_bytes must be >= 1");
            }
            if self.as2.rate_limit_per_min == 0 || self.as2.rate_limit_burst == 0 {
                anyhow::bail!("as2 rate limit settings must be >= 1");
            }
            if let Some(tls) = &self.as2.tls {
                if !tls.cert_path.exists() {
                    anyhow::bail!("as2.tls.cert_path does not exist: {:?}", tls.cert_path);
                }
                if !tls.key_path.exists() {
                    anyhow::bail!("as2.tls.key_path does not exist: {:?}", tls.key_path);
                }
            }
            let has_as2_partners = self
                .partners
                .iter()
                .any(|p| p.enabled && p.as2_id.is_some());
            if has_as2_partners {
                if !self.as2.cert_path.exists() {
                    anyhow::bail!("as2.cert_path does not exist: {:?}", self.as2.cert_path);
                }
                if !self.as2.key_path.exists() {
                    anyhow::bail!("as2.key_path does not exist: {:?}", self.as2.key_path);
                }
            }
        }
        if self.ui.enabled {
            if let Some(tok) = &self.ui.api_token
                && tok.trim().is_empty()
            {
                anyhow::bail!(
                    "ui.api_token cannot be empty or whitespace (omit ui.api_token to disable auth)"
                );
            }
            if self.ui.auth_rate_limit_per_min == 0 || self.ui.auth_rate_limit_burst == 0 {
                anyhow::bail!("ui auth rate limit settings must be >= 1");
            }
            if let Some(tls) = &self.ui.tls {
                if !tls.cert_path.exists() {
                    anyhow::bail!("ui.tls.cert_path does not exist: {:?}", tls.cert_path);
                }
                if !tls.key_path.exists() {
                    anyhow::bail!("ui.tls.key_path does not exist: {:?}", tls.key_path);
                }
            }
        }
        Ok(())
    }
}

/// Ensure config identifiers used in filesystem paths (`partner.id`, `sftp_home_subdir`, `workflow.id`)
/// are single-segment safe names with no path separators, `..`, leading dots, or NUL bytes.
fn validate_safe_identifier(field: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || value.starts_with('.')
        || value.contains("..")
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        anyhow::bail!(
            "{field} '{value}' must be a safe single-segment identifier (alphanumeric, '_', '-', '.', no whitespace)"
        );
    }
    Ok(())
}

/// Write secret material (private keys, PGP secret keys) atomically with `0o600` permissions on Unix,
/// ensuring even pre-existing files with looser permissions are atomically replaced with `0o600`.
pub fn write_secret_file(path: impl AsRef<Path>, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let p = path.as_ref();
    let parent = match p.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => {
            std::fs::create_dir_all(dir)?;
            dir
        }
        _ => Path::new("."),
    };
    let tmp = parent.join(format!(".sec.tmp.{}", uuid::Uuid::new_v4().simple()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .with_context(|| format!("failed to create temp secret file {:?}", tmp))?;
    if let Err(e) = file.write_all(data).and_then(|_| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    drop(file);
    if let Err(e) = std::fs::rename(&tmp, p) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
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
    #[serde(default = "default_true")]
    pub require_signature: bool,
    #[serde(default = "default_true")]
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
            require_signature: true,
            require_encryption: true,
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
        /// Pinned SSH host key fingerprint (e.g., "SHA256:...") — required unless allow_insecure_host_key=true
        #[serde(default)]
        host_key_fingerprint: Option<String>,
        /// Explicit opt-in to bypass SSH host-key verification (NOT recommended in production)
        #[serde(default)]
        allow_insecure_host_key: bool,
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

/// Convert standard 5-field Unix cron (`min hour dom month dow`, where `dow` uses
/// `0|7=Sun, 1=Mon, ..., 6=Sat`) into 6-field Quartz cron (`sec min hour dom month dow`,
/// where `cron 0.15` uses `1=Sun, 2=Mon, ..., 7=Sat`).
/// 6- and 7-field expressions are assumed to already be in Quartz format.
pub fn normalize_cron_expr(expr: &str) -> String {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() == 5 {
        let converted_dow = convert_unix_dow_field_to_quartz(fields[4]);
        format!(
            "0 {} {} {} {} {}",
            fields[0], fields[1], fields[2], fields[3], converted_dow
        )
    } else {
        expr.trim().to_string()
    }
}

fn unix_dow_to_quartz(d: u8) -> Option<u8> {
    match d {
        0 | 7 => Some(1), // Sunday
        1..=6 => Some(d + 1),
        _ => None,
    }
}

fn convert_unix_dow_field_to_quartz(field: &str) -> String {
    field
        .split(',')
        .map(convert_unix_dow_item_to_quartz)
        .collect::<Vec<_>>()
        .join(",")
}

fn convert_unix_dow_item_to_quartz(item: &str) -> String {
    let (base, step_opt) = match item.split_once('/') {
        Some((b, s)) => (b, Some(s)),
        None => (item, None),
    };
    if let Some((start_s, end_s)) = base.split_once('-') {
        if let (Ok(start), Ok(end)) = (start_s.parse::<u8>(), end_s.parse::<u8>())
            && start <= 7
            && end <= 7
            && start <= end
        {
            let step = match step_opt {
                None => 1usize,
                Some(s) => match s.parse::<usize>() {
                    Ok(n) if n > 0 => n,
                    _ => return item.to_string(),
                },
            };
            if step == 1 && end <= 6 {
                // Contiguous non-wrapping range (e.g. 1-5 -> 2-6, 0-6 -> 1-7)
                return format!("{}-{}", start + 1, end + 1);
            }
            // Expand stepped or Sunday-7 ranges (e.g. 5-7 -> 1,6,7; 0-6/2 -> 1,3,5,7)
            let mut days: Vec<u8> = (start..=end)
                .step_by(step)
                .filter_map(unix_dow_to_quartz)
                .collect();
            days.sort_unstable();
            days.dedup();
            return days
                .into_iter()
                .map(|d| d.to_string())
                .collect::<Vec<_>>()
                .join(",");
        }
        return item.to_string();
    }
    if let Ok(d) = base.parse::<u8>()
        && let Some(q) = unix_dow_to_quartz(d)
    {
        return match step_opt {
            Some(step_s) => {
                if let Ok(step) = step_s.parse::<usize>()
                    && step > 0
                {
                    let mut days: Vec<u8> = (d..=6)
                        .step_by(step)
                        .filter_map(unix_dow_to_quartz)
                        .collect();
                    if days.is_empty() {
                        days.push(q);
                    }
                    days.sort_unstable();
                    days.dedup();
                    days.into_iter()
                        .map(|v| v.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                } else {
                    item.to_string()
                }
            }
            None => q.to_string(),
        };
    }
    item.to_string()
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

    #[test]
    fn normalize_cron_converts_unix_dow_to_quartz_accurately() {
        use chrono::{Datelike, TimeZone, Utc, Weekday};
        use std::str::FromStr;

        // 1-5 in Unix cron MUST be Monday..Friday (NOT Sunday..Thursday!)
        let mon_fri = normalize_cron_expr("0 6 * * 1-5");
        assert_eq!(mon_fri, "0 0 6 * * 2-6");
        let sched = cron::Schedule::from_str(&mon_fri).unwrap();
        let start = Utc.with_ymd_and_hms(2026, 12, 27, 0, 0, 0).unwrap(); // Sunday
        let next_five: Vec<Weekday> = sched.after(&start).take(5).map(|dt| dt.weekday()).collect();
        assert_eq!(
            next_five,
            vec![
                Weekday::Mon,
                Weekday::Tue,
                Weekday::Wed,
                Weekday::Thu,
                Weekday::Fri
            ]
        );

        // 0 and 7 in Unix cron MUST both fire on Sunday
        for sun_expr in ["0 6 * * 0", "0 6 * * 7"] {
            let norm = normalize_cron_expr(sun_expr);
            assert_eq!(norm, "0 0 6 * * 1");
            let s = cron::Schedule::from_str(&norm).unwrap();
            assert_eq!(s.after(&start).next().unwrap().weekday(), Weekday::Sun);
        }

        // Wrapping Fri-Sun range (5-7) -> Fri, Sat, Sun (1,6,7)
        let fri_sun = normalize_cron_expr("0 6 * * 5-7");
        assert_eq!(fri_sun, "0 0 6 * * 1,6,7");
        let s_fs = cron::Schedule::from_str(&fri_sun).unwrap();
        let next_three: Vec<Weekday> = s_fs.after(&start).take(3).map(|dt| dt.weekday()).collect();
        assert_eq!(next_three, vec![Weekday::Sun, Weekday::Fri, Weekday::Sat]);

        // Named days and 6-field Quartz expressions pass through unchanged
        assert_eq!(normalize_cron_expr("0 6 * * MON-FRI"), "0 0 6 * * MON-FRI");
        assert_eq!(normalize_cron_expr("0 0 6 * * 2-6"), "0 0 6 * * 2-6");

        // Invalid cron expression is rejected by OpenMftConfig::validate()
        let mut cfg = OpenMftConfig::default();
        cfg.workflows.push(WorkflowConfig {
            id: "bad_cron".into(),
            name: "Bad Cron".into(),
            enabled: true,
            trigger: WorkflowTrigger::Schedule {
                cron: "99 99 * * *".into(),
                calendar: None,
                source_dir: std::path::PathBuf::from("/tmp"),
                pattern: "*".into(),
            },
            steps: Vec::new(),
            retry: RetryPolicy::default(),
            shadow_mode: false,
        });
        assert!(cfg.validate().is_err());
    }
}

use anyhow::{Context, Result, anyhow};
use openmft_core::{
    AuditLedger, EventBus, IpConnectionTracker, IpRateLimiter, MftEvent, NewAuditEvent,
    OpenMftConfig, config,
};
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::fs::{self, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify, Semaphore};
use tracing::{info, warn};

const MAX_OPEN_HANDLES_PER_SSH_SESSION: usize = 64;
/// Global open file/directory descriptor cap across all SFTP sessions (prevents EMFILE FD exhaustion).
const MAX_GLOBAL_OPEN_HANDLES: usize = 512;
const MAX_CHANNELS_PER_SSH_SESSION: usize = 8;
const MAX_SFTP_SUBSYSTEMS_PER_SSH_SESSION: usize = 4;
/// Maximum allowed file offset (10 GiB) to prevent sparse-file disk exhaustion bombs.
const MAX_SFTP_FILE_OFFSET: u64 = 10 * 1024 * 1024 * 1024;
/// Maximum allowed sparse gap past current EOF (1 MiB) — allows pipelined out-of-order
/// SFTP writes while defeating 10^10x sparse-file CPU amplification bombs.
const MAX_SFTP_SPARSE_GAP: u64 = 1024 * 1024;
const MAX_CONCURRENT_SFTP_PER_IP: usize = 32;
/// Pre-authentication SSH login grace timeout (defeats unauthenticated `SSH_MSG_IGNORE` slot holding).
const SFTP_AUTH_GRACE_TIMEOUT: Duration = Duration::from_secs(30);
/// Caps concurrent Argon2id verifications globally (8 * 19 MiB = 152 MiB peak RAM) against distributed OOM DoS.
const MAX_CONCURRENT_SFTP_ARGON2: usize = 8;
const SFTP_ARGON2_SLOT_WAIT: Duration = Duration::from_secs(5);
const MAX_RENAME_HASH_CACHE_ENTRIES: usize = 256;
const READDIR_PAGE_SIZE: usize = 100;

/// Offload SQLite `fsync` audit writes onto `spawn_blocking` so async Tokio I/O workers never stall.
async fn record_audit_async(ledger: &AuditLedger, ev: NewAuditEvent) {
    let l = ledger.clone();
    let _ = tokio::task::spawn_blocking(move || l.record(ev)).await;
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct InodeKey {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    path: PathBuf,
}

fn inode_key(path: &Path, meta: &std::fs::Metadata) -> InodeKey {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        InodeKey {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        InodeKey {
            path: path.to_path_buf(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FileIdentity {
    inode: InodeKey,
    size: u64,
    mtime: Option<SystemTime>,
}

fn file_identity(path: &Path, meta: &std::fs::Metadata) -> FileIdentity {
    FileIdentity {
        inode: inode_key(path, meta),
        size: meta.len(),
        mtime: meta.modified().ok(),
    }
}

pub struct SftpServerHandle {
    pub local_addr: SocketAddr,
    pub task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct ActiveWriteRegistry {
    by_inode: HashMap<InodeKey, PathBuf>,
    by_path: HashSet<PathBuf>,
}

#[derive(Clone)]
struct SftpServerState {
    config: Arc<OpenMftConfig>,
    ledger: AuditLedger,
    events: EventBus,
    auth_limiter: IpRateLimiter,
    /// Global concurrency cap on Argon2id password verifications (19 MiB RAM each).
    argon2_sem: Arc<Semaphore>,
    /// Global open file/directory handle counter across ALL SFTP sessions (prevents EMFILE exhaustion).
    global_open_handles: Arc<AtomicUsize>,
    /// Tracks exclusive active write handles (both path & inode) across ALL SFTP sessions/channels
    /// so concurrent opens, `O_TRUNC`, `rename`, `rmdir`, and `remove` cannot desync uploads or
    /// build multi-handle sparse staircases.
    active_writes: Arc<std::sync::Mutex<ActiveWriteRegistry>>,
    /// Shared rename SHA-256 cache across all SFTP sessions/channels (invalidated globally on writes).
    rename_hash_cache: Arc<std::sync::Mutex<HashMap<FileIdentity, String>>>,
}

struct SshSessionHandler {
    state: SftpServerState,
    peer_addr: Option<SocketAddr>,
    authenticated_partner: Option<openmft_core::PartnerConfig>,
    auth_done: Arc<AtomicBool>,
    auth_notify: Arc<Notify>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    active_subsystems: Arc<AtomicUsize>,
    session_open_handles: Arc<AtomicUsize>,
}

impl SshSessionHandler {
    fn new(
        state: SftpServerState,
        peer_addr: Option<SocketAddr>,
        auth_done: Arc<AtomicBool>,
        auth_notify: Arc<Notify>,
    ) -> Self {
        Self {
            state,
            peer_addr,
            authenticated_partner: None,
            auth_done,
            auth_notify,
            channels: Arc::new(Mutex::new(HashMap::new())),
            active_subsystems: Arc::new(AtomicUsize::new(0)),
            session_open_handles: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn mark_authenticated(&self) {
        self.auth_done.store(true, Ordering::Release);
        self.auth_notify.notify_waiters();
    }
}

/// Reject deprecated SHA-1 (`ssh-rsa`) and legacy DSA (`ssh-dss`) SSH public-key signature algorithms
/// (RFC 8332 requires `rsa-sha2-256` / `rsa-sha2-512` for RSA keys, alongside Ed25519 / ECDSA).
fn is_strong_ssh_sig_algorithm(alg: &Algorithm) -> bool {
    !matches!(alg, Algorithm::Rsa { hash: None } | Algorithm::Dsa)
}

impl russh::server::Handler for SshSessionHandler {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let peer = self.peer_addr.map(|a| a.to_string()).unwrap_or_default();
        if let Some(addr) = self.peer_addr {
            let rl = self.state.auth_limiter.check(addr.ip());
            if !rl.allowed {
                // Do NOT write per-attempt fsync rows into SQLite when rate-limited (defeats audit-DB DoS)
                warn!(%peer, user, retry_after_secs = rl.retry_after_secs, "SFTP password auth rate-limited");
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            }
        }
        if let Some(partner) = self.state.config.find_partner_by_sftp_user(user).cloned()
            && partner.enabled
            && let Some(hash) = partner.sftp_password_hash.clone()
        {
            let Ok(Ok(_argon2_permit)) = tokio::time::timeout(
                SFTP_ARGON2_SLOT_WAIT,
                self.state.argon2_sem.clone().acquire_owned(),
            )
            .await
            else {
                warn!(%peer, user, "SFTP password auth rejected: global Argon2 concurrency cap reached");
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            };
            let pw_owned = password.to_string();
            // Offload CPU-intensive Argon2id verification off the Tokio I/O worker threads
            let verified = tokio::task::spawn_blocking(move || config::verify_password(&pw_owned, &hash))
                .await
                .unwrap_or(false);
            if verified {
                self.authenticated_partner = Some(partner.clone());
                self.mark_authenticated();
                record_audit_async(
                    &self.state.ledger,
                    NewAuditEvent {
                        protocol: "sftp".into(),
                        action: "auth_success".into(),
                        direction: "inbound".into(),
                        partner_id: Some(partner.id.clone()),
                        filename: None,
                        bytes: None,
                        sha256: None,
                        mic: None,
                        mdn_status: None,
                        status: "ok".into(),
                        detail: serde_json::json!({"method": "password", "user": user, "peer": peer}),
                    },
                )
                .await;
                return Ok(Auth::Accept);
            }
        }

        record_audit_async(
            &self.state.ledger,
            NewAuditEvent {
                protocol: "sftp".into(),
                action: "auth_failure".into(),
                direction: "inbound".into(),
                partner_id: None,
                filename: None,
                bytes: None,
                sha256: None,
                mic: None,
                mdn_status: None,
                status: "rejected".into(),
                detail: serde_json::json!({"method": "password", "user": user, "peer": peer}),
            },
        )
        .await;
        Ok(Auth::Reject {
            proceed_with_methods: None,
            partial_success: false,
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        key: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if let Some(addr) = self.peer_addr {
            let rl = self.state.auth_limiter.check(addr.ip());
            if !rl.allowed {
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            }
        }
        if !is_strong_ssh_sig_algorithm(key.algorithm) {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }
        if let Some(partner) = self.state.config.find_partner_by_sftp_user(user)
            && partner.enabled
        {
            let matched = partner.sftp_authorized_keys.iter().any(|authorized| {
                PublicKey::from_openssh(authorized)
                    .map(|pk| pk.key_data() == key.public_key.key_data())
                    .unwrap_or(false)
            });
            if matched {
                return Ok(Auth::Accept);
            }
        }
        Ok(Auth::Reject {
            proceed_with_methods: None,
            partial_success: false,
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let peer = self.peer_addr.map(|a| a.to_string()).unwrap_or_default();
        if let Some(addr) = self.peer_addr {
            let rl = self.state.auth_limiter.check(addr.ip());
            if !rl.allowed {
                warn!(%peer, user, retry_after_secs = rl.retry_after_secs, "SFTP publickey auth rate-limited");
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            }
        }
        if !is_strong_ssh_sig_algorithm(key.algorithm) {
            warn!(%peer, user, alg = %key.algorithm, "SFTP publickey auth rejected: weak/deprecated signature algorithm");
            record_audit_async(
                &self.state.ledger,
                NewAuditEvent {
                    protocol: "sftp".into(),
                    action: "auth_failure".into(),
                    direction: "inbound".into(),
                    partner_id: None,
                    filename: None,
                    bytes: None,
                    sha256: None,
                    mic: None,
                    mdn_status: None,
                    status: "rejected".into(),
                    detail: serde_json::json!({
                        "method": "publickey",
                        "user": user,
                        "peer": peer,
                        "reason": format!("weak SSH signature algorithm rejected: {}", key.algorithm),
                    }),
                },
            )
            .await;
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }
        if let Some(partner) = self.state.config.find_partner_by_sftp_user(user)
            && partner.enabled
        {
            let matched = partner.sftp_authorized_keys.iter().any(|authorized| {
                PublicKey::from_openssh(authorized)
                    .map(|pk| pk.key_data() == key.public_key.key_data())
                    .unwrap_or(false)
            });
            if matched {
                self.authenticated_partner = Some(partner.clone());
                self.mark_authenticated();
                record_audit_async(
                    &self.state.ledger,
                    NewAuditEvent {
                        protocol: "sftp".into(),
                        action: "auth_success".into(),
                        direction: "inbound".into(),
                        partner_id: Some(partner.id.clone()),
                        filename: None,
                        bytes: None,
                        sha256: None,
                        mic: None,
                        mdn_status: None,
                        status: "ok".into(),
                        detail: serde_json::json!({"method": "publickey", "user": user, "peer": peer}),
                    },
                )
                .await;
                return Ok(Auth::Accept);
            }
        }

        record_audit_async(
            &self.state.ledger,
            NewAuditEvent {
                protocol: "sftp".into(),
                action: "auth_failure".into(),
                direction: "inbound".into(),
                partner_id: None,
                filename: None,
                bytes: None,
                sha256: None,
                mic: None,
                mdn_status: None,
                status: "rejected".into(),
                detail: serde_json::json!({"method": "publickey", "user": user, "peer": peer}),
            },
        )
        .await;
        Ok(Auth::Reject {
            proceed_with_methods: None,
            partial_success: false,
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut guard = self.channels.lock().await;
        if guard.len() >= MAX_CHANNELS_PER_SSH_SESSION {
            drop(guard);
            reply
                .reject(russh::ChannelOpenFailure::ResourceShortage)
                .await;
            return Ok(());
        }
        guard.insert(channel.id(), channel);
        drop(guard);
        reply.accept().await;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.remove(&channel);
        session.close(channel)?;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.remove(&channel);
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            session.channel_failure(channel_id)?;
            return Ok(());
        }
        let Some(partner) = self.authenticated_partner.clone() else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        let prev_subs = self.active_subsystems.fetch_add(1, Ordering::AcqRel);
        if prev_subs >= MAX_SFTP_SUBSYSTEMS_PER_SSH_SESSION {
            self.active_subsystems.fetch_sub(1, Ordering::AcqRel);
            session.channel_failure(channel_id)?;
            return Ok(());
        }
        let Some(channel) = self.channels.lock().await.remove(&channel_id) else {
            self.active_subsystems.fetch_sub(1, Ordering::AcqRel);
            session.channel_failure(channel_id)?;
            return Ok(());
        };

        let home_sub = partner
            .sftp_home_subdir
            .clone()
            .unwrap_or_else(|| partner.id.clone());
        let jail_root = self.state.config.sftp.root_dir.join(home_sub);
        if let Err(e) = fs::create_dir_all(&jail_root).await {
            self.active_subsystems.fetch_sub(1, Ordering::AcqRel);
            return Err(e.into());
        }
        let jail_root = fs::canonicalize(&jail_root).await.unwrap_or(jail_root);

        let sftp_handler = ChrootedSftpSession::new(
            partner.id,
            jail_root,
            self.state.config.clone(),
            self.state.ledger.clone(),
            self.state.events.clone(),
            self.state.active_writes.clone(),
            self.state.rename_hash_cache.clone(),
            self.state.global_open_handles.clone(),
            self.session_open_handles.clone(),
            self.active_subsystems.clone(),
        );

        session.channel_success(channel_id)?;
        tokio::spawn(async move {
            russh_sftp::server::run(channel.into_stream(), sftp_handler).await;
        });
        Ok(())
    }
}

/// RAII guard holding exclusive path + inode registration across `open`, `close`,
/// `remove`, `rmdir`, and `rename` (eliminates TOCTOU races and concurrent cache poisoning).
struct ActiveWriteGuard {
    reg: Arc<std::sync::Mutex<ActiveWriteRegistry>>,
    paths: Vec<PathBuf>,
    inodes: Vec<InodeKey>,
}

impl ActiveWriteGuard {
    /// Atomically acquire exclusive ownership over all `paths` (checking bidirectional
    /// ancestor/descendant overlap AND any existing on-disk inodes) in a single lock acquisition.
    fn try_acquire_exclusive(
        reg: &Arc<std::sync::Mutex<ActiveWriteRegistry>>,
        paths: &[PathBuf],
    ) -> Option<Self> {
        let mut guard = match reg.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        for p in paths {
            if guard
                .by_path
                .iter()
                .any(|active| active == p || active.starts_with(p) || p.starts_with(active))
            {
                return None;
            }
        }
        let mut locked_inodes = Vec::new();
        for p in paths {
            if let Ok(meta) = std::fs::metadata(p) {
                let k = inode_key(p, &meta);
                if guard.by_inode.contains_key(&k) {
                    return None;
                }
                if !locked_inodes.contains(&k) {
                    locked_inodes.push(k);
                }
            }
        }
        let mut locked_paths = Vec::new();
        for p in paths {
            if !locked_paths.contains(p) {
                guard.by_path.insert(p.clone());
                locked_paths.push(p.clone());
            }
        }
        for k in &locked_inodes {
            guard.by_inode.insert(k.clone(), locked_paths[0].clone());
        }
        Some(Self {
            reg: reg.clone(),
            paths: locked_paths,
            inodes: locked_inodes,
        })
    }

    /// Register the inode of a newly opened/created file handle under the same exclusive guard.
    fn register_opened_inode(&mut self, inode: InodeKey, path: &Path) -> bool {
        if self.inodes.contains(&inode) {
            return true;
        }
        let mut guard = match self.reg.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if guard.by_inode.contains_key(&inode) {
            return false;
        }
        guard.by_inode.insert(inode.clone(), path.to_path_buf());
        self.inodes.push(inode);
        true
    }
}

impl Drop for ActiveWriteGuard {
    fn drop(&mut self) {
        let mut guard = match self.reg.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        for p in &self.paths {
            guard.by_path.remove(p);
        }
        for k in &self.inodes {
            guard.by_inode.remove(k);
        }
    }
}

struct OpenFileHandle {
    file: fs::File,
    local_path: PathBuf,
    virtual_path: String,
    inode_key: Option<InodeKey>,
    write_guard: Option<ActiveWriteGuard>,
    readable: bool,
    writable: bool,
    append_mode: bool,
    written: bool,
    initial_len: u64,
    current_len: u64,
    read_bytes: u64,
    written_bytes: u64,
}

struct OpenDirHandle {
    read_dir: fs::ReadDir,
}

struct ChrootedSftpSession {
    partner_id: String,
    jail_root: PathBuf,
    config: Arc<OpenMftConfig>,
    ledger: AuditLedger,
    events: EventBus,
    active_writes: Arc<std::sync::Mutex<ActiveWriteRegistry>>,
    rename_hash_cache: Arc<std::sync::Mutex<HashMap<FileIdentity, String>>>,
    next_handle: u64,
    files: HashMap<String, OpenFileHandle>,
    dirs: HashMap<String, OpenDirHandle>,
    global_open_handles: Arc<AtomicUsize>,
    session_open_handles: Arc<AtomicUsize>,
    active_subsystems: Arc<AtomicUsize>,
}

impl Drop for ChrootedSftpSession {
    fn drop(&mut self) {
        let remaining_handles = self.files.len() + self.dirs.len();
        if remaining_handles > 0 {
            self.session_open_handles
                .fetch_sub(remaining_handles, Ordering::AcqRel);
            self.global_open_handles
                .fetch_sub(remaining_handles, Ordering::AcqRel);
        }
        self.active_subsystems.fetch_sub(1, Ordering::AcqRel);

        // Offload abandoned handle truncation, write-guard release, and SQLite fsyncs off
        // Tokio async workers via `spawn_blocking` so disconnects never stall the runtime!
        let abandoned: Vec<OpenFileHandle> = self.files.drain().map(|(_, fh)| fh).collect();
        if abandoned.is_empty() {
            return;
        }
        let ledger = self.ledger.clone();
        let partner_id = self.partner_id.clone();
        let cleanup = move || {
            for fh in abandoned {
                // Keep `write_guard` alive until sparse-hole truncation completes!
                let write_guard = fh.write_guard;
                if fh.written {
                    let max_expected_len = fh.initial_len.saturating_add(fh.written_bytes);
                    match fh.file.try_into_std() {
                        Ok(std_file) => {
                            if let Ok(meta) = std_file.metadata()
                                && meta.len() > max_expected_len
                            {
                                let _ = std_file.set_len(fh.initial_len);
                            }
                        }
                        Err(async_file) => {
                            drop(async_file);
                            if let Ok(meta) = std::fs::metadata(&fh.local_path)
                                && meta.len() > max_expected_len
                                && let Ok(f) =
                                    std::fs::OpenOptions::new().write(true).open(&fh.local_path)
                            {
                                let _ = f.set_len(fh.initial_len);
                            }
                        }
                    }
                    drop(write_guard);
                    let _ = ledger.record(NewAuditEvent {
                        protocol: "sftp".into(),
                        action: "upload_aborted".into(),
                        direction: "inbound".into(),
                        partner_id: Some(partner_id.clone()),
                        filename: Some(fh.virtual_path.clone()),
                        bytes: Some(fh.written_bytes),
                        sha256: None,
                        mic: None,
                        mdn_status: None,
                        status: "failed".into(),
                        detail: serde_json::json!({
                            "reason": "SFTP session closed before SSH_FXP_CLOSE (incomplete upload)",
                            "local_path": fh.local_path,
                        }),
                    });
                } else {
                    drop(write_guard);
                }
                if fh.read_bytes > 0 {
                    let _ = ledger.record(NewAuditEvent {
                        protocol: "sftp".into(),
                        action: "download".into(),
                        direction: "outbound".into(),
                        partner_id: Some(partner_id.clone()),
                        filename: Some(fh.virtual_path.clone()),
                        bytes: Some(fh.read_bytes),
                        sha256: None,
                        mic: None,
                        mdn_status: None,
                        status: "ok".into(),
                        detail: serde_json::json!({
                            "reason": "SFTP session closed without SSH_FXP_CLOSE",
                            "local_path": fh.local_path,
                        }),
                    });
                }
            }
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(cleanup);
        } else {
            cleanup();
        }
    }
}

impl ChrootedSftpSession {
    #[allow(clippy::too_many_arguments)]
    fn new(
        partner_id: String,
        jail_root: PathBuf,
        config: Arc<OpenMftConfig>,
        ledger: AuditLedger,
        events: EventBus,
        active_writes: Arc<std::sync::Mutex<ActiveWriteRegistry>>,
        rename_hash_cache: Arc<std::sync::Mutex<HashMap<FileIdentity, String>>>,
        global_open_handles: Arc<AtomicUsize>,
        session_open_handles: Arc<AtomicUsize>,
        active_subsystems: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            partner_id,
            jail_root,
            config,
            ledger,
            events,
            active_writes,
            rename_hash_cache,
            next_handle: 1,
            files: HashMap::new(),
            dirs: HashMap::new(),
            global_open_handles,
            session_open_handles,
            active_subsystems,
        }
    }

    fn invalidate_cache_for_inode(&self, key: Option<&InodeKey>) {
        if let Some(k) = key {
            let mut cache = match self.rename_hash_cache.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            cache.retain(|fid, _| &fid.inode != k);
        }
    }

    fn try_reserve_handle(&self) -> Result<(), StatusCode> {
        let prev_session = self.session_open_handles.fetch_add(1, Ordering::AcqRel);
        if prev_session >= MAX_OPEN_HANDLES_PER_SSH_SESSION {
            self.session_open_handles.fetch_sub(1, Ordering::AcqRel);
            return Err(StatusCode::Failure);
        }
        let prev_global = self.global_open_handles.fetch_add(1, Ordering::AcqRel);
        if prev_global >= MAX_GLOBAL_OPEN_HANDLES {
            self.global_open_handles.fetch_sub(1, Ordering::AcqRel);
            self.session_open_handles.fetch_sub(1, Ordering::AcqRel);
            return Err(StatusCode::Failure);
        }
        Ok(())
    }

    fn release_handle(&self) {
        self.session_open_handles.fetch_sub(1, Ordering::AcqRel);
        self.global_open_handles.fetch_sub(1, Ordering::AcqRel);
    }

    fn alloc_handle(&mut self, prefix: &str) -> String {
        let id = self.next_handle;
        self.next_handle += 1;
        format!("{prefix}_{id}")
    }

    /// Strict virtual chroot resolution: prevents `..`, null bytes, and symlink escapes
    /// even across deep non-existent subdirectories by canonicalizing the nearest existing ancestor.
    fn resolve_sandbox_path(&self, raw: &str) -> Result<(PathBuf, String), StatusCode> {
        if raw.contains('\0') {
            return Err(StatusCode::PermissionDenied);
        }
        let mut rel_parts: Vec<String> = Vec::new();
        for comp in Path::new(raw).components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    // Stay strictly inside virtual root; never escape jail
                    rel_parts.pop();
                }
                Component::Normal(s) => {
                    let part = s.to_str().ok_or(StatusCode::BadMessage)?;
                    rel_parts.push(part.to_string());
                }
                Component::Prefix(_) => return Err(StatusCode::PermissionDenied),
            }
        }

        let mut local = self.jail_root.clone();
        for p in &rel_parts {
            local.push(p);
        }

        // Reject symlinks directly on the target path
        if let Ok(sym_meta) = std::fs::symlink_metadata(&local)
            && sym_meta.file_type().is_symlink()
        {
            return Err(StatusCode::PermissionDenied);
        }

        // Walk upward to the nearest existing ancestor and verify canonical containment inside jail_root
        let mut ancestor: &Path = &local;
        loop {
            if ancestor.exists() {
                let canon = std::fs::canonicalize(ancestor)
                    .map_err(|_| StatusCode::PermissionDenied)?;
                if !canon.starts_with(&self.jail_root) {
                    return Err(StatusCode::PermissionDenied);
                }
                break;
            }
            match ancestor.parent() {
                Some(p) if !p.as_os_str().is_empty() => ancestor = p,
                _ => return Err(StatusCode::PermissionDenied),
            }
        }

        let vpath = if rel_parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", rel_parts.join("/"))
        };
        Ok((local, vpath))
    }

    fn ok_status(id: u32) -> Status {
        Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en-US".to_string(),
        }
    }
}

fn metadata_to_attrs(meta: &std::fs::Metadata) -> FileAttributes {
    let mut attrs = FileAttributes::empty();
    attrs.size = Some(meta.len());
    let mode: u32 = if meta.is_dir() { 0o040755 } else { 0o100644 };
    attrs.permissions = Some(mode);
    if let Ok(mtime) = meta.modified()
        && let Ok(dur) = mtime.duration_since(UNIX_EPOCH)
    {
        attrs.mtime = Some(dur.as_secs() as u32);
    }
    attrs
}

impl russh_sftp::server::Handler for ChrootedSftpSession {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let path_str = path.to_string();
        let (_, vpath) = self.resolve_sandbox_path(&path_str)?;
        Ok(Name {
            id,
            files: vec![File::dummy(vpath)],
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let (local, _) = self.resolve_sandbox_path(&path.to_string())?;
        let meta = fs::metadata(&local).await.map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: metadata_to_attrs(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        let fh = self.files.get(&key).ok_or(StatusCode::NoSuchFile)?;
        let meta = fh.file.metadata().await.map_err(|_| StatusCode::Failure)?;
        Ok(Attrs {
            id,
            attrs: metadata_to_attrs(&meta),
        })
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let (local, _) = self.resolve_sandbox_path(&path.to_string())?;
        let rd = fs::read_dir(&local).await.map_err(|_| StatusCode::NoSuchFile)?;
        self.try_reserve_handle()?;
        let handle = self.alloc_handle("dir");
        self.dirs.insert(handle.clone(), OpenDirHandle { read_dir: rd });
        Ok(Handle {
            id,
            handle: handle.into(),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        let dir = self.dirs.get_mut(&key).ok_or(StatusCode::Failure)?;
        let mut page = Vec::with_capacity(READDIR_PAGE_SIZE);
        while page.len() < READDIR_PAGE_SIZE {
            match dir.read_dir.next_entry().await {
                Ok(Some(entry)) => {
                    if let Ok(meta) = entry.metadata().await {
                        let name = entry.file_name().to_string_lossy().to_string();
                        page.push(File::new(name, metadata_to_attrs(&meta)));
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
        if page.is_empty() {
            return Err(StatusCode::Eof);
        }
        Ok(Name { id, files: page })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let (local, vpath) = self.resolve_sandbox_path(&filename.to_string())?;
        let wants_create = pflags.contains(OpenFlags::CREATE);
        let wants_truncate = pflags.contains(OpenFlags::TRUNCATE);
        let wants_write = pflags.contains(OpenFlags::WRITE)
            || pflags.contains(OpenFlags::APPEND)
            || wants_truncate
            || wants_create;

        // Only auto-create parent directories when actually creating/writing a file!
        if wants_create
            && let Some(parent) = local.parent()
        {
            fs::create_dir_all(parent)
                .await
                .map_err(|_| StatusCode::PermissionDenied)?;
        }

        let readable = pflags.contains(OpenFlags::READ) || !wants_write;
        let mut opts = OpenOptions::new();
        // Always open with read permission on the OS fd so close() can SHA-256 hash directly
        // from the open fd (immune to path TOCTOU); SFTP-level read permission is enforced via `readable`.
        opts.read(true);
        if wants_write {
            opts.write(true);
        }
        if wants_create && pflags.contains(OpenFlags::EXCLUDE) {
            opts.create_new(true);
        } else if wants_create {
            opts.create(true);
        }
        if wants_truncate {
            opts.truncate(true);
        }
        let append_mode = pflags.contains(OpenFlags::APPEND);
        if append_mode {
            opts.append(true);
        }

        // Enforce exclusive bidirectional path + inode ownership BEFORE calling opts.open()
        let mut write_guard = if wants_write {
            Some(
                ActiveWriteGuard::try_acquire_exclusive(
                    &self.active_writes,
                    std::slice::from_ref(&local),
                )
                .ok_or(StatusCode::PermissionDenied)?,
            )
        } else {
            None
        };

        // Track whether `local` already existed BEFORE `opts.open` (while holding exclusive `write_guard`)
        // so opening an existing file with `CREATE` and writing 0 bytes does not trigger a false upload!
        let existed_before = if wants_create {
            fs::try_exists(&local).await.unwrap_or(false)
        } else {
            true
        };

        self.try_reserve_handle()?;
        let file = match opts.open(&local).await {
            Ok(f) => f,
            Err(e) => {
                self.release_handle();
                return Err(match e.kind() {
                    std::io::ErrorKind::AlreadyExists => StatusCode::Failure,
                    std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
                    _ => StatusCode::NoSuchFile,
                });
            }
        };
        let meta_opt = file.metadata().await.ok();
        let initial_len = if wants_truncate {
            0
        } else {
            meta_opt.as_ref().map(|m| m.len()).unwrap_or(0)
        };
        let file_inode = meta_opt.as_ref().map(|m| inode_key(&local, m));
        if let Some(ref mut guard) = write_guard {
            if let Some(ref k) = file_inode
                && !guard.register_opened_inode(k.clone(), &local)
            {
                drop(file);
                self.release_handle();
                return Err(StatusCode::PermissionDenied);
            }
            self.invalidate_cache_for_inode(file_inode.as_ref());
        }
        let handle = self.alloc_handle("file");
        self.files.insert(
            handle.clone(),
            OpenFileHandle {
                file,
                local_path: local,
                virtual_path: vpath,
                inode_key: file_inode,
                write_guard,
                readable,
                writable: wants_write,
                append_mode,
                // Mark written=true on TRUNCATE or brand-new CREATE (audits 0-byte creates/truncations
                // without firing spurious uploads on no-op CREATE opens of pre-existing files).
                written: wants_truncate || (wants_create && !existed_before),
                initial_len,
                current_len: initial_len,
                read_bytes: 0,
                written_bytes: 0,
            },
        );
        Ok(Handle {
            id,
            handle: handle.into(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        let fh = self.files.get_mut(&key).ok_or(StatusCode::Failure)?;
        if !fh.readable {
            return Err(StatusCode::PermissionDenied);
        }
        fh.file
            .seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(|_| StatusCode::Failure)?;
        let capped = (len as usize).min(256 * 1024);
        let mut buf = vec![0u8; capped];
        let n = fh.file.read(&mut buf).await.map_err(|_| StatusCode::Failure)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        fh.read_bytes += n as u64;
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        let fh = self.files.get_mut(&key).ok_or(StatusCode::Failure)?;
        if !fh.writable {
            return Err(StatusCode::PermissionDenied);
        }
        let data_len = data.len() as u64;
        // Read current on-disk length via fstat so concurrent handles & O_APPEND cannot bypass caps
        let actual_len = fh
            .file
            .metadata()
            .await
            .map(|m| m.len())
            .unwrap_or(fh.current_len);
        if fh.append_mode {
            let new_end = actual_len.saturating_add(data_len);
            if new_end > MAX_SFTP_FILE_OFFSET {
                return Err(StatusCode::PermissionDenied);
            }
            fh.file
                .write_all(&data)
                .await
                .map_err(|_| StatusCode::Failure)?;
            fh.current_len = new_end;
        } else {
            let new_end = offset.saturating_add(data_len);
            if new_end > MAX_SFTP_FILE_OFFSET {
                return Err(StatusCode::PermissionDenied);
            }
            // Reject BOTH single-jump AND staircase sparse-file amplification bombs while
            // still permitting legitimate pipelined out-of-order SFTP writes up to 1 MiB ahead.
            let max_sparse_end = fh
                .initial_len
                .saturating_add(fh.written_bytes)
                .saturating_add(data_len)
                .saturating_add(MAX_SFTP_SPARSE_GAP);
            if offset > actual_len.saturating_add(MAX_SFTP_SPARSE_GAP) || new_end > max_sparse_end {
                return Err(StatusCode::PermissionDenied);
            }
            fh.file
                .seek(std::io::SeekFrom::Start(offset))
                .await
                .map_err(|_| StatusCode::Failure)?;
            fh.file
                .write_all(&data)
                .await
                .map_err(|_| StatusCode::Failure)?;
            fh.current_len = actual_len.max(new_end);
        }
        fh.written = true;
        fh.written_bytes += data_len;
        let written_inode = fh.inode_key.clone();
        self.invalidate_cache_for_inode(written_inode.as_ref());
        Ok(Self::ok_status(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        if self.dirs.remove(&key).is_some() {
            self.release_handle();
        }
        if let Some(mut fh) = self.files.remove(&key) {
            self.release_handle();
            // Hold exclusive write guard until sparse truncation, fd hashing, and cache update ALL finish!
            let write_guard = fh.write_guard.take();
            let _ = fh.file.flush().await;
            if fh.written {
                // Inspect & truncate sparse holes directly on the open fd BEFORE releasing write lock!
                let max_expected_len = fh.initial_len.saturating_add(fh.written_bytes);
                if let Ok(meta) = fh.file.metadata().await
                    && meta.len() > max_expected_len
                {
                    let _ = fh.file.set_len(fh.initial_len).await;
                    drop(fh.file);
                    drop(write_guard);
                    record_audit_async(
                        &self.ledger,
                        NewAuditEvent {
                            protocol: "sftp".into(),
                            action: "upload_rejected_sparse".into(),
                            direction: "inbound".into(),
                            partner_id: Some(self.partner_id.clone()),
                            filename: Some(fh.virtual_path.clone()),
                            bytes: Some(meta.len()),
                            sha256: None,
                            mic: None,
                            mdn_status: None,
                            status: "rejected".into(),
                            detail: serde_json::json!({
                                "reason": "sparse file holes exceed bytes actually transferred",
                                "initial_len": fh.initial_len,
                                "written_bytes": fh.written_bytes,
                                "on_disk_len": meta.len(),
                            }),
                        },
                    )
                    .await;
                    return Err(StatusCode::PermissionDenied);
                }
                // Hash directly from the open OS fd while still holding exclusive write lock!
                let std_file = fh.file.into_std().await;
                let hash_res = stream_sha256_std_file(std_file).await;
                match hash_res {
                    Ok((sha256, total_len, meta_opt)) => {
                        // Prime shared rename SHA-256 cache BEFORE releasing exclusive write lock
                        if let Some(meta) = meta_opt {
                            let fid = file_identity(&fh.local_path, &meta);
                            let mut cache = match self.rename_hash_cache.lock() {
                                Ok(g) => g,
                                Err(p) => p.into_inner(),
                            };
                            cache.retain(|existing, _| existing.inode != fid.inode);
                            if cache.len() >= MAX_RENAME_HASH_CACHE_ENTRIES {
                                cache.clear();
                            }
                            cache.insert(fid, sha256.clone());
                        }
                        drop(write_guard);
                        // Atomically persist audit event AND matching SftpUpload workflow jobs BEFORE SFTP OK!
                        let ev = NewAuditEvent {
                            protocol: "sftp".into(),
                            action: "upload".into(),
                            direction: "inbound".into(),
                            partner_id: Some(self.partner_id.clone()),
                            filename: Some(fh.virtual_path.clone()),
                            bytes: Some(total_len),
                            sha256: Some(sha256.clone()),
                            mic: None,
                            mdn_status: None,
                            status: "ok".into(),
                            detail: serde_json::json!({
                                "local_path": fh.local_path,
                                "written_bytes": fh.written_bytes,
                            }),
                        };
                        let jobs = AuditLedger::matching_sftp_workflow_jobs(
                            &self.config,
                            &self.partner_id,
                            &fh.virtual_path,
                            &fh.local_path,
                        );
                        let l_done = self.ledger.clone();
                        let persist_res = tokio::task::spawn_blocking(move || {
                            l_done.record_and_enqueue_workflows(ev, &jobs)
                        })
                        .await;
                        match persist_res {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => {
                                warn!(partner = %self.partner_id, path = %fh.virtual_path, "SFTP close audit/queue persistence failed: {e}");
                                return Err(StatusCode::Failure);
                            }
                            Err(e) => {
                                warn!(partner = %self.partner_id, path = %fh.virtual_path, "SFTP close audit worker failed: {e}");
                                return Err(StatusCode::Failure);
                            }
                        }
                        self.events.publish(MftEvent::SftpUploaded {
                            partner_id: self.partner_id.clone(),
                            virtual_path: fh.virtual_path.clone(),
                            local_path: fh.local_path.clone(),
                            bytes: total_len,
                            sha256,
                        });
                    }
                    Err(e) => {
                        drop(write_guard);
                        warn!(partner = %self.partner_id, path = %fh.virtual_path, "SFTP close fd SHA-256 failed: {e}");
                        record_audit_async(
                            &self.ledger,
                            NewAuditEvent {
                                protocol: "sftp".into(),
                                action: "upload_hash_failed".into(),
                                direction: "inbound".into(),
                                partner_id: Some(self.partner_id.clone()),
                                filename: Some(fh.virtual_path.clone()),
                                bytes: Some(fh.written_bytes),
                                sha256: None,
                                mic: None,
                                mdn_status: None,
                                status: "failed".into(),
                                detail: serde_json::json!({
                                    "local_path": fh.local_path,
                                    "error": format!("fd hash failed at close time: {e}"),
                                }),
                            },
                        )
                        .await;
                        return Err(StatusCode::Failure);
                    }
                }
            } else {
                drop(fh.file);
                drop(write_guard);
            }
            // Independent check so mixed READ+WRITE/CREATE handles also audit outbound reads!
            if fh.read_bytes > 0 {
                record_audit_async(
                    &self.ledger,
                    NewAuditEvent {
                        protocol: "sftp".into(),
                        action: "download".into(),
                        direction: "outbound".into(),
                        partner_id: Some(self.partner_id.clone()),
                        filename: Some(fh.virtual_path),
                        bytes: Some(fh.read_bytes),
                        sha256: None,
                        mic: None,
                        mdn_status: None,
                        status: "ok".into(),
                        detail: serde_json::json!({"local_path": fh.local_path}),
                    },
                )
                .await;
            }
        }
        Ok(Self::ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let (local, _) = self.resolve_sandbox_path(&path.to_string())?;
        fs::create_dir_all(&local)
            .await
            .map_err(|_| StatusCode::Failure)?;
        Ok(Self::ok_status(id))
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let (local, vpath) = self.resolve_sandbox_path(&filename.to_string())?;
        if local == self.jail_root {
            return Err(StatusCode::PermissionDenied);
        }
        // Hold exclusive RAII guard across remove + cache invalidation (zero TOCTOU!)
        let _guard =
            ActiveWriteGuard::try_acquire_exclusive(&self.active_writes, std::slice::from_ref(&local))
                .ok_or(StatusCode::PermissionDenied)?;
        let target_inode = fs::metadata(&local).await.ok().map(|m| inode_key(&local, &m));
        fs::remove_file(&local)
            .await
            .map_err(|_| StatusCode::NoSuchFile)?;
        self.invalidate_cache_for_inode(target_inode.as_ref());
        drop(_guard);
        record_audit_async(
            &self.ledger,
            NewAuditEvent {
                protocol: "sftp".into(),
                action: "delete".into(),
                direction: "inbound".into(),
                partner_id: Some(self.partner_id.clone()),
                filename: Some(vpath),
                bytes: None,
                sha256: None,
                mic: None,
                mdn_status: None,
                status: "ok".into(),
                detail: serde_json::json!({}),
            },
        )
        .await;
        Ok(Self::ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        let (local, _) = self.resolve_sandbox_path(&path.to_string())?;
        if local == self.jail_root {
            return Err(StatusCode::PermissionDenied);
        }
        let _guard =
            ActiveWriteGuard::try_acquire_exclusive(&self.active_writes, std::slice::from_ref(&local))
                .ok_or(StatusCode::PermissionDenied)?;
        fs::remove_dir(&local).await.map_err(|_| StatusCode::Failure)?;
        Ok(Self::ok_status(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let (old_local, old_vpath) = self.resolve_sandbox_path(&oldpath.to_string())?;
        let (new_local, new_vpath) = self.resolve_sandbox_path(&newpath.to_string())?;
        if old_local == self.jail_root || new_local == self.jail_root {
            return Err(StatusCode::PermissionDenied);
        }
        // Hold exclusive RAII guard covering BOTH old_local and new_local across rename,
        // fd-pinned SHA-256 hashing, and cache update (zero TOCTOU / zero cache poisoning!)
        let rename_guard = ActiveWriteGuard::try_acquire_exclusive(
            &self.active_writes,
            &[old_local.clone(), new_local.clone()],
        )
        .ok_or(StatusCode::PermissionDenied)?;

        fs::rename(&old_local, &new_local)
            .await
            .map_err(|_| StatusCode::Failure)?;

        let (sha256, bytes) = match fs::File::open(&new_local).await {
            Ok(file) => match file.metadata().await {
                Ok(meta) if meta.is_file() => {
                    let fid = file_identity(&new_local, &meta);
                    let cached = {
                        let cache = match self.rename_hash_cache.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        cache.get(&fid).cloned()
                    };
                    if let Some(h) = cached {
                        (Some(h), Some(meta.len()))
                    } else {
                        // Hash directly from the already-opened fd while holding `rename_guard`
                        let std_file = file.into_std().await;
                        match stream_sha256_std_file(std_file).await {
                            Ok((h, b, fd_meta_opt)) => {
                                let final_fid = fd_meta_opt
                                    .as_ref()
                                    .map(|m| file_identity(&new_local, m))
                                    .unwrap_or(fid);
                                let mut cache = match self.rename_hash_cache.lock() {
                                    Ok(g) => g,
                                    Err(p) => p.into_inner(),
                                };
                                cache.retain(|existing, _| existing.inode != final_fid.inode);
                                if cache.len() >= MAX_RENAME_HASH_CACHE_ENTRIES {
                                    cache.clear();
                                }
                                cache.insert(final_fid, h.clone());
                                (Some(h), Some(b))
                            }
                            Err(_) => (None, None),
                        }
                    }
                }
                _ => (None, None),
            },
            Err(_) => (None, None),
        };
        drop(rename_guard);

        let ev = NewAuditEvent {
            protocol: "sftp".into(),
            action: "rename".into(),
            direction: "inbound".into(),
            partner_id: Some(self.partner_id.clone()),
            filename: Some(new_vpath.clone()),
            bytes,
            sha256: sha256.clone(),
            mic: None,
            mdn_status: None,
            status: "ok".into(),
            detail: serde_json::json!({
                "old_path": old_vpath,
                "new_path": new_vpath,
                "local_path": new_local,
            }),
        };
        let jobs = if sha256.is_some() && bytes.is_some() {
            AuditLedger::matching_sftp_workflow_jobs(
                &self.config,
                &self.partner_id,
                &new_vpath,
                &new_local,
            )
        } else {
            Vec::new()
        };
        let l_done = self.ledger.clone();
        let persist_res = tokio::task::spawn_blocking(move || {
            l_done.record_and_enqueue_workflows(ev, &jobs)
        })
        .await;
        match persist_res {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                warn!(partner = %self.partner_id, path = %new_vpath, "SFTP rename audit/queue persistence failed: {e}");
                return Err(StatusCode::Failure);
            }
            Err(e) => {
                warn!(partner = %self.partner_id, path = %new_vpath, "SFTP rename audit worker failed: {e}");
                return Err(StatusCode::Failure);
            }
        }

        // Support standard upload-as-.part-then-rename MFT pattern by emitting SftpUploaded
        if let (Some(h), Some(b)) = (sha256, bytes) {
            self.events.publish(MftEvent::SftpUploaded {
                partner_id: self.partner_id.clone(),
                virtual_path: new_vpath,
                local_path: new_local,
                bytes: b,
                sha256: h,
            });
        }
        Ok(Self::ok_status(id))
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let (local, _) = self.resolve_sandbox_path(&path.to_string())?;
        // Per SFTP v3 §6.9, never silently reply OK when size truncation/extension is requested
        // without changing file length (would leave stale trailing bytes on disk).
        if attrs.size.is_some() {
            return Err(StatusCode::OpUnsupported);
        }
        fs::symlink_metadata(&local)
            .await
            .map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Self::ok_status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        if !self.files.contains_key(&key) && !self.dirs.contains_key(&key) {
            return Err(StatusCode::Failure);
        }
        if attrs.size.is_some() {
            return Err(StatusCode::OpUnsupported);
        }
        Ok(Self::ok_status(id))
    }
}

pub fn load_or_generate_host_key(path: &Path) -> Result<PrivateKey> {
    if path.exists() {
        let pem = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read SSH host key {:?}", path))?;
        return PrivateKey::from_openssh(&pem)
            .map_err(|e| anyhow!("invalid OpenSSH host key {:?}: {e}", path));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .map_err(|e| anyhow!("SSH host keygen failed: {e}"))?;
    let pem = key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .map_err(|e| anyhow!("SSH host key encode failed: {e}"))?;
    config::write_secret_file(path, pem.as_bytes())?;
    Ok(key)
}

pub async fn start_sftp_server(
    config: Arc<OpenMftConfig>,
    ledger: AuditLedger,
    events: EventBus,
) -> Result<SftpServerHandle> {
    let host_key = load_or_generate_host_key(&config.sftp.host_key_path)?;
    fs::create_dir_all(&config.sftp.root_dir).await?;

    let ssh_cfg = Arc::new(russh::server::Config {
        inactivity_timeout: Some(Duration::from_secs(60)),
        auth_rejection_time: Duration::from_millis(250),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        ..Default::default()
    });

    let listener = TcpListener::bind(&config.sftp.listen_addr)
        .await
        .with_context(|| format!("failed to bind SFTP on {}", config.sftp.listen_addr))?;
    let local_addr = listener.local_addr()?;
    info!(%local_addr, max_connections = config.sftp.max_connections, "OpenMFT SFTP server listening");

    let max_conns = config.sftp.max_connections.max(1);
    let auth_limiter = IpRateLimiter::new(
        config.sftp.auth_rate_limit_per_min,
        config.sftp.auth_rate_limit_burst,
    );
    let server_state = SftpServerState {
        config,
        ledger,
        events,
        auth_limiter,
        argon2_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SFTP_ARGON2)),
        global_open_handles: Arc::new(AtomicUsize::new(0)),
        active_writes: Arc::new(std::sync::Mutex::new(ActiveWriteRegistry::default())),
        rename_hash_cache: Arc::new(std::sync::Mutex::new(HashMap::new())),
    };

    // Gate TCP accept() behind per-IP cap + global Semaphore BEFORE SSH KEX/handshake
    // so excess sockets cost zero CPU and one IP cannot starve all slots
    let task = tokio::spawn(async move {
        let conn_sem = Arc::new(Semaphore::new(max_conns));
        let per_ip_conns = IpConnectionTracker::new(max_conns.min(MAX_CONCURRENT_SFTP_PER_IP));
        loop {
            let (tcp_stream, peer_addr) = match listener.accept().await {
                Ok(pair) => pair,
                Err(e) => {
                    warn!("SFTP TCP accept error: {e}");
                    // Brief backoff defeats 100% CPU spin loops on transient EMFILE/ENFILE errors
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Some(ip_guard) = per_ip_conns.try_acquire(peer_addr.ip()) else {
                warn!(%peer_addr, "SFTP connection dropped at accept(): per-IP concurrency cap reached");
                drop(tcp_stream);
                continue;
            };
            let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                warn!(%peer_addr, max = max_conns, "SFTP connection dropped at accept(): max_connections reached");
                drop(ip_guard);
                drop(tcp_stream);
                continue;
            };
            let cfg_clone = ssh_cfg.clone();
            let auth_done = Arc::new(AtomicBool::new(false));
            let auth_notify = Arc::new(Notify::new());
            let handler = SshSessionHandler::new(
                server_state.clone(),
                Some(peer_addr),
                auth_done.clone(),
                auth_notify.clone(),
            );
            tokio::spawn(async move {
                let _ip_guard = ip_guard;
                let _permit = permit;
                let grace_deadline = tokio::time::Instant::now() + SFTP_AUTH_GRACE_TIMEOUT;

                // 1. Exchange SSH banner bounded by the pre-auth login grace deadline.
                //    `run_stream` returns a `RunningSession` Future that MUST be awaited for the
                //    lifetime of the SSH connection so `_ip_guard`, `_permit`, and `auth_grace` stay active!
                let running_session = match tokio::time::timeout_at(
                    grace_deadline,
                    russh::server::run_stream(cfg_clone, tcp_stream, handler),
                )
                .await
                {
                    Ok(Ok(rs)) => rs,
                    Ok(Err(e)) => {
                        warn!(%peer_addr, "SFTP SSH handshake failed: {e}");
                        return;
                    }
                    Err(_) => {
                        warn!(%peer_addr, "SFTP connection closed: banner exchange exceeded login grace timeout");
                        return;
                    }
                };

                let session_handle = running_session.handle();
                tokio::pin!(running_session);

                // 2. Await the running SSH session while enforcing the remaining pre-auth grace deadline.
                //    Once authenticated (`auth_done` + `auth_notify`), the grace timer disarms permanently.
                let auth_grace = async {
                    let notified = auth_notify.notified();
                    if auth_done.load(Ordering::Acquire) {
                        std::future::pending::<()>().await;
                    }
                    tokio::select! {
                        _ = notified => {
                            std::future::pending::<()>().await;
                        }
                        _ = tokio::time::sleep_until(grace_deadline) => {}
                    }
                };
                tokio::select! {
                    res = &mut running_session => {
                        if let Err(e) = res {
                            warn!(%peer_addr, "SFTP SSH session ended: {e}");
                        }
                    }
                    _ = auth_grace => {
                        warn!(%peer_addr, "SFTP connection closed: pre-auth login grace timeout exceeded");
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            session_handle.disconnect(
                                russh::Disconnect::ByApplication,
                                "login grace timeout exceeded".into(),
                                String::new(),
                            ),
                        )
                        .await;
                        let _ = tokio::time::timeout(Duration::from_secs(3), &mut running_session).await;
                    }
                }
            });
        }
    });

    Ok(SftpServerHandle { local_addr, task })
}

/// Compute SHA-256 and byte length directly from an already-open OS file descriptor
/// on a blocking worker thread (immune to path TOCTOU, renames, or file swaps).
async fn stream_sha256_std_file(
    mut file: std::fs::File,
) -> Result<(String, u64, Option<std::fs::Metadata>)> {
    tokio::task::spawn_blocking(move || -> Result<(String, u64, Option<std::fs::Metadata>)> {
        use std::io::{Read, Seek, SeekFrom};
        file.seek(SeekFrom::Start(0))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total += n as u64;
        }
        let meta = file.metadata().ok();
        Ok((hex::encode(hasher.finalize()), total, meta))
    })
    .await
    .context("SFTP fd SHA-256 worker task failed")?
}

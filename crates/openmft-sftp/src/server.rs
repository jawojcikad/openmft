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
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::fs::{self, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};
use tracing::{info, warn};

const MAX_OPEN_HANDLES_PER_SSH_SESSION: usize = 64;
const MAX_CHANNELS_PER_SSH_SESSION: usize = 8;
const MAX_SFTP_SUBSYSTEMS_PER_SSH_SESSION: usize = 4;
/// Maximum allowed file offset (10 GiB) to prevent sparse-file disk exhaustion bombs.
const MAX_SFTP_FILE_OFFSET: u64 = 10 * 1024 * 1024 * 1024;
/// Maximum allowed sparse gap past current EOF (1 MiB) — allows pipelined out-of-order
/// SFTP writes while defeating 10^10x sparse-file CPU amplification bombs.
const MAX_SFTP_SPARSE_GAP: u64 = 1024 * 1024;
const MAX_CONCURRENT_SFTP_PER_IP: usize = 32;
const MAX_RENAME_HASH_CACHE_ENTRIES: usize = 256;
const READDIR_PAGE_SIZE: usize = 100;

/// Offload SQLite `fsync` audit writes onto `spawn_blocking` so async Tokio I/O workers never stall.
async fn record_audit_async(ledger: &AuditLedger, ev: NewAuditEvent) {
    let l = ledger.clone();
    let _ = tokio::task::spawn_blocking(move || l.record(ev)).await;
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    path: PathBuf,
    size: u64,
    mtime: Option<SystemTime>,
}

fn file_identity(path: &Path, meta: &std::fs::Metadata) -> FileIdentity {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime: meta.modified().ok(),
        }
    }
    #[cfg(not(unix))]
    {
        FileIdentity {
            path: path.to_path_buf(),
            size: meta.len(),
            mtime: meta.modified().ok(),
        }
    }
}

pub struct SftpServerHandle {
    pub local_addr: SocketAddr,
    pub task: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
struct SftpServerState {
    config: Arc<OpenMftConfig>,
    ledger: AuditLedger,
    events: EventBus,
    auth_limiter: IpRateLimiter,
}

struct SshSessionHandler {
    state: SftpServerState,
    peer_addr: Option<SocketAddr>,
    authenticated_partner: Option<openmft_core::PartnerConfig>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    active_subsystems: Arc<AtomicUsize>,
    session_open_handles: Arc<AtomicUsize>,
}

impl SshSessionHandler {
    fn new(state: SftpServerState, peer_addr: Option<SocketAddr>) -> Self {
        Self {
            state,
            peer_addr,
            authenticated_partner: None,
            channels: Arc::new(Mutex::new(HashMap::new())),
            active_subsystems: Arc::new(AtomicUsize::new(0)),
            session_open_handles: Arc::new(AtomicUsize::new(0)),
        }
    }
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
            let pw_owned = password.to_string();
            // Offload CPU-intensive Argon2id verification off the Tokio I/O worker threads
            let verified = tokio::task::spawn_blocking(move || config::verify_password(&pw_owned, &hash))
                .await
                .unwrap_or(false);
            if verified {
                self.authenticated_partner = Some(partner.clone());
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
            self.state.ledger.clone(),
            self.state.events.clone(),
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

struct OpenFileHandle {
    file: fs::File,
    local_path: PathBuf,
    virtual_path: String,
    writable: bool,
    append_mode: bool,
    written: bool,
    initial_len: u64,
    current_len: u64,
    read_bytes: u64,
    written_bytes: u64,
}

struct OpenDirHandle {
    entries: Vec<File>,
    cursor: usize,
}

struct ChrootedSftpSession {
    partner_id: String,
    jail_root: PathBuf,
    ledger: AuditLedger,
    events: EventBus,
    next_handle: u64,
    files: HashMap<String, OpenFileHandle>,
    dirs: HashMap<String, OpenDirHandle>,
    rename_hash_cache: HashMap<FileIdentity, String>,
    session_open_handles: Arc<AtomicUsize>,
    active_subsystems: Arc<AtomicUsize>,
}

impl Drop for ChrootedSftpSession {
    fn drop(&mut self) {
        let remaining_handles = self.files.len() + self.dirs.len();
        if remaining_handles > 0 {
            self.session_open_handles
                .fetch_sub(remaining_handles, Ordering::AcqRel);
        }
        self.active_subsystems.fetch_sub(1, Ordering::AcqRel);

        // Ensure any upload OR download abandoned without SSH_FXP_CLOSE is audited!
        for fh in self.files.values() {
            if fh.written {
                let _ = self.ledger.record(NewAuditEvent {
                    protocol: "sftp".into(),
                    action: "upload_aborted".into(),
                    direction: "inbound".into(),
                    partner_id: Some(self.partner_id.clone()),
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
            }
            if fh.read_bytes > 0 {
                let _ = self.ledger.record(NewAuditEvent {
                    protocol: "sftp".into(),
                    action: "download".into(),
                    direction: "outbound".into(),
                    partner_id: Some(self.partner_id.clone()),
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
    }
}

impl ChrootedSftpSession {
    fn new(
        partner_id: String,
        jail_root: PathBuf,
        ledger: AuditLedger,
        events: EventBus,
        session_open_handles: Arc<AtomicUsize>,
        active_subsystems: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            partner_id,
            jail_root,
            ledger,
            events,
            next_handle: 1,
            files: HashMap::new(),
            dirs: HashMap::new(),
            rename_hash_cache: HashMap::new(),
            session_open_handles,
            active_subsystems,
        }
    }

    fn try_reserve_handle(&self) -> Result<(), StatusCode> {
        let prev = self.session_open_handles.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_OPEN_HANDLES_PER_SSH_SESSION {
            self.session_open_handles.fetch_sub(1, Ordering::AcqRel);
            return Err(StatusCode::Failure);
        }
        Ok(())
    }

    fn release_handle(&self) {
        self.session_open_handles.fetch_sub(1, Ordering::AcqRel);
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
        let mut rd = fs::read_dir(&local).await.map_err(|_| StatusCode::NoSuchFile)?;
        self.try_reserve_handle()?;
        let mut entries = Vec::new();
        while let Ok(Some(entry)) = rd.next_entry().await {
            if let Ok(meta) = entry.metadata().await {
                let name = entry.file_name().to_string_lossy().to_string();
                entries.push(File::new(name, metadata_to_attrs(&meta)));
            }
        }
        let handle = self.alloc_handle("dir");
        self.dirs.insert(
            handle.clone(),
            OpenDirHandle {
                entries,
                cursor: 0,
            },
        );
        Ok(Handle {
            id,
            handle: handle.into(),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        let dir = self.dirs.get_mut(&key).ok_or(StatusCode::Failure)?;
        if dir.cursor >= dir.entries.len() {
            return Err(StatusCode::Eof);
        }
        let end = (dir.cursor + READDIR_PAGE_SIZE).min(dir.entries.len());
        let page = dir.entries[dir.cursor..end].to_vec();
        dir.cursor = end;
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

        let mut opts = OpenOptions::new();
        if pflags.contains(OpenFlags::READ) {
            opts.read(true);
        }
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
        if !pflags.contains(OpenFlags::READ) && !wants_write {
            opts.read(true);
        }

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
        let initial_len = if wants_truncate {
            0
        } else {
            file.metadata().await.map(|m| m.len()).unwrap_or(0)
        };
        let handle = self.alloc_handle("file");
        self.files.insert(
            handle.clone(),
            OpenFileHandle {
                file,
                local_path: local,
                virtual_path: vpath,
                writable: wants_write,
                append_mode,
                // Mark written=true on CREATE or TRUNCATE so even 0-byte creates/truncations are audited on close!
                written: wants_truncate || wants_create,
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
        Ok(Self::ok_status(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        if self.dirs.remove(&key).is_some() {
            self.release_handle();
        }
        if let Some(mut fh) = self.files.remove(&key) {
            self.release_handle();
            let _ = fh.file.flush().await;
            drop(fh.file);
            if fh.written {
                // Reject handles that left unfilled sparse holes (closes multi-open staircase bombs)
                let max_expected_len = fh.initial_len.saturating_add(fh.written_bytes);
                if let Ok(meta) = fs::metadata(&fh.local_path).await
                    && meta.len() > max_expected_len
                {
                    if let Ok(f) = OpenOptions::new().write(true).open(&fh.local_path).await {
                        let _ = f.set_len(fh.initial_len).await;
                    }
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
                match stream_sha256_file(&fh.local_path).await {
                    Ok((sha256, total_len)) => {
                        // Prime rename SHA-256 cache so `.part -> .edi` renames cost 0 extra disk I/O
                        if let Ok(meta) = fs::metadata(&fh.local_path).await {
                            if self.rename_hash_cache.len() >= MAX_RENAME_HASH_CACHE_ENTRIES {
                                self.rename_hash_cache.clear();
                            }
                            self.rename_hash_cache
                                .insert(file_identity(&fh.local_path, &meta), sha256.clone());
                        }
                        record_audit_async(
                            &self.ledger,
                            NewAuditEvent {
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
                            },
                        )
                        .await;
                        self.events.publish(MftEvent::SftpUploaded {
                            partner_id: self.partner_id.clone(),
                            virtual_path: fh.virtual_path.clone(),
                            local_path: fh.local_path.clone(),
                            bytes: total_len,
                            sha256,
                        });
                    }
                    Err(e) => {
                        // Still record audit event if file was unlinked/renamed before SSH_FXP_CLOSE
                        record_audit_async(
                            &self.ledger,
                            NewAuditEvent {
                                protocol: "sftp".into(),
                                action: "upload_closed_missing".into(),
                                direction: "inbound".into(),
                                partner_id: Some(self.partner_id.clone()),
                                filename: Some(fh.virtual_path.clone()),
                                bytes: Some(fh.written_bytes),
                                sha256: None,
                                mic: None,
                                mdn_status: None,
                                status: "ok".into(),
                                detail: serde_json::json!({
                                    "local_path": fh.local_path,
                                    "note": format!("file unavailable at close time: {e}"),
                                }),
                            },
                        )
                        .await;
                    }
                }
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
        fs::remove_file(&local)
            .await
            .map_err(|_| StatusCode::NoSuchFile)?;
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
        fs::rename(&old_local, &new_local)
            .await
            .map_err(|_| StatusCode::Failure)?;

        let (sha256, bytes) = match fs::metadata(&new_local).await {
            Ok(meta) if meta.is_file() => {
                let fid = file_identity(&new_local, &meta);
                if let Some(cached) = self.rename_hash_cache.get(&fid) {
                    (Some(cached.clone()), Some(meta.len()))
                } else {
                    match stream_sha256_file(&new_local).await {
                        Ok((h, b)) => {
                            if self.rename_hash_cache.len() >= MAX_RENAME_HASH_CACHE_ENTRIES {
                                self.rename_hash_cache.clear();
                            }
                            self.rename_hash_cache.insert(fid, h.clone());
                            (Some(h), Some(b))
                        }
                        Err(_) => (None, None),
                    }
                }
            }
            _ => (None, None),
        };

        record_audit_async(
            &self.ledger,
            NewAuditEvent {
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
            },
        )
        .await;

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
        _path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Ok(Self::ok_status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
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
            let handler = SshSessionHandler::new(server_state.clone(), Some(peer_addr));
            tokio::spawn(async move {
                let _ip_guard = ip_guard;
                let _permit = permit;
                if let Err(e) = russh::server::run_stream(cfg_clone, tcp_stream, handler).await {
                    warn!(%peer_addr, "SFTP SSH session ended: {e}");
                }
            });
        }
    });

    Ok(SftpServerHandle { local_addr, task })
}

/// Compute SHA-256 and byte length of a file in O(1) memory on a blocking worker thread
/// so large file hashing never stalls Tokio async I/O workers.
async fn stream_sha256_file(path: &Path) -> Result<(String, u64)> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(String, u64)> {
        use std::io::Read;
        let mut file = std::fs::File::open(&owned)?;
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
        Ok((hex::encode(hasher.finalize()), total))
    })
    .await
    .context("SFTP SHA-256 worker task failed")?
}

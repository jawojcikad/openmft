use anyhow::{Context, Result, anyhow};
use openmft_core::{
    AuditLedger, EventBus, IpRateLimiter, MftEvent, NewAuditEvent, OpenMftConfig, config,
};
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session, VerifiedPublicKey};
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
use std::time::{Duration, UNIX_EPOCH};
use tokio::fs::{self, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tracing::{info, warn};

const MAX_OPEN_HANDLES_PER_SESSION: usize = 64;
/// Maximum allowed file offset (10 GiB) to prevent sparse-file disk exhaustion bombs.
const MAX_SFTP_FILE_OFFSET: u64 = 10 * 1024 * 1024 * 1024;

pub struct SftpServerHandle {
    pub local_addr: SocketAddr,
    pub task: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
struct SftpServerState {
    config: Arc<OpenMftConfig>,
    ledger: AuditLedger,
    events: EventBus,
    active_connections: Arc<AtomicUsize>,
    auth_limiter: IpRateLimiter,
}

impl russh::server::Server for SftpServerState {
    type Handler = SshSessionHandler;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        let prev = self.active_connections.fetch_add(1, Ordering::AcqRel);
        let over_limit = prev >= self.config.sftp.max_connections;
        if over_limit {
            warn!(
                ?peer_addr,
                max = self.config.sftp.max_connections,
                "SFTP connection rejected: max_connections reached"
            );
        }
        SshSessionHandler {
            state: self.clone(),
            peer_addr,
            over_limit,
            authenticated_partner: None,
            channels: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

struct SshSessionHandler {
    state: SftpServerState,
    peer_addr: Option<SocketAddr>,
    over_limit: bool,
    authenticated_partner: Option<openmft_core::PartnerConfig>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl Drop for SshSessionHandler {
    fn drop(&mut self) {
        self.state.active_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

impl russh::server::Handler for SshSessionHandler {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self.over_limit {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }
        let peer = self.peer_addr.map(|a| a.to_string()).unwrap_or_default();
        if let Some(addr) = self.peer_addr {
            let rl = self.state.auth_limiter.check(addr.ip());
            if !rl.allowed {
                let _ = self.state.ledger.record(NewAuditEvent {
                    protocol: "sftp".into(),
                    action: "auth_rate_limited".into(),
                    direction: "inbound".into(),
                    partner_id: None,
                    filename: None,
                    bytes: None,
                    sha256: None,
                    mic: None,
                    mdn_status: None,
                    status: "rejected".into(),
                    detail: serde_json::json!({"method": "password", "user": user, "peer": peer, "retry_after_secs": rl.retry_after_secs}),
                });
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
                let _ = self.state.ledger.record(NewAuditEvent {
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
                });
                return Ok(Auth::Accept);
            }
        }

        let _ = self.state.ledger.record(NewAuditEvent {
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
        });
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
        if self.over_limit {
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
        if self.over_limit {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }
        let peer = self.peer_addr.map(|a| a.to_string()).unwrap_or_default();
        if let Some(addr) = self.peer_addr {
            let rl = self.state.auth_limiter.check(addr.ip());
            if !rl.allowed {
                let _ = self.state.ledger.record(NewAuditEvent {
                    protocol: "sftp".into(),
                    action: "auth_rate_limited".into(),
                    direction: "inbound".into(),
                    partner_id: None,
                    filename: None,
                    bytes: None,
                    sha256: None,
                    mic: None,
                    mdn_status: None,
                    status: "rejected".into(),
                    detail: serde_json::json!({"method": "publickey", "user": user, "peer": peer, "retry_after_secs": rl.retry_after_secs}),
                });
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
                let _ = self.state.ledger.record(NewAuditEvent {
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
                });
                return Ok(Auth::Accept);
            }
        }

        let _ = self.state.ledger.record(NewAuditEvent {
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
        });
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
        self.channels.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.close(channel)?;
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
        let Some(channel) = self.channels.lock().await.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };

        let home_sub = partner
            .sftp_home_subdir
            .clone()
            .unwrap_or_else(|| partner.id.clone());
        let jail_root = self.state.config.sftp.root_dir.join(home_sub);
        fs::create_dir_all(&jail_root).await?;
        let jail_root = fs::canonicalize(&jail_root).await.unwrap_or(jail_root);

        let sftp_handler = ChrootedSftpSession::new(
            partner.id,
            jail_root,
            self.state.ledger.clone(),
            self.state.events.clone(),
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
    written: bool,
    read_bytes: u64,
    written_bytes: u64,
}

struct OpenDirHandle {
    entries: Vec<File>,
    sent: bool,
}

struct ChrootedSftpSession {
    partner_id: String,
    jail_root: PathBuf,
    ledger: AuditLedger,
    events: EventBus,
    next_handle: u64,
    files: HashMap<String, OpenFileHandle>,
    dirs: HashMap<String, OpenDirHandle>,
}

impl Drop for ChrootedSftpSession {
    fn drop(&mut self) {
        // Ensure any upload abandoned mid-transfer without SSH_FXP_CLOSE is audited!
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
        }
    }
}

impl ChrootedSftpSession {
    fn new(partner_id: String, jail_root: PathBuf, ledger: AuditLedger, events: EventBus) -> Self {
        Self {
            partner_id,
            jail_root,
            ledger,
            events,
            next_handle: 1,
            files: HashMap::new(),
            dirs: HashMap::new(),
        }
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
        if self.files.len() + self.dirs.len() >= MAX_OPEN_HANDLES_PER_SESSION {
            return Err(StatusCode::Failure);
        }
        let (local, _) = self.resolve_sandbox_path(&path.to_string())?;
        let mut rd = fs::read_dir(&local).await.map_err(|_| StatusCode::NoSuchFile)?;
        let mut entries = Vec::new();
        while let Ok(Some(entry)) = rd.next_entry().await {
            if let Ok(meta) = entry.metadata().await {
                let name = entry.file_name().to_string_lossy().to_string();
                entries.push(File::new(name, metadata_to_attrs(&meta)));
            }
        }
        let handle = self.alloc_handle("dir");
        self.dirs
            .insert(handle.clone(), OpenDirHandle { entries, sent: false });
        Ok(Handle {
            id,
            handle: handle.into(),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        let dir = self.dirs.get_mut(&key).ok_or(StatusCode::Failure)?;
        if dir.sent {
            return Err(StatusCode::Eof);
        }
        dir.sent = true;
        Ok(Name {
            id,
            files: dir.entries.clone(),
        })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        if self.files.len() + self.dirs.len() >= MAX_OPEN_HANDLES_PER_SESSION {
            return Err(StatusCode::Failure);
        }
        let (local, vpath) = self.resolve_sandbox_path(&filename.to_string())?;
        let wants_create = pflags.contains(OpenFlags::CREATE);
        let wants_write = pflags.contains(OpenFlags::WRITE)
            || pflags.contains(OpenFlags::APPEND)
            || pflags.contains(OpenFlags::TRUNCATE)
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
        if pflags.contains(OpenFlags::WRITE) {
            opts.write(true);
        }
        if wants_create {
            opts.create(true);
        }
        if pflags.contains(OpenFlags::TRUNCATE) {
            opts.truncate(true);
        }
        if pflags.contains(OpenFlags::APPEND) {
            opts.append(true);
        }
        if !pflags.contains(OpenFlags::READ) && !wants_write {
            opts.read(true);
        }

        let file = opts.open(&local).await.map_err(|_| StatusCode::NoSuchFile)?;
        let handle = self.alloc_handle("file");
        self.files.insert(
            handle.clone(),
            OpenFileHandle {
                file,
                local_path: local,
                virtual_path: vpath,
                writable: wants_write,
                written: false,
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
        if offset.saturating_add(data.len() as u64) > MAX_SFTP_FILE_OFFSET {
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
        fh.written = true;
        fh.written_bytes += data.len() as u64;
        Ok(Self::ok_status(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).to_string();
        self.dirs.remove(&key);
        if let Some(mut fh) = self.files.remove(&key) {
            let _ = fh.file.flush().await;
            drop(fh.file);
            if fh.written {
                if let Ok((sha256, total_len)) = stream_sha256_file(&fh.local_path).await {
                    let _ = self.ledger.record(NewAuditEvent {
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
                    });
                    self.events.publish(MftEvent::SftpUploaded {
                        partner_id: self.partner_id.clone(),
                        virtual_path: fh.virtual_path,
                        local_path: fh.local_path,
                        bytes: total_len,
                        sha256,
                    });
                }
            } else if fh.read_bytes > 0 {
                let _ = self.ledger.record(NewAuditEvent {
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
                });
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
        let _ = self.ledger.record(NewAuditEvent {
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
        });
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
        let (old_local, _) = self.resolve_sandbox_path(&oldpath.to_string())?;
        let (new_local, _) = self.resolve_sandbox_path(&newpath.to_string())?;
        if old_local == self.jail_root || new_local == self.jail_root {
            return Err(StatusCode::PermissionDenied);
        }
        fs::rename(&old_local, &new_local)
            .await
            .map_err(|_| StatusCode::Failure)?;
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
    std::fs::write(path, pem.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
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
        auth_rejection_time: Duration::from_millis(250),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        ..Default::default()
    });

    let listener = TcpListener::bind(&config.sftp.listen_addr)
        .await
        .with_context(|| format!("failed to bind SFTP on {}", config.sftp.listen_addr))?;
    let local_addr = listener.local_addr()?;
    info!(%local_addr, "OpenMFT SFTP server listening");

    let auth_limiter = IpRateLimiter::new(
        config.sftp.auth_rate_limit_per_min,
        config.sftp.auth_rate_limit_burst,
    );
    let mut server = SftpServerState {
        config,
        ledger,
        events,
        active_connections: Arc::new(AtomicUsize::new(0)),
        auth_limiter,
    };

    let task = tokio::spawn(async move {
        if let Err(e) = server.run_on_socket(ssh_cfg, &listener).await {
            warn!("SFTP server stopped: {e}");
        }
    });

    Ok(SftpServerHandle { local_addr, task })
}

/// Compute SHA-256 and byte length of a file in O(1) memory using 64 KiB streaming reads.
async fn stream_sha256_file(path: &Path) -> Result<(String, u64)> {
    let mut file = fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

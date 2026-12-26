use anyhow::{Context, Result, anyhow};
use russh::client;
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::warn;

#[derive(Debug, Clone)]
pub struct SftpPushTarget {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub private_key_path: Option<PathBuf>,
    /// Optional pinned SSH host key fingerprint (e.g. "SHA256:...") to prevent MITM.
    pub host_key_fingerprint: Option<String>,
}

struct OpenMftSshClient {
    expected_fingerprint: Option<String>,
    host: String,
}

impl client::Handler for OpenMftSshClient {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let actual_fp = server_public_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        if let Some(expected) = &self.expected_fingerprint {
            if actual_fp == *expected {
                return Ok(true);
            }
            warn!(
                host = %self.host,
                expected = %expected,
                actual = %actual_fp,
                "SSH host key fingerprint mismatch — rejecting possible MITM"
            );
            return Ok(false);
        }
        warn!(
            host = %self.host,
            fingerprint = %actual_fp,
            "SFTP client connecting without pinned host_key_fingerprint (configure host_key_fingerprint in production)"
        );
        Ok(true)
    }
}

async fn connect_sftp(target: &SftpPushTarget) -> Result<SftpSession> {
    let config = Arc::new(client::Config::default());
    let handler = OpenMftSshClient {
        expected_fingerprint: target.host_key_fingerprint.clone(),
        host: format!("{}:{}", target.host, target.port),
    };
    let mut session = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        client::connect(config, (target.host.as_str(), target.port), handler),
    )
    .await
    .map_err(|_| anyhow!("SSH connect to {}:{} timed out after 30s", target.host, target.port))?
    .with_context(|| format!("SSH connect to {}:{} failed", target.host, target.port))?;

    let authed = if let Some(key_path) = &target.private_key_path {
        let pem = std::fs::read_to_string(key_path)
            .with_context(|| format!("read SSH private key {:?}", key_path))?;
        let key = PrivateKey::from_openssh(&pem)
            .map_err(|e| anyhow!("parse SSH private key: {e}"))?;
        let hash_alg = session.best_supported_rsa_hash().await?.flatten();
        session
            .authenticate_publickey(
                &target.username,
                PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
            )
            .await?
            .success()
    } else if let Some(password) = &target.password {
        session
            .authenticate_password(&target.username, password)
            .await?
            .success()
    } else {
        return Err(anyhow!("SFTP client requires either password or private_key_path"));
    };

    if !authed {
        return Err(anyhow!("SFTP authentication failed for user '{}'", target.username));
    }

    let channel = session.channel_open_session().await?;
    channel.request_subsystem(true, "sftp").await?;
    let sftp = SftpSession::new(channel.into_stream()).await?;
    Ok(sftp)
}

pub async fn sftp_upload_bytes(
    target: &SftpPushTarget,
    remote_path: &str,
    payload: &[u8],
) -> Result<()> {
    let sftp = connect_sftp(target).await?;
    let mut file = sftp
        .open_with_flags(
            remote_path,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await
        .with_context(|| format!("SFTP open remote path '{remote_path}'"))?;
    file.write_all(payload).await?;
    file.flush().await?;
    file.shutdown().await?;
    Ok(())
}

pub async fn sftp_download_bytes(target: &SftpPushTarget, remote_path: &str) -> Result<Vec<u8>> {
    let sftp = connect_sftp(target).await?;
    let mut file = sftp
        .open_with_flags(remote_path, OpenFlags::READ)
        .await
        .with_context(|| format!("SFTP open remote path '{remote_path}' for read"))?;
    let mut out = Vec::new();
    file.read_to_end(&mut out).await?;
    Ok(out)
}

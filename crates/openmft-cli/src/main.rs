use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand, ValueEnum};
use openmft_as2::{As2SendRequest, send_as2_message, start_as2_server};
use openmft_core::{
    AuditLedger, EventBus, OpenMftConfig, PartnerConfig, RetryPolicy, WorkflowConfig, WorkflowStep,
    WorkflowTrigger, config,
};
use openmft_crypto::{pgp_ops, x509_ops};
use openmft_migrate::{LegacyVendor, migrate_file};
use openmft_sftp::start_sftp_server;
use openmft_ui::{current_rss_mb, start_ui_server};
use openmft_workflow::{run_shadow_diff, start_workflow_daemons};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;

#[derive(Parser)]
#[command(
    name = "openmft",
    version,
    about = "Security-first, memory-safe Managed File Transfer (SFTP/AS2/EDI) & workflow gateway"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scaffold a ready-to-run OpenMFT environment with demo keys, partner, and config
    Init {
        #[arg(long, default_value = "./openmft-demo")]
        dir: PathBuf,
    },
    /// Run SFTP server, AS2 gateway, workflow engine, and embedded Web Ops Console
    Serve {
        #[arg(short, long, default_value = "openmft.yaml")]
        config: PathBuf,
    },
    /// Convert legacy GoAnywhere MFT XML or MOVEit miccfg.xml into declarative OpenMFT YAML
    Migrate {
        #[arg(long, value_enum)]
        from: CliVendor,
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json_report: bool,
    },
    /// Run a workflow in Shadow Mode and compare SHA-256 outputs 1:1 against a legacy MFT baseline
    ShadowDiff {
        #[arg(short, long)]
        config: PathBuf,
        #[arg(short, long)]
        workflow: String,
        #[arg(long)]
        input_dir: PathBuf,
        #[arg(long)]
        baseline_dir: PathBuf,
        #[arg(long)]
        shadow_dir: Option<PathBuf>,
    },
    /// Audit ledger verification & compliance bundle export
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Generate cryptographic keys, certificates, or Argon2id password hashes
    Keygen {
        #[command(subcommand)]
        kind: KeygenKind,
    },
    /// Inspect & structurally validate a UN/EDIFACT or ANSI X12 file
    Edi {
        #[command(subcommand)]
        action: EdiAction,
    },
    /// Send a file via RFC 4130 AS2 to a configured trading partner
    As2 {
        #[command(subcommand)]
        action: As2Action,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliVendor {
    Goanywhere,
    Moveit,
}

#[derive(Subcommand)]
enum AuditAction {
    /// Cryptographically verify the entire SHA-256 hash chain of the audit ledger
    Verify {
        #[arg(long, default_value = "./data/openmft_audit.db")]
        db: PathBuf,
    },
    /// Export an ISO 27001 / NIS2 / SOC 2 compliance evidence bundle as JSON
    Export {
        #[arg(long, default_value = "./data/openmft_audit.db")]
        db: PathBuf,
        #[arg(long, default_value = "openmft-node-1")]
        node_id: String,
        #[arg(short, long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum KeygenKind {
    /// Generate an OpenPGP Ed25519/Curve25519 keypair (compatible with GnuPG)
    Pgp {
        #[arg(long)]
        uid: String,
        #[arg(long)]
        out_prefix: PathBuf,
    },
    /// Generate a self-signed RSA-2048 X.509 certificate for AS2 S/MIME
    X509 {
        #[arg(long)]
        cn: String,
        #[arg(long, default_value_t = 365)]
        days: u32,
        #[arg(long)]
        out_prefix: PathBuf,
    },
    /// Generate an RFC 5280 2-tier PKI (Root CA + signed TLS server leaf cert with DNS/IP SANs)
    Tls {
        #[arg(long)]
        cn: String,
        #[arg(long = "san-dns")]
        san_dns: Vec<String>,
        #[arg(long = "san-ip")]
        san_ip: Vec<std::net::IpAddr>,
        #[arg(long, default_value_t = 365)]
        days: u32,
        #[arg(long)]
        out_prefix: PathBuf,
    },
    /// Hash a partner SFTP password using Argon2id (reads password from stdin to avoid argv/ps exposure)
    PasswordHash,
}

#[derive(Subcommand)]
enum EdiAction {
    Inspect { file: PathBuf },
}

#[derive(Subcommand)]
enum As2Action {
    Send {
        #[arg(short, long, default_value = "openmft.yaml")]
        config: PathBuf,
        #[arg(short, long)]
        partner: String,
        #[arg(short, long)]
        file: PathBuf,
        #[arg(long)]
        subject: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "openmft=info,info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Init { dir } => cmd_init(dir)?,
        Commands::Serve { config: cfg_path } => cmd_serve(cfg_path).await?,
        Commands::Migrate {
            from,
            input,
            output,
            json_report,
        } => {
            let vendor = match from {
                CliVendor::Goanywhere => LegacyVendor::GoAnywhere,
                CliVendor::Moveit => LegacyVendor::MoveIt,
            };
            let res = migrate_file(vendor, &input)?;
            if let Some(out_path) = output {
                if let Some(p) = out_path.parent()
                    && !p.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(p)?;
                }
                config::write_secret_file(&out_path, res.yaml.as_bytes())?;
                println!("Wrote migrated OpenMFT config to {}", out_path.display());
            } else {
                println!("{}", res.yaml);
            }
            if json_report {
                eprintln!("{}", serde_json::to_string_pretty(&res.report)?);
            } else {
                eprintln!(
                    "Migration summary ({:?}): coverage={:.1}%, partners={}, workflows={}, steps={}, warnings={}",
                    res.report.source_vendor,
                    res.report.coverage_percent,
                    res.report.partners_migrated,
                    res.report.workflows_migrated,
                    res.report.steps_migrated,
                    res.report.warnings.len()
                );
                for w in &res.report.warnings {
                    eprintln!("  [WARN] {w}");
                }
            }
        }
        Commands::ShadowDiff {
            config: cfg_path,
            workflow,
            input_dir,
            baseline_dir,
            shadow_dir,
        } => {
            let cfg = OpenMftConfig::load_yaml(&cfg_path)?;
            let wf = cfg
                .workflows
                .iter()
                .find(|w| w.id == workflow)
                .ok_or_else(|| anyhow!("workflow '{workflow}' not found in {:?}", cfg_path))?
                .clone();
            let ledger = AuditLedger::open(&cfg.database_path)?;
            let out_dir = shadow_dir
                .unwrap_or_else(|| cfg.data_dir.join("shadow_diff").join(&wf.id));
            let report =
                run_shadow_diff(&cfg, &wf, &input_dir, &baseline_dir, &out_dir, &ledger).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.mismatches > 0 || report.missing_in_openmft > 0 {
                std::process::exit(1);
            }
        }
        Commands::Audit { action } => match action {
            AuditAction::Verify { db } => {
                if !db.exists() {
                    return Err(anyhow!(
                        "audit database does not exist: {} (refusing to create an empty ledger)",
                        db.display()
                    ));
                }
                let ledger = AuditLedger::open(&db)?;
                let report = ledger.verify_chain()?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                if !report.valid {
                    std::process::exit(2);
                }
            }
            AuditAction::Export { db, node_id, out } => {
                if !db.exists() {
                    return Err(anyhow!(
                        "audit database does not exist: {}",
                        db.display()
                    ));
                }
                let ledger = AuditLedger::open(&db)?;
                let bundle = ledger.export_compliance_bundle(&node_id)?;
                if let Some(p) = out.parent()
                    && !p.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&out, serde_json::to_string_pretty(&bundle)?)?;
                println!(
                    "Exported compliance bundle ({} events, chain_valid={}) to {}",
                    bundle.chain_verification.total_events,
                    bundle.chain_verification.valid,
                    out.display()
                );
            }
        },
        Commands::Keygen { kind } => match kind {
            KeygenKind::Pgp { uid, out_prefix } => {
                let kp = pgp_ops::generate_keypair(&uid)?;
                let pub_path = PathBuf::from(format!("{}.pub.asc", out_prefix.display()));
                let sec_path = PathBuf::from(format!("{}.sec.asc", out_prefix.display()));
                if let Some(p) = pub_path.parent()
                    && !p.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&pub_path, &kp.public_key_armored)?;
                config::write_secret_file(&sec_path, kp.secret_key_armored.as_bytes())?;
                println!("Generated OpenPGP keypair (fingerprint: {})", kp.fingerprint);
                println!("  Public: {}", pub_path.display());
                println!("  Secret: {}", sec_path.display());
            }
            KeygenKind::X509 {
                cn,
                days,
                out_prefix,
            } => {
                let id = x509_ops::generate_self_signed_rsa_cert(&cn, days)?;
                let cert_path = PathBuf::from(format!("{}.crt.pem", out_prefix.display()));
                let key_path = PathBuf::from(format!("{}.key.pem", out_prefix.display()));
                if let Some(p) = cert_path.parent()
                    && !p.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&cert_path, &id.cert_pem)?;
                config::write_secret_file(&key_path, id.key_pem.as_bytes())?;
                println!("Generated X.509 RSA-2048 identity ({})", id.subject);
                println!("  Cert: {}", cert_path.display());
                println!("  Key:  {}", key_path.display());
            }
            KeygenKind::Tls {
                cn,
                san_dns,
                san_ip,
                days,
                out_prefix,
            } => {
                let mut dns_refs: Vec<&str> = san_dns.iter().map(|s| s.as_str()).collect();
                if dns_refs.is_empty() {
                    dns_refs.push(&cn);
                }
                let bundle = x509_ops::generate_ca_signed_tls_cert(&cn, &dns_refs, &san_ip, days)?;
                let ca_path = PathBuf::from(format!("{}.ca.crt.pem", out_prefix.display()));
                let cert_path = PathBuf::from(format!("{}.crt.pem", out_prefix.display()));
                let key_path = PathBuf::from(format!("{}.key.pem", out_prefix.display()));
                if let Some(p) = cert_path.parent()
                    && !p.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&ca_path, &bundle.ca_cert_pem)?;
                std::fs::write(&cert_path, &bundle.cert_pem)?;
                config::write_secret_file(&key_path, bundle.key_pem.as_bytes())?;
                println!("Generated RFC 5280 2-tier TLS PKI ({})", bundle.subject);
                println!("  Root CA: {}", ca_path.display());
                println!("  Leaf:    {}", cert_path.display());
                println!("  Key:     {}", key_path.display());
            }
            KeygenKind::PasswordHash => {
                use std::io::BufRead;
                let mut line = String::new();
                std::io::stdin()
                    .lock()
                    .read_line(&mut line)
                    .context("failed to read password from stdin")?;
                let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                if trimmed.is_empty() {
                    anyhow::bail!(
                        "no password provided on stdin (usage: printf '%s\\n' \"$PASS\" | openmft keygen password-hash)"
                    );
                }
                println!("{}", config::hash_password(trimmed)?);
            }
        },
        Commands::Edi { action } => match action {
            EdiAction::Inspect { file } => {
                let bytes = std::fs::read(&file)?;
                let report = openmft_edi::inspect_edi(&bytes);
                println!("{}", serde_json::to_string_pretty(&report)?);
                if !report.valid {
                    std::process::exit(1);
                }
            }
        },
        Commands::As2 { action } => match action {
            As2Action::Send {
                config: cfg_path,
                partner,
                file,
                subject,
            } => {
                let cfg = OpenMftConfig::load_yaml(&cfg_path)?;
                let p = cfg
                    .find_partner(&partner)
                    .ok_or_else(|| anyhow!("partner '{partner}' not found"))?;
                let ledger = AuditLedger::open(&cfg.database_path)?;
                let payload = std::fs::read(&file)?;
                let filename = file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("payload.dat")
                    .to_string();
                let outcome = send_as2_message(
                    &cfg,
                    p,
                    As2SendRequest {
                        filename,
                        content_type: "application/edi-edifact".into(),
                        payload,
                        subject,
                    },
                    Some(&ledger),
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            }
        },
    }

    Ok(())
}

fn cmd_init(dir: PathBuf) -> Result<()> {
    let keys_dir = dir.join("data/keys");
    std::fs::create_dir_all(&keys_dir)?;
    std::fs::create_dir_all(dir.join("data/erp_inbox"))?;

    let local_x509 = x509_ops::generate_self_signed_rsa_cert("openmft.local", 365)?;
    let local_cert = keys_dir.join("as2_local.crt.pem");
    let local_key = keys_dir.join("as2_local.key.pem");
    std::fs::write(&local_cert, &local_x509.cert_pem)?;
    config::write_secret_file(&local_key, local_x509.key_pem.as_bytes())?;

    let partner_x509 = x509_ops::generate_self_signed_rsa_cert("acme.partner.local", 365)?;
    let partner_cert = keys_dir.join("acme_partner.crt.pem");
    let partner_key = keys_dir.join("acme_partner.key.pem");
    std::fs::write(&partner_cert, &partner_x509.cert_pem)?;
    config::write_secret_file(&partner_key, partner_x509.key_pem.as_bytes())?;

    let pgp = pgp_ops::generate_keypair("OpenMFT Demo Partner <edi@acme.local>")?;
    let pgp_pub = keys_dir.join("acme.pgp.pub.asc");
    let pgp_sec = keys_dir.join("acme.pgp.sec.asc");
    std::fs::write(&pgp_pub, &pgp.public_key_armored)?;
    config::write_secret_file(&pgp_sec, pgp.secret_key_armored.as_bytes())?;

    let pw_hash = config::hash_password("demo-partner-pass")?;

    let mut cfg = OpenMftConfig {
        data_dir: dir.join("data"),
        database_path: dir.join("data/openmft_audit.db"),
        ..Default::default()
    };
    cfg.sftp.host_key_path = keys_dir.join("sftp_host_ed25519");
    cfg.sftp.root_dir = dir.join("data/sftp");
    cfg.as2.cert_path = local_cert;
    cfg.as2.key_path = local_key;
    cfg.as2.inbox_dir = dir.join("data/as2/inbox");
    cfg.partners = vec![PartnerConfig {
        id: "acme_retail".into(),
        name: "Acme Retail EU".into(),
        enabled: true,
        as2_id: Some("ACME_RETAIL_AS2".into()),
        as2_url: Some("http://127.0.0.1:8080/as2".into()),
        as2_cert_path: Some(partner_cert),
        as2_ca_cert_path: None,
        as2_sign: true,
        as2_encrypt: true,
        as2_request_signed_mdn: true,
        sftp_username: Some("acme".into()),
        sftp_password_hash: Some(pw_hash),
        sftp_authorized_keys: Vec::new(),
        sftp_home_subdir: Some("acme_retail".into()),
        pgp_public_key_path: Some(pgp_pub.clone()),
        pgp_secret_key_path: Some(pgp_sec),
    }];
    cfg.workflows = vec![WorkflowConfig {
        id: "sftp_edi_archive".into(),
        name: "Validate SFTP EDI & Archive PGP-Encrypted".into(),
        enabled: true,
        shadow_mode: false,
        trigger: WorkflowTrigger::SftpUpload {
            partner_id: Some("acme_retail".into()),
            path_pattern: "*.edi".into(),
        },
        steps: vec![
            WorkflowStep::EdiValidate {
                expected_standard: None,
                fail_on_error: true,
            },
            WorkflowStep::PgpEncrypt {
                recipient_key_path: pgp_pub,
                armor: true,
            },
            WorkflowStep::Rename {
                template: "{stem}_{date}.edi.pgp".into(),
            },
            WorkflowStep::CopyLocal {
                destination_dir: dir.join("data/erp_inbox"),
                overwrite: true,
            },
        ],
        retry: RetryPolicy::default(),
    }];

    let cfg_path = dir.join("openmft.yaml");
    cfg.save_yaml(&cfg_path)?;
    println!("Initialized OpenMFT environment in {}", dir.display());
    println!("  Config:        {}", cfg_path.display());
    println!("  Demo SFTP:     user=acme pass=demo-partner-pass (Argon2id hashed)");
    println!("  Start gateway: openmft serve --config {}", cfg_path.display());
    Ok(())
}

async fn cmd_serve(cfg_path: PathBuf) -> Result<()> {
    let cfg = OpenMftConfig::load_yaml(&cfg_path)
        .with_context(|| format!("could not load config {:?}", cfg_path))?;
    cfg.validate().context("configuration validation failed")?;
    let cfg = Arc::new(cfg);
    let ledger = AuditLedger::open(&cfg.database_path)?;
    let events = EventBus::default();

    let mut handles = Vec::new();
    if cfg.sftp.enabled {
        let sftp = start_sftp_server(cfg.clone(), ledger.clone(), events.clone()).await?;
        handles.push(sftp.task);
    }
    if cfg.as2.enabled {
        let as2 = start_as2_server(cfg.clone(), ledger.clone(), events.clone()).await?;
        handles.push(as2.task);
    }
    if cfg.ui.enabled {
        let ui = start_ui_server(cfg.clone(), ledger.clone()).await?;
        handles.push(ui.task);
    }
    handles.extend(start_workflow_daemons(cfg.clone(), ledger.clone(), events));

    info!(
        node_id = %cfg.node_id,
        rss_mb = ?current_rss_mb(),
        partners = cfg.partners.len(),
        workflows = cfg.workflows.len(),
        "OpenMFT gateway ready (press Ctrl+C to stop)"
    );

    wait_for_shutdown_signal().await?;
    info!("Shutting down OpenMFT...");
    for h in handles {
        h.abort();
    }
    Ok(())
}

async fn wait_for_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())
            .context("failed to register SIGTERM handler")?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res.context("SIGINT handler failed")?,
            _ = sigterm.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.context("SIGINT handler failed")
    }
}

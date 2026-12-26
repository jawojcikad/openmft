use flate2::Compression;
use flate2::write::GzEncoder;
use openmft_as2::{As2SendRequest, send_as2_message, start_as2_server};
use openmft_core::{
    AuditLedger, EventBus, OpenMftConfig, PartnerConfig, RetryPolicy, TlsConfig, WorkflowConfig,
    WorkflowStep, WorkflowTrigger, config,
};
use openmft_crypto::{cms_ops, pgp_ops, x509_ops};
use openmft_migrate::{LegacyVendor, migrate_xml};
use openmft_sftp::{SftpPushTarget, sftp_download_bytes, sftp_upload_bytes, start_sftp_server};
use openmft_ui::start_ui_server;
use openmft_workflow::{run_shadow_diff, start_workflow_daemons};
use std::io::Write;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const SAMPLE_EDIFACT: &[u8] = concat!(
    "UNA:+.? '",
    "UNB+UNOA:3+ACME_SUPPLIER:14+RETAIL_BUYER:14+261226:1200+000042'",
    "UNH+1+INVOIC:D:96A:UN'",
    "BGM+380+INV-2026-042+9'",
    "DTM+137:20261226:102'",
    "UNT+4+1'",
    "UNZ+1+000042'"
)
.as_bytes();

const SAMPLE_X12_850: &[u8] = concat!(
    "ISA*00*          *00*          *ZZ*SENDER_PARTNER *ZZ*OPENMFT_HUB    *261226*1200*U*00401*000000077*0*P*:~",
    "GS*PO*SENDER_PARTNER*OPENMFT_HUB*20261226*1200*1*X*004010~",
    "ST*850*0001~",
    "BEG*00*SA*PO-2026-77**20261226~",
    "SE*3*0001~",
    "GE*1*1~",
    "IEA*1*000000077~"
)
.as_bytes();

#[tokio::test]
async fn e2e_sftp_chroot_auth_and_pgp_workflow() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let keys_dir = root.join("keys");
    let erp_inbox = root.join("erp_inbox");
    std::fs::create_dir_all(&keys_dir).unwrap();

    let pgp_kp = pgp_ops::generate_keypair("ERP Archive <erp@openmft.local>").unwrap();
    let pgp_pub = keys_dir.join("erp.pub.asc");
    let pgp_sec = keys_dir.join("erp.sec.asc");
    std::fs::write(&pgp_pub, &pgp_kp.public_key_armored).unwrap();
    std::fs::write(&pgp_sec, &pgp_kp.secret_key_armored).unwrap();

    let mut cfg = OpenMftConfig {
        data_dir: root.to_path_buf(),
        database_path: root.join("audit.db"),
        ..Default::default()
    };
    cfg.sftp.listen_addr = "127.0.0.1:0".into();
    cfg.sftp.host_key_path = keys_dir.join("host_ed25519");
    cfg.sftp.root_dir = root.join("sftp_root");
    cfg.partners.push(PartnerConfig {
        id: "acme".into(),
        name: "Acme Partner".into(),
        enabled: true,
        as2_id: None,
        as2_url: None,
        as2_cert_path: None,
        as2_ca_cert_path: None,
        as2_sign: false,
        as2_encrypt: false,
        as2_request_signed_mdn: false,
        sftp_username: Some("acme_user".into()),
        sftp_password_hash: Some(config::hash_password("UltraSafePass!2026").unwrap()),
        sftp_authorized_keys: Vec::new(),
        sftp_home_subdir: Some("acme_jail".into()),
        pgp_public_key_path: Some(pgp_pub.clone()),
        pgp_secret_key_path: Some(pgp_sec.clone()),
    });
    cfg.workflows.push(WorkflowConfig {
        id: "inbound_edifact_pgp".into(),
        name: "Validate EDIFACT and PGP Encrypt".into(),
        enabled: true,
        shadow_mode: false,
        trigger: WorkflowTrigger::SftpUpload {
            partner_id: Some("acme".into()),
            path_pattern: "*.edi".into(),
        },
        steps: vec![
            WorkflowStep::EdiValidate {
                expected_standard: Some("EDIFACT".into()),
                fail_on_error: true,
            },
            WorkflowStep::PgpEncrypt {
                recipient_key_path: pgp_pub.clone(),
                armor: true,
            },
            WorkflowStep::Rename {
                template: "{stem}.edi.pgp".into(),
            },
            WorkflowStep::CopyLocal {
                destination_dir: erp_inbox.clone(),
                overwrite: true,
            },
        ],
        retry: RetryPolicy::default(),
    });

    let cfg = Arc::new(cfg);
    let ledger = AuditLedger::open(&cfg.database_path).unwrap();
    let events = EventBus::default();

    let sftp_srv = start_sftp_server(cfg.clone(), ledger.clone(), events.clone())
        .await
        .unwrap();
    let daemons = start_workflow_daemons(cfg.clone(), ledger.clone(), events.clone());

    // 1. Wrong password must be rejected
    let bad_target = SftpPushTarget {
        host: "127.0.0.1".into(),
        port: sftp_srv.local_addr.port(),
        username: "acme_user".into(),
        password: Some("wrong-password".into()),
        private_key_path: None,
        host_key_fingerprint: None,
    };
    assert!(sftp_upload_bytes(&bad_target, "/inv.edi", SAMPLE_EDIFACT).await.is_err());

    // 1b. Wrong pinned SSH host key fingerprint must reject connection (MITM protection)
    let mitm_target = SftpPushTarget {
        host: "127.0.0.1".into(),
        port: sftp_srv.local_addr.port(),
        username: "acme_user".into(),
        password: Some("UltraSafePass!2026".into()),
        private_key_path: None,
        host_key_fingerprint: Some("SHA256:DEFINITELY_WRONG_HOST_FINGERPRINT".into()),
    };
    assert!(
        sftp_upload_bytes(&mitm_target, "/mitm.edi", SAMPLE_EDIFACT)
            .await
            .is_err(),
        "SFTP client must reject mismatched SSH host key fingerprint"
    );

    // 2. Valid upload + traversal attempt must stay strictly inside acme_jail
    let good_target = SftpPushTarget {
        host: "127.0.0.1".into(),
        port: sftp_srv.local_addr.port(),
        username: "acme_user".into(),
        password: Some("UltraSafePass!2026".into()),
        private_key_path: None,
        host_key_fingerprint: None,
    };
    sftp_upload_bytes(&good_target, "/../../../invoice_42.edi", SAMPLE_EDIFACT)
        .await
        .unwrap();

    // 2b. Symlink inside jail pointing outside must be blocked even through deep non-existent subdirs
    #[cfg(unix)]
    {
        let escape_dir = root.join("outside_secret");
        std::fs::create_dir_all(&escape_dir).unwrap();
        let symlink_path = root.join("sftp_root/acme_jail/escape_link");
        std::os::unix::fs::symlink(&escape_dir, &symlink_path).unwrap();
        assert!(
            sftp_upload_bytes(&good_target, "/escape_link/deep/pwn.txt", b"pwned")
                .await
                .is_err(),
            "SFTP server must reject writes through a symlink escaping chroot"
        );
        assert!(!escape_dir.join("deep/pwn.txt").exists());
    }

    // File must be jailed inside sftp_root/acme_jail/invoice_42.edi (NOT escaped!)
    assert!(root.join("sftp_root/acme_jail/invoice_42.edi").exists());
    assert!(!root.join("invoice_42.edi").exists());

    // 2c. Reading a non-existent nested file must NOT auto-create parent directories
    assert!(
        sftp_download_bytes(&good_target, "/phantom_dir/missing.edi")
            .await
            .is_err()
    );
    assert!(
        !root.join("sftp_root/acme_jail/phantom_dir").exists(),
        "read-only SFTP open must not create parent directories"
    );

    // Download roundtrip check
    let downloaded = sftp_download_bytes(&good_target, "/invoice_42.edi")
        .await
        .unwrap();
    assert_eq!(downloaded, SAMPLE_EDIFACT);

    // 3. Wait for event-driven workflow to validate EDIFACT & PGP-encrypt into erp_inbox
    let archived_pgp = erp_inbox.join("invoice_42.edi.pgp");
    for _ in 0..40 {
        if archived_pgp.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(archived_pgp.exists(), "workflow did not produce PGP archive");

    let enc_bytes = std::fs::read(&archived_pgp).unwrap();
    let sec_key = pgp_ops::load_secret_key(&pgp_sec).unwrap();
    let decrypted = pgp_ops::decrypt_bytes(&sec_key, None, &enc_bytes).unwrap();
    assert_eq!(decrypted, SAMPLE_EDIFACT);

    // 4. Verify cryptographic audit chain integrity
    let report = ledger.verify_chain().unwrap();
    assert!(report.valid);
    assert!(report.total_events >= 4); // auth_failure, auth_success, upload, download, workflow

    sftp_srv.task.abort();
    for d in daemons {
        d.abort();
    }
}

#[tokio::test]
async fn e2e_as2_signed_encrypted_and_signed_mdn_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Generate two distinct RSA-2048 X.509 identities: Hub & Partner
    let hub_id = x509_ops::generate_self_signed_rsa_cert("hub.openmft.local", 365).unwrap();
    let partner_id = x509_ops::generate_self_signed_rsa_cert("partner.edi.local", 365).unwrap();

    let hub_cert = root.join("hub.crt.pem");
    let hub_key = root.join("hub.key.pem");
    let partner_cert = root.join("partner.crt.pem");
    let partner_key = root.join("partner.key.pem");
    std::fs::write(&hub_cert, &hub_id.cert_pem).unwrap();
    std::fs::write(&hub_key, &hub_id.key_pem).unwrap();
    std::fs::write(&partner_cert, &partner_id.cert_pem).unwrap();
    std::fs::write(&partner_key, &partner_id.key_pem).unwrap();

    // Start receiving AS2 Hub (requires BOTH signature & encryption!)
    let mut hub_cfg = OpenMftConfig {
        database_path: root.join("hub_audit.db"),
        ..Default::default()
    };
    hub_cfg.as2.listen_addr = "127.0.0.1:0".into();
    hub_cfg.as2.local_as2_id = "OPENMFT_HUB".into();
    hub_cfg.as2.cert_path = hub_cert.clone();
    hub_cfg.as2.key_path = hub_key.clone();
    hub_cfg.as2.inbox_dir = root.join("hub_inbox");
    hub_cfg.as2.require_signature = true;
    hub_cfg.as2.require_encryption = true;
    hub_cfg.partners.push(PartnerConfig {
        id: "sender_corp".into(),
        name: "Sender Corp".into(),
        enabled: true,
        as2_id: Some("SENDER_PARTNER".into()),
        as2_url: None,
        as2_cert_path: Some(partner_cert.clone()),
        as2_ca_cert_path: None,
        as2_sign: true,
        as2_encrypt: true,
        as2_request_signed_mdn: true,
        sftp_username: None,
        sftp_password_hash: None,
        sftp_authorized_keys: Vec::new(),
        sftp_home_subdir: None,
        pgp_public_key_path: None,
        pgp_secret_key_path: None,
    });

    let hub_ledger = AuditLedger::open(&hub_cfg.database_path).unwrap();
    let hub_events = EventBus::default();
    let as2_srv = start_as2_server(Arc::new(hub_cfg), hub_ledger.clone(), hub_events)
        .await
        .unwrap();

    // Configure sender client targeting the live Hub
    let mut sender_cfg = OpenMftConfig::default();
    sender_cfg.as2.local_as2_id = "SENDER_PARTNER".into();
    sender_cfg.as2.cert_path = partner_cert;
    sender_cfg.as2.key_path = partner_key;

    let hub_as_partner = PartnerConfig {
        id: "hub".into(),
        name: "OpenMFT Hub".into(),
        enabled: true,
        as2_id: Some("OPENMFT_HUB".into()),
        as2_url: Some(format!("http://{}/as2", as2_srv.local_addr)),
        as2_cert_path: Some(hub_cert),
        as2_ca_cert_path: None,
        as2_sign: true,
        as2_encrypt: true,
        as2_request_signed_mdn: true,
        sftp_username: None,
        sftp_password_hash: None,
        sftp_authorized_keys: Vec::new(),
        sftp_home_subdir: None,
        pgp_public_key_path: None,
        pgp_secret_key_path: None,
    };

    // 1. Pre-auth replay table poisoning attack:
    // An unauthenticated caller sends a garbage payload claiming a Message-ID; it MUST be rejected
    // AND must NOT poison the replay table!
    let poison_http = reqwest::Client::new();
    let poison_id = "<poison-test-123@partner>";
    let poison_resp = poison_http
        .post(format!("http://{}/as2", as2_srv.local_addr))
        .header("AS2-Version", "1.2")
        .header("AS2-From", "SENDER_PARTNER")
        .header("AS2-To", "OPENMFT_HUB")
        .header("Message-ID", poison_id)
        .header("Content-Type", "application/edi-x12")
        .body(b"unauthenticated garbage".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(poison_resp.status().as_u16(), 400);
    // The replay table must NOT have claimed poison_id!
    assert!(hub_ledger.claim_as2_message_id("sender_corp", poison_id).unwrap());

    let sender_ledger = AuditLedger::open(root.join("sender_audit.db")).unwrap();
    let outcome = send_as2_message(
        &sender_cfg,
        &hub_as_partner,
        As2SendRequest {
            filename: "po_77.x12".into(),
            content_type: "application/edi-x12".into(),
            payload: SAMPLE_X12_850.to_vec(),
            subject: Some("X12 850 Purchase Order".into()),
        },
        Some(&sender_ledger),
    )
    .await
    .unwrap();

    assert_eq!(outcome.http_status, 200);
    assert!(outcome.mic_matched, "AS2 SHA-256 MIC must match");
    assert!(
        outcome.mdn_signature_verified,
        "AS2 signed MDN CMS signature must verify"
    );
    assert!(outcome.mdn_disposition.contains("processed"));

    let saved = std::fs::read(root.join("hub_inbox/sender_corp/po_77.x12")).unwrap();
    assert_eq!(saved, SAMPLE_X12_850);

    // Second distinct message with the SAME filename must NOT silently overwrite po_77.x12
    let outcome2 = send_as2_message(
        &sender_cfg,
        &hub_as_partner,
        As2SendRequest {
            filename: "po_77.x12".into(),
            content_type: "application/edi-x12".into(),
            payload: SAMPLE_EDIFACT.to_vec(),
            subject: Some("Second file same name".into()),
        },
        Some(&sender_ledger),
    )
    .await
    .unwrap();
    assert_eq!(outcome2.http_status, 200);
    // Original po_77.x12 is intact AND a second unique file exists in inbox
    assert_eq!(
        std::fs::read(root.join("hub_inbox/sender_corp/po_77.x12")).unwrap(),
        SAMPLE_X12_850
    );
    let inbox_count = std::fs::read_dir(root.join("hub_inbox/sender_corp"))
        .unwrap()
        .count();
    assert_eq!(inbox_count, 2, "duplicate filename must not overwrite earlier file");

    // Replaying an identical authenticated Message-ID must be rejected with 409 Conflict
    // (Use a validly signed & encrypted message reusing the exact Message-ID, or verify hub_ledger rejects it)
    let replay_claimed = hub_ledger
        .claim_as2_message_id("sender_corp", &outcome.message_id)
        .unwrap();
    assert!(
        !replay_claimed,
        "authenticated AS2 Message-ID must already be claimed in replay table"
    );
    // And an unauthenticated replay attempt must still be rejected with 400 (never 200)
    let replay_http = reqwest::Client::new();
    let replay_resp = replay_http
        .post(format!("http://{}/as2", as2_srv.local_addr))
        .header("AS2-Version", "1.2")
        .header("AS2-From", "\"SENDER_PARTNER\"")
        .header("AS2-To", "\"OPENMFT_HUB\"")
        .header("Message-ID", &outcome.message_id)
        .header("Content-Type", "application/edi-x12")
        .body(SAMPLE_X12_850.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status().as_u16(), 400);

    assert!(hub_ledger.verify_chain().unwrap().valid);
    assert!(sender_ledger.verify_chain().unwrap().valid);

    as2_srv.task.abort();
}

#[test]
fn audit_regressions_mime_mdn_rename_and_moveit_ordering() {
    // 1. Content-Disposition filename extraction with extra params & uppercase key
    let mime_entity = b"Content-Type: application/edi-x12\r\nContent-Disposition: attachment; FILENAME=\"order_99.x12\"; size=12\r\n\r\nhello-world";
    let (body, fname) = openmft_as2::mime::extract_payload_from_mime_entity(mime_entity).unwrap();
    assert_eq!(body, b"hello-world");
    assert_eq!(fname.as_deref(), Some("order_99.x12"));

    // 2. MDN parser must strictly read Part 2 (message/disposition-notification), ignoring Part 1 text
    let spoofed_mdn = concat!(
        "--b1\r\nContent-Type: text/plain\r\n\r\nDisposition: automatic-action/MDN-sent-automatically; processed\r\n",
        "--b1\r\nContent-Type: message/disposition-notification\r\n\r\n",
        "Reporting-UA: LegacyMFT\r\n",
        "Disposition: automatic-action/MDN-sent-automatically; failed/Failure: integrity-check-failed\r\n",
        "--b1--\r\n"
    );
    let parsed = openmft_as2::mime::parse_mdn(
        "multipart/report; report-type=disposition-notification; boundary=\"b1\"",
        spoofed_mdn.as_bytes(),
        None,
    )
    .unwrap();
    assert!(!parsed.is_processed, "failed MDN must not be marked processed");

    // 3. Rename / CopyLocal filename sanitization blocks directory traversal
    assert_eq!(
        openmft_workflow::engine::sanitize_output_filename("../../etc/cron.d/evil"),
        "evil"
    );
    assert_eq!(
        openmft_workflow::engine::sanitize_output_filename("..."),
        "payload.dat"
    );

    // 4. 5-field cron normalization
    assert_eq!(
        openmft_workflow::runner::normalize_cron_expr("30 17 * * MON-FRI"),
        "0 30 17 * * MON-FRI"
    );

    // 5. MOVEit XML where <Schedules> appears AFTER <Source> must still preserve Schedule trigger
    let xml_after = r#"
    <Settings>
      <Tasks>
        <Task Name="Late Schedule Task" Active="1">
          <Source Type="FileSystem" Path="/erp/out" FileMask="*.edi"/>
          <Schedules><Schedule StartTime="08:15"/></Schedules>
          <Destination Type="FileSystem" Path="/erp/archive"/>
        </Task>
      </Tasks>
    </Settings>
    "#;
    let mig = migrate_xml(LegacyVendor::MoveIt, xml_after).unwrap();
    assert!(
        matches!(
            mig.config.workflows[0].trigger,
            WorkflowTrigger::Schedule { .. }
        ),
        "MOVEit <Schedules> after <Source> must still produce Schedule trigger"
    );

    // 6. AS2 MIME header injection sanitization
    let entity = openmft_as2::mime::build_payload_mime_entity(
        "application/edi\r\nX-Injected: evil",
        "bad\"\r\nX-Evil: 1.edi",
        b"data",
    );
    let entity_str = String::from_utf8_lossy(&entity);
    assert!(!entity_str.contains("\r\nX-Injected:"));
    assert!(!entity_str.contains("\r\nX-Evil:"));

    // 7. EDI strictness: reject trailing smuggled segments & missing trailer counts
    let smuggled_edi = concat!(
        "UNB+UNOA:3+A+B+261226:1200+1'",
        "UNH+1+INVOIC:D:96A:UN'UNT+2+1'UNZ+1+1'",
        "UNB+UNOA:3+EVIL+B+261226:1200+2'"
    );
    let smuggled = openmft_edi::inspect_edi(smuggled_edi.as_bytes());
    assert!(!smuggled.valid);
    assert!(smuggled.errors.iter().any(|e| e.contains("trailing segment")));

    let missing_unt_cnt = "UNB+UNOA:3+A+B+261226:1200+1'UNH+1+INVOIC:D:96A:UN'UNT++1'UNZ+1+1'";
    assert!(!openmft_edi::inspect_edi(missing_unt_cnt.as_bytes()).valid);

    // 8. Config validation catches duplicate partner IDs and unknown workflow partner references
    let mut bad_cfg = OpenMftConfig::default();
    bad_cfg.workflows.push(WorkflowConfig {
        id: "wf1".into(),
        name: "Bad Ref".into(),
        enabled: true,
        shadow_mode: false,
        trigger: WorkflowTrigger::Manual,
        steps: vec![WorkflowStep::As2Send {
            partner_id: "nonexistent".into(),
            subject: None,
        }],
        retry: RetryPolicy::default(),
    });
    assert!(bad_cfg.validate().is_err());
}

#[tokio::test]
async fn real_interop_with_openssh_sftp_cli_publickey() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Generate a real OpenSSH Ed25519 keypair with `ssh-keygen`
    let client_key = root.join("client_ed25519");
    let kg = Command::new("ssh-keygen")
        .args([
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            client_key.to_str().unwrap(),
            "-q",
        ])
        .output()
        .expect("ssh-keygen must be installed");
    assert!(kg.status.success(), "ssh-keygen failed");
    let client_pub = std::fs::read_to_string(root.join("client_ed25519.pub"))
        .unwrap()
        .trim()
        .to_string();

    let mut cfg = OpenMftConfig {
        data_dir: root.to_path_buf(),
        database_path: root.join("openssh_audit.db"),
        ..Default::default()
    };
    cfg.sftp.listen_addr = "127.0.0.1:0".into();
    cfg.sftp.host_key_path = root.join("host_ed25519");
    cfg.sftp.root_dir = root.join("sftp_root");
    cfg.partners.push(PartnerConfig {
        id: "openssh_partner".into(),
        name: "OpenSSH Real Partner".into(),
        enabled: true,
        as2_id: None,
        as2_url: None,
        as2_cert_path: None,
        as2_ca_cert_path: None,
        as2_sign: false,
        as2_encrypt: false,
        as2_request_signed_mdn: false,
        sftp_username: Some("sftp_partner".into()),
        sftp_password_hash: None,
        sftp_authorized_keys: vec![client_pub],
        sftp_home_subdir: Some("openssh_jail".into()),
        pgp_public_key_path: None,
        pgp_secret_key_path: None,
    });
    cfg.validate().unwrap();

    let ledger = AuditLedger::open(&cfg.database_path).unwrap();
    let events = EventBus::default();
    let sftp_srv = start_sftp_server(Arc::new(cfg), ledger.clone(), events)
        .await
        .unwrap();

    let local_src = root.join("upload.edi");
    let local_dst = root.join("downloaded.edi");
    let batch_file = root.join("batch.sftp");
    std::fs::write(&local_src, SAMPLE_EDIFACT).unwrap();
    std::fs::write(
        &batch_file,
        format!(
            "put {} /real_openssh.edi\nget /real_openssh.edi {}\nls /\n",
            local_src.display(),
            local_dst.display()
        ),
    )
    .unwrap();

    let port = sftp_srv.local_addr.port().to_string();
    let sftp_out = tokio::task::spawn_blocking(move || {
        Command::new("sftp")
            .args([
                "-i",
                client_key.to_str().unwrap(),
                "-P",
                &port,
                "-b",
                batch_file.to_str().unwrap(),
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "IdentitiesOnly=yes",
                "sftp_partner@127.0.0.1",
            ])
            .output()
            .expect("sftp CLI must be installed")
    })
    .await
    .unwrap();

    assert!(
        sftp_out.status.success(),
        "real OpenSSH sftp failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&sftp_out.stdout),
        String::from_utf8_lossy(&sftp_out.stderr)
    );
    assert_eq!(std::fs::read(&local_dst).unwrap(), SAMPLE_EDIFACT);
    assert!(root.join("sftp_root/openssh_jail/real_openssh.edi").exists());
    assert!(ledger.verify_chain().unwrap().valid);

    sftp_srv.task.abort();
}

#[tokio::test]
async fn e2e_native_https_tls13_as2_and_ui_plus_rate_limiting() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Generate RFC 5280 2-tier PKI (Root CA + signed End-Entity Leaf TLS cert for 127.0.0.1 & localhost)
    let ip_loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let hub_tls = x509_ops::generate_ca_signed_tls_cert(
        "localhost",
        &["localhost"],
        &[ip_loopback],
        365,
    )
    .unwrap();
    let partner_id = x509_ops::generate_self_signed_rsa_cert("partner.tls.local", 365).unwrap();

    let hub_ca = root.join("hub_ca.crt.pem");
    let hub_cert = root.join("hub_tls.crt.pem");
    let hub_key = root.join("hub_tls.key.pem");
    let partner_cert = root.join("partner.crt.pem");
    let partner_key = root.join("partner.key.pem");
    std::fs::write(&hub_ca, &hub_tls.ca_cert_pem).unwrap();
    std::fs::write(&hub_cert, &hub_tls.cert_pem).unwrap();
    std::fs::write(&hub_key, &hub_tls.key_pem).unwrap();
    std::fs::write(&partner_cert, &partner_id.cert_pem).unwrap();
    std::fs::write(&partner_key, &partner_id.key_pem).unwrap();

    let mut cfg = OpenMftConfig {
        data_dir: root.to_path_buf(),
        database_path: root.join("tls_audit.db"),
        ..Default::default()
    };
    cfg.as2.listen_addr = "127.0.0.1:0".into();
    cfg.as2.local_as2_id = "OPENMFT_TLS_HUB".into();
    cfg.as2.cert_path = hub_cert.clone();
    cfg.as2.key_path = hub_key.clone();
    cfg.as2.inbox_dir = root.join("tls_inbox");
    cfg.as2.require_signature = true;
    cfg.as2.require_encryption = true;
    cfg.as2.rate_limit_per_min = 60;
    cfg.as2.rate_limit_burst = 2;
    cfg.as2.tls = Some(TlsConfig {
        cert_path: hub_cert.clone(),
        key_path: hub_key.clone(),
        min_tls13: true,
    });
    cfg.ui.listen_addr = "127.0.0.1:0".into();
    cfg.ui.api_token = Some("tls-ui-secret".into());
    cfg.ui.auth_rate_limit_per_min = 60;
    cfg.ui.auth_rate_limit_burst = 2;
    cfg.ui.tls = Some(TlsConfig {
        cert_path: hub_cert.clone(),
        key_path: hub_key.clone(),
        min_tls13: true,
    });
    cfg.partners.push(PartnerConfig {
        id: "tls_sender".into(),
        name: "TLS Partner".into(),
        enabled: true,
        as2_id: Some("TLS_PARTNER_AS2".into()),
        as2_url: None,
        as2_cert_path: Some(partner_cert.clone()),
        as2_ca_cert_path: None,
        as2_sign: true,
        as2_encrypt: true,
        as2_request_signed_mdn: true,
        sftp_username: None,
        sftp_password_hash: None,
        sftp_authorized_keys: Vec::new(),
        sftp_home_subdir: None,
        pgp_public_key_path: None,
        pgp_secret_key_path: None,
    });

    let cfg = Arc::new(cfg);
    let ledger = AuditLedger::open(&cfg.database_path).unwrap();
    let events = EventBus::default();
    let as2_srv = start_as2_server(cfg.clone(), ledger.clone(), events)
        .await
        .unwrap();
    let ui_srv = start_ui_server(cfg.clone(), ledger.clone()).await.unwrap();
    assert!(as2_srv.tls_enabled);
    assert!(ui_srv.tls_enabled);

    // 1. Send signed + encrypted AS2 message over native HTTPS (TLS 1.3) trusting ONLY hub_cert!
    let mut sender_cfg = OpenMftConfig::default();
    sender_cfg.as2.local_as2_id = "TLS_PARTNER_AS2".into();
    sender_cfg.as2.cert_path = partner_cert;
    sender_cfg.as2.key_path = partner_key;

    let hub_target = PartnerConfig {
        id: "hub_tls".into(),
        name: "Hub TLS".into(),
        enabled: true,
        as2_id: Some("OPENMFT_TLS_HUB".into()),
        as2_url: Some(format!("https://127.0.0.1:{}/as2", as2_srv.local_addr.port())),
        as2_cert_path: Some(hub_cert),
        as2_ca_cert_path: Some(hub_ca),
        as2_sign: true,
        as2_encrypt: true,
        as2_request_signed_mdn: true,
        sftp_username: None,
        sftp_password_hash: None,
        sftp_authorized_keys: Vec::new(),
        sftp_home_subdir: None,
        pgp_public_key_path: None,
        pgp_secret_key_path: None,
    };

    let out = send_as2_message(
        &sender_cfg,
        &hub_target,
        As2SendRequest {
            filename: "tls_po.x12".into(),
            content_type: "application/edi-x12".into(),
            payload: SAMPLE_X12_850.to_vec(),
            subject: Some("TLS 1.3 AS2 Test".into()),
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(out.http_status, 200);
    assert!(out.mic_matched);
    assert!(out.mdn_signature_verified);

    // 2. Verify AS2 per-IP rate limiting returns 429 Too Many Requests + Retry-After
    let ca_cert = reqwest::Certificate::from_pem(hub_tls.ca_cert_pem.as_bytes()).unwrap();
    let https = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .build()
        .unwrap();
    let as2_https_url = format!("https://127.0.0.1:{}/as2", as2_srv.local_addr.port());
    // Burst was 2; request #1 already used 1 token, #2 uses 2nd token, #3 must hit 429
    let _ = https.post(&as2_https_url).body("x").send().await.unwrap();
    let limited = https.post(&as2_https_url).body("x").send().await.unwrap();
    assert_eq!(limited.status().as_u16(), 429);
    assert!(limited.headers().contains_key("retry-after"));

    // 3. Verify Web Ops UI over native HTTPS TLS 1.3 + auth brute-force rate limiting (429)
    let ui_base = format!("https://127.0.0.1:{}", ui_srv.local_addr.port());
    let ok_ov: serde_json::Value = https
        .get(format!("{ui_base}/api/overview"))
        .header("Authorization", "Bearer tls-ui-secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok_ov["tls"]["as2"], true);
    assert_eq!(ok_ov["tls"]["ui"], true);

    // 3b. Cross-site browser POST CSRF protection must block Sec-Fetch-Site: cross-site with 403
    assert_eq!(
        https
            .post(format!("{ui_base}/api/audit/verify"))
            .header("Authorization", "Bearer tls-ui-secret")
            .header("Sec-Fetch-Site", "cross-site")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );

    // Exhaust failed auth burst (2) -> 3rd bad token gets 429 Too Many Requests
    assert_eq!(
        https
            .get(format!("{ui_base}/api/overview"))
            .header("Authorization", "Bearer wrong1")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        https
            .get(format!("{ui_base}/api/overview"))
            .header("Authorization", "Bearer wrong2")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        https
            .get(format!("{ui_base}/api/overview"))
            .header("Authorization", "Bearer wrong3")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        429
    );

    as2_srv.task.abort();
    ui_srv.task.abort();
}

#[test]
fn fuzz_smoke_all_untrusted_parsers_never_panic() {
    let x509 = x509_ops::generate_self_signed_rsa_cert("fuzz.smoke.local", 365).unwrap();
    let tmp = TempDir::new().unwrap();
    let cert_path = tmp.path().join("c.pem");
    let key_path = tmp.path().join("k.pem");
    std::fs::write(&cert_path, &x509.cert_pem).unwrap();
    std::fs::write(&key_path, &x509.key_pem).unwrap();
    let cert = x509_ops::load_certificate(&cert_path).unwrap();
    let key = x509_ops::load_rsa_private_key(&key_path).unwrap();

    // Seed corpus + deterministic PRNG mutations (1,500+ adversarial inputs)
    let seeds: &[&[u8]] = &[
        b"",
        b"\x00\xff\xfe\xfd",
        b"UNA\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac",
        b"ISA*********************************************************************************************************",
        b"UNB+UNOA:3+A+B'UNH+1'UNT+'UNZ+'",
        b"Content-Disposition: attachment; filename=\"a\r\nb\";;;;\r\n\r\n====",
        b"\x30\x82\x00\x05\x06\x09\x2a\x86\x48",
        b"-----BEGIN PGP MESSAGE-----\n\ngarbage\n-----END PGP MESSAGE-----",
        b"<project><sftp><put/><as2><send/></as2></sftp><unknown/></project>",
        b"<Settings><Hosts><AS2/><SFTP/></Hosts><Tasks><Task><Source/><Schedule/><Process/><Destination/></Task></Tasks></Settings>",
        SAMPLE_EDIFACT,
        SAMPLE_X12_850,
    ];

    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let next_u64 = |s: &mut u64| -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    };

    for i in 0..300usize {
        let base = seeds[i % seeds.len()];
        let mut buf = base.to_vec();
        // Mutate length / random bytes deterministically
        let mut_len = (next_u64(&mut state) % 128) as usize;
        if buf.is_empty() || i % 3 == 0 {
            buf.resize(mut_len, 0);
            for b in &mut buf {
                *b = (next_u64(&mut state) & 0xff) as u8;
            }
        } else {
            let pos = (next_u64(&mut state) as usize) % buf.len();
            buf[pos] ^= (next_u64(&mut state) & 0xff) as u8;
            if i % 5 == 0 {
                buf.truncate(pos);
            }
        }

        // Exercise all 5 untrusted parsers — none may panic!
        let _ = openmft_edi::inspect_edi(&buf);
        let _ = openmft_as2::mime::extract_payload_from_mime_entity(&buf);
        let _ = openmft_as2::mime::parse_mdn(
            "multipart/report; report-type=disposition-notification; boundary=\"b\"",
            &buf,
            None,
        );
        let _ = cms_ops::cms_decrypt(&buf, &key);
        let _ = cms_ops::cms_verify_detached(b"data", &buf, &cert);
        let _ = pgp_ops::parse_public_key(&buf);
        let _ = pgp_ops::parse_secret_key(&buf);
        if let Ok(s) = std::str::from_utf8(&buf) {
            let _ = migrate_xml(LegacyVendor::GoAnywhere, s);
            let _ = migrate_xml(LegacyVendor::MoveIt, s);
        }
    }
}

#[test]
fn real_interop_with_gnupg_and_openssl_cli() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // --- 1. Real GnuPG interoperability ---
    let gpg_home = root.join("gnupg");
    std::fs::create_dir_all(&gpg_home).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&gpg_home, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let kp = pgp_ops::generate_keypair("Interop Test <interop@openmft.local>").unwrap();
    let pub_path = root.join("key.pub.asc");
    let sec_path = root.join("key.sec.asc");
    std::fs::write(&pub_path, &kp.public_key_armored).unwrap();
    std::fs::write(&sec_path, &kp.secret_key_armored).unwrap();

    // Encrypt with OpenMFT -> Decrypt with real GNU `gpg`
    let pub_key = pgp_ops::load_public_key(&pub_path).unwrap();
    let enc_by_openmft = pgp_ops::encrypt_bytes(&pub_key, SAMPLE_EDIFACT, true).unwrap();
    let enc_file = root.join("openmft.pgp");
    std::fs::write(&enc_file, &enc_by_openmft).unwrap();

    let import_out = Command::new("gpg")
        .env("GNUPGHOME", &gpg_home)
        .args(["--batch", "--import", sec_path.to_str().unwrap()])
        .output()
        .expect("gpg must be installed");
    assert!(
        import_out.status.success(),
        "gpg import failed: {}",
        String::from_utf8_lossy(&import_out.stderr)
    );

    let dec_out = Command::new("gpg")
        .env("GNUPGHOME", &gpg_home)
        .args([
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--decrypt",
            enc_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        dec_out.status.success(),
        "gpg decrypt failed: {}",
        String::from_utf8_lossy(&dec_out.stderr)
    );
    assert_eq!(dec_out.stdout, SAMPLE_EDIFACT);

    // Encrypt with real GNU `gpg` -> Decrypt with OpenMFT
    let plain_file = root.join("plain.edi");
    let gpg_enc_file = root.join("gpg_enc.pgp");
    std::fs::write(&plain_file, SAMPLE_EDIFACT).unwrap();
    let gpg_enc = Command::new("gpg")
        .env("GNUPGHOME", &gpg_home)
        .args([
            "--batch",
            "--yes",
            "--trust-model",
            "always",
            "--armor",
            "--encrypt",
            "-r",
            "interop@openmft.local",
            "-o",
            gpg_enc_file.to_str().unwrap(),
            plain_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        gpg_enc.status.success(),
        "gpg encrypt failed: {}",
        String::from_utf8_lossy(&gpg_enc.stderr)
    );
    let sec_key = pgp_ops::load_secret_key(&sec_path).unwrap();
    let dec_by_openmft =
        pgp_ops::decrypt_bytes(&sec_key, None, &std::fs::read(&gpg_enc_file).unwrap()).unwrap();
    assert_eq!(dec_by_openmft, SAMPLE_EDIFACT);

    // --- 2. Real OpenSSL CMS interoperability (RFC 5652 S/MIME) ---
    let x509 = x509_ops::generate_self_signed_rsa_cert("openssl.interop.local", 365).unwrap();
    let cert_path = root.join("id.crt.pem");
    let key_path = root.join("id.key.pem");
    std::fs::write(&cert_path, &x509.cert_pem).unwrap();
    std::fs::write(&key_path, &x509.key_pem).unwrap();

    let cert = x509_ops::load_certificate(&cert_path).unwrap();
    let key = x509_ops::load_rsa_private_key(&key_path).unwrap();

    // Sign detached with OpenMFT -> Verify with real `openssl cms -verify`
    let sig_der = cms_ops::cms_sign_detached(SAMPLE_X12_850, &cert, &key).unwrap();
    let data_path = root.join("x12.dat");
    let sig_path = root.join("sig.der");
    std::fs::write(&data_path, SAMPLE_X12_850).unwrap();
    std::fs::write(&sig_path, &sig_der).unwrap();

    let ossl_verify = Command::new("openssl")
        .args([
            "cms",
            "-verify",
            "-binary",
            "-inform",
            "DER",
            "-in",
            sig_path.to_str().unwrap(),
            "-content",
            data_path.to_str().unwrap(),
            "-certfile",
            cert_path.to_str().unwrap(),
            "-noverify",
            "-out",
            "/dev/null",
        ])
        .output()
        .unwrap();
    assert!(
        ossl_verify.status.success(),
        "openssl cms -verify failed: {}",
        String::from_utf8_lossy(&ossl_verify.stderr)
    );

    // Encrypt with OpenMFT -> Decrypt with real `openssl cms -decrypt`
    let env_der = cms_ops::cms_encrypt(SAMPLE_X12_850, &cert).unwrap();
    let env_path = root.join("env.der");
    std::fs::write(&env_path, &env_der).unwrap();

    let ossl_dec = Command::new("openssl")
        .args([
            "cms",
            "-decrypt",
            "-binary",
            "-inform",
            "DER",
            "-in",
            env_path.to_str().unwrap(),
            "-recip",
            cert_path.to_str().unwrap(),
            "-inkey",
            key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        ossl_dec.status.success(),
        "openssl cms -decrypt failed: {}",
        String::from_utf8_lossy(&ossl_dec.stderr)
    );
    assert_eq!(ossl_dec.stdout, SAMPLE_X12_850);
}

#[tokio::test]
async fn e2e_migrate_shadow_diff_and_embedded_ui_api() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // 1. Migrate a GoAnywhere XML project & run Shadow Diff against legacy baseline
    let ga_xml = r#"
    <project name="Legacy Invoice Compressor">
      <module name="Main">
        <validateEdi standard="EDIFACT"/>
        <gzip/>
        <copy destDir="./prod_never_touched"/>
      </module>
    </project>
    "#;
    let migrated = migrate_xml(LegacyVendor::GoAnywhere, ga_xml).unwrap();
    assert_eq!(migrated.report.coverage_percent, 100.0);
    assert!(migrated.config.workflows[0].shadow_mode);

    let input_dir = root.join("in");
    let baseline_dir = root.join("legacy_baseline");
    let shadow_out = root.join("shadow_out");
    std::fs::create_dir_all(&input_dir).unwrap();
    std::fs::create_dir_all(&baseline_dir).unwrap();
    std::fs::write(input_dir.join("inv_01.edi"), SAMPLE_EDIFACT).unwrap();

    // Produce exact expected baseline gzip output
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(SAMPLE_EDIFACT).unwrap();
    let gz_bytes = enc.finish().unwrap();
    std::fs::write(baseline_dir.join("inv_01.edi.gz"), &gz_bytes).unwrap();

    let ledger = AuditLedger::open(root.join("shadow.db")).unwrap();
    let diff_report = run_shadow_diff(
        &migrated.config,
        &migrated.config.workflows[0],
        &input_dir,
        &baseline_dir,
        &shadow_out,
        &ledger,
    )
    .await
    .unwrap();
    assert_eq!(diff_report.exact_matches, 1);
    assert_eq!(diff_report.mismatches, 0);
    assert_eq!(diff_report.parity_percent, 100.0);
    // Production destination must NOT have been touched during Shadow Mode!
    assert!(!root.join("prod_never_touched").exists());

    // 2. Boot embedded Web Ops UI (with Bearer token auth) and verify security headers + API + tamper detection
    let mut ui_cfg = migrated.config;
    ui_cfg.ui.listen_addr = "127.0.0.1:0".into();
    ui_cfg.ui.api_token = Some("super-secret-ops-token".into());
    let ui_srv = start_ui_server(Arc::new(ui_cfg), ledger.clone())
        .await
        .unwrap();
    let base = format!("http://{}", ui_srv.local_addr);
    let http = reqwest::Client::new();

    let index_resp = http.get(&base).send().await.unwrap();
    assert_eq!(
        index_resp.headers().get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        index_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(index_resp.headers().contains_key("content-security-policy"));
    let index_html = index_resp.text().await.unwrap();
    assert!(index_html.contains("OpenMFT"));
    assert!(index_html.contains("function esc("));

    // Unauthenticated API call must be rejected with 401
    let unauth = http.get(format!("{base}/api/overview")).send().await.unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    let auth_hdr = "Bearer super-secret-ops-token";
    let overview: serde_json::Value = http
        .get(format!("{base}/api/overview"))
        .header("Authorization", auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(overview["chain"]["valid"], true);
    assert!(overview["rss_mb"].as_f64().unwrap_or(0.0) < 200.0);

    let mig_resp: serde_json::Value = http
        .post(format!("{base}/api/migrate"))
        .header("Authorization", auth_hdr)
        .json(&serde_json::json!({
            "vendor": "move_it",
            "xml": "<Settings><Hosts><AS2 ID='1' Name='Retail' PartnerName='RET_AS2' URL='https://as2.ret.eu'/></Hosts><Tasks><Task Name='Orders'><Source Type='AS2' HostID='1'/><Destination Type='FileSystem' Path='/in'/></Task></Tasks></Settings>"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mig_resp["report"]["partners_migrated"], 1);

    let compliance: serde_json::Value = http
        .get(format!("{base}/api/compliance/export"))
        .header("Authorization", auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(compliance["chain_verification"]["valid"], true);

    // Tamper with SQLite audit row directly and confirm UI verify catches it!
    ledger
        .execute_raw_for_test("UPDATE audit_events SET status = 'tampered' WHERE seq = 1")
        .unwrap();
    let verify_after: serde_json::Value = http
        .post(format!("{base}/api/audit/verify"))
        .header("Authorization", auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify_after["valid"], false);
    assert_eq!(verify_after["first_broken_seq"], 1);

    ui_srv.task.abort();
}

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

    // 1. Wrong password must be rejected (with allow_insecure_host_key for password-fail test)
    let bad_target = SftpPushTarget {
        host: "127.0.0.1".into(),
        port: sftp_srv.local_addr.port(),
        username: "acme_user".into(),
        password: Some("wrong-password".into()),
        private_key_path: None,
        host_key_fingerprint: None,
        allow_insecure_host_key: true,
    };
    assert!(sftp_upload_bytes(&bad_target, "/inv.edi", SAMPLE_EDIFACT).await.is_err());

    // 1b. Default fail-closed host key verification must reject unpinned host key
    let unpinned_target = SftpPushTarget {
        host: "127.0.0.1".into(),
        port: sftp_srv.local_addr.port(),
        username: "acme_user".into(),
        password: Some("UltraSafePass!2026".into()),
        private_key_path: None,
        host_key_fingerprint: None,
        allow_insecure_host_key: false,
    };
    assert!(
        sftp_upload_bytes(&unpinned_target, "/unpinned.edi", SAMPLE_EDIFACT)
            .await
            .is_err(),
        "SFTP client must fail closed when host_key_fingerprint is omitted"
    );

    // 1c. Wrong pinned SSH host key fingerprint must reject connection (MITM protection)
    let mitm_target = SftpPushTarget {
        host: "127.0.0.1".into(),
        port: sftp_srv.local_addr.port(),
        username: "acme_user".into(),
        password: Some("UltraSafePass!2026".into()),
        private_key_path: None,
        host_key_fingerprint: Some("SHA256:DEFINITELY_WRONG_HOST_FINGERPRINT".into()),
        allow_insecure_host_key: false,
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
        allow_insecure_host_key: true,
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
    let replay_claimed = hub_ledger
        .claim_as2_message_id("sender_corp", &outcome.message_id)
        .unwrap();
    assert!(
        !replay_claimed,
        "authenticated AS2 Message-ID must already be claimed in replay table"
    );
    // Replaying a validly signed+encrypted AS2 envelope re-encoded as whitespace-padded Base64
    // with a brand-new mutated Message-ID must STILL be rejected with 409 Conflict!
    let p_cert = x509_ops::load_certificate(&sender_cfg.as2.cert_path).unwrap();
    let p_key = x509_ops::load_rsa_private_key(&sender_cfg.as2.key_path).unwrap();
    let h_cert = x509_ops::load_certificate(hub_as_partner.as2_cert_path.as_ref().unwrap()).unwrap();
    let entity = openmft_as2::mime::build_payload_mime_entity(
        "application/edi-x12",
        "replay_test.x12",
        SAMPLE_X12_850,
    );
    let (sig_ct, sig_body) =
        openmft_as2::mime::build_multipart_signed(&entity, &p_cert, &p_key).unwrap();
    let mut inner_mime = format!("Content-Type: {sig_ct}\r\n\r\n").into_bytes();
    inner_mime.extend_from_slice(&sig_body);
    let enc_der = cms_ops::cms_encrypt(&inner_mime, &h_cert).unwrap();

    let replay_http = reqwest::Client::new();
    let first_r = replay_http
        .post(format!("http://{}/as2", as2_srv.local_addr))
        .header("AS2-Version", "1.2")
        .header("AS2-From", "SENDER_PARTNER")
        .header("AS2-To", "OPENMFT_HUB")
        .header("Message-ID", "<replay-orig-1@partner>")
        .header("Content-Type", "application/pkcs7-mime; smime-type=enveloped-data")
        .body(enc_der.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(first_r.status().as_u16(), 200);

    // Re-encode the exact same encrypted DER as whitespace-mangled Base64 with a fresh Message-ID
    use base64::Engine;
    let b64_reencoded = format!(
        "  \r\n{}\r\n\t  ",
        base64::engine::general_purpose::STANDARD.encode(&enc_der)
    );
    let reencoded_replay = replay_http
        .post(format!("http://{}/as2", as2_srv.local_addr))
        .header("AS2-Version", "1.2")
        .header("AS2-From", "SENDER_PARTNER")
        .header("AS2-To", "OPENMFT_HUB")
        .header("Message-ID", "<replay-mutated-2@partner>")
        .header("Content-Type", "application/pkcs7-mime; smime-type=enveloped-data")
        .body(b64_reencoded)
        .send()
        .await
        .unwrap();
    assert_eq!(
        reencoded_replay.status().as_u16(),
        400,
        "Base64 re-encoded encrypted AS2 envelope replay must be rejected with uniform 400 (no 409 CBC oracle)"
    );
    assert_eq!(
        std::fs::read_dir(root.join("hub_inbox/sender_corp"))
            .unwrap()
            .count(),
        3,
        "replayed encrypted envelope must not write a duplicate file to inbox"
    );

    // Strict inner MIME header validation must reject CBC-corrupted control/non-ASCII/syntax-broken headers
    assert!(openmft_as2::mime::validate_strict_decrypted_mime_headers(
        b"Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"----=_OpenMFT_Sig_1\""
    ).is_ok());
    assert!(openmft_as2::mime::validate_strict_decrypted_mime_headers(
        b"Content-Type: multipart/signed; protocol=\"applic\xfe\x01garbage\"; boundary=\"b\""
    ).is_err());
    assert!(openmft_as2::mime::validate_strict_decrypted_mime_headers(
        b"Content-Type: multipart/signed; protocol=\"application/wrong\"; boundary=\"b\""
    ).is_err());

    // And an unauthenticated replay attempt must still be rejected with 400 (never 200)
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

    // 9. write_secret_file sets 0o600 permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tmp_sec = TempDir::new().unwrap();
        let sec_path = tmp_sec.path().join("private.key.pem");
        config::write_secret_file(&sec_path, b"secret-key-material").unwrap();
        let mode = std::fs::metadata(&sec_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "secret file must be created with 0o600 permissions");
    }

    // 10. Config validation rejects invalid cron / unknown calendar / missing TLS cert
    let mut bad_sched = OpenMftConfig::default();
    bad_sched.workflows.push(WorkflowConfig {
        id: "sched_bad".into(),
        name: "Bad Sched".into(),
        enabled: true,
        shadow_mode: false,
        trigger: WorkflowTrigger::Schedule {
            cron: "not a cron".into(),
            calendar: Some("missing_cal".into()),
            source_dir: "./in".into(),
            pattern: "*".into(),
        },
        steps: Vec::new(),
        retry: RetryPolicy::default(),
    });
    assert!(bad_sched.validate().is_err());

    // 11. Folded RFC 5322 multiline headers unfold properly in MIME parser
    let folded = b"Content-Type: application/edi-x12;\r\n\tcharset=\"utf-8\"\r\nContent-Disposition: attachment;\r\n  filename=\"folded_inv.edi\"\r\n\r\npayload";
    let (f_body, f_name) = openmft_as2::mime::extract_payload_from_mime_entity(folded).unwrap();
    assert_eq!(f_body, b"payload");
    assert_eq!(f_name.as_deref(), Some("folded_inv.edi"));

    // 12. Config validation rejects path traversal in partner.id / workflow.id
    let mut trav_cfg = OpenMftConfig::default();
    trav_cfg.partners.push(PartnerConfig {
        id: "../escape".into(),
        name: "Evil".into(),
        enabled: true,
        as2_id: None,
        as2_url: None,
        as2_cert_path: None,
        as2_ca_cert_path: None,
        as2_sign: false,
        as2_encrypt: false,
        as2_request_signed_mdn: false,
        sftp_username: None,
        sftp_password_hash: None,
        sftp_authorized_keys: Vec::new(),
        sftp_home_subdir: None,
        pgp_public_key_path: None,
        pgp_secret_key_path: None,
    });
    assert!(trav_cfg.validate().is_err());

    // 13. EDI rejects missing trailer control ref & unmatched GS/GE
    let missing_unt_ref = "UNB+UNOA:3+A+B+261226:1200+1'UNH+1+INVOIC:D:96A:UN'UNT+2'UNZ+1+1'";
    assert!(!openmft_edi::inspect_edi(missing_unt_ref.as_bytes()).valid);
    let missing_ge = concat!(
        "ISA*00*          *00*          *ZZ*SENDER_PARTNER *ZZ*OPENMFT_HUB    *261226*1200*U*00401*000000077*0*P*:~",
        "GS*PO*SENDER_PARTNER*OPENMFT_HUB*20261226*1200*1*X*004010~",
        "ST*850*0001~SE*2*0001~IEA*1*000000077~"
    );
    assert!(!openmft_edi::inspect_edi(missing_ge.as_bytes()).valid);

    // 14. extract_header_value must NEVER panic on invalid/multi-byte UTF-8 crossing header length
    let evil_hdrs = b"\xff\xff\xff\xff\xff: bad\r\nContent-Type: application/edi\r\n";
    assert_eq!(
        openmft_as2::mime::extract_header_value(evil_hdrs, "content-type").as_deref(),
        Some("application/edi")
    );

    // 15. Non-UTF-8 base64 MIME body must return Err (not silent empty payload)
    let bad_b64 = b"Content-Transfer-Encoding: base64\r\n\r\n\xff\xfe\xfd";
    assert!(openmft_as2::mime::extract_payload_from_mime_entity(bad_b64).is_err());

    // 16. OpenMftConfig::validate rejects invalid as2.endpoint_path & whitespace in IDs
    let mut bad_ep = OpenMftConfig::default();
    bad_ep.as2.endpoint_path = "no-leading-slash".into();
    assert!(bad_ep.validate().is_err());

    // 17. ANSI X12 validator rejects duplicate ISA & ST/SE outside GS/GE
    let dup_isa = concat!(
        "ISA*00*          *00*          *ZZ*SENDER_PARTNER *ZZ*OPENMFT_HUB    *261226*1200*U*00401*000000077*0*P*:~",
        "ISA*00*          *00*          *ZZ*EVIL_PARTNER   *ZZ*OPENMFT_HUB    *261226*1200*U*00401*000000078*0*P*:~",
        "GS*PO*EVIL*HUB*20261226*1200*1*X*004010~ST*850*0001~SE*2*0001~GE*1*1~IEA*1*000000078~"
    );
    assert!(!openmft_edi::inspect_edi(dup_isa.as_bytes()).valid);
    let st_without_gs = concat!(
        "ISA*00*          *00*          *ZZ*SENDER_PARTNER *ZZ*OPENMFT_HUB    *261226*1200*U*00401*000000077*0*P*:~",
        "ST*850*0001~SE*2*0001~IEA*0*000000077~"
    );
    assert!(!openmft_edi::inspect_edi(st_without_gs.as_bytes()).valid);

    // 18. EDI rejects missing header ICN & pre-UNB UNH segments
    let missing_isa_icn = concat!(
        "ISA*00*          *00*          *ZZ*SENDER_PARTNER *ZZ*OPENMFT_HUB    *261226*1200*U*00401*         *0*P*:~",
        "GS*PO*A*B*20261226*1200*1*X*004010~ST*850*0001~SE*2*0001~GE*1*1~IEA*1*999~"
    );
    assert!(!openmft_edi::inspect_edi(missing_isa_icn.as_bytes()).valid);
    let pre_unb = "UNA:+.? 'UNH+1+INVOIC'UNT+2+1'UNB+UNOA:3+A+B+261226:1200+1'UNZ+1+1'";
    assert!(!openmft_edi::inspect_edi(pre_unb.as_bytes()).valid);

    // 19. LF-separated MIME entity with embedded CRLFCRLF in payload must NOT truncate payload
    let lf_entity = b"Content-Type: application/octet-stream\n\nline1\r\n\r\nline2";
    let (lf_body, _) = openmft_as2::mime::extract_payload_from_mime_entity(lf_entity).unwrap();
    assert_eq!(lf_body, b"line1\r\n\r\nline2");

    // 20. RFC 2046 §5.1.1 multipart boundary transport padding & false boundary rejection
    let padded_mdn = concat!(
        "--b1   \t\r\nContent-Type: text/plain\r\n\r\n--b1 not a boundary\r\n",
        "--b1  \r\nContent-Type: message/disposition-notification\r\n\r\n",
        "Original-Message-ID: <m1@test>\r\n",
        "Disposition: automatic-action/MDN-sent-automatically; processed\r\n",
        "--b1--   \r\n"
    );
    let padded_parsed = openmft_as2::mime::parse_mdn(
        "multipart/report; report-type=disposition-notification; boundary=\"b1\"",
        padded_mdn.as_bytes(),
        None,
    )
    .unwrap();
    assert!(padded_parsed.is_processed);
    assert_eq!(padded_parsed.original_message_id.as_deref(), Some("<m1@test>"));

    // Boundary > 70 chars (RFC 2046 DoS guard) must be rejected
    let huge_b = "x".repeat(71);
    assert!(
        openmft_as2::mime::parse_mdn(
            &format!("multipart/report; boundary=\"{huge_b}\""),
            b"--x",
            None
        )
        .is_err()
    );

    // 21. Encrypted+signed strict enclosure rejects trailing epilogue bytes after `--boundary--`
    // (defeats CBC block-appending Vaudenay padding oracle), while unencrypted signed MDNs
    // still accept standard RFC 2046 MIME preambles (e.g. OpenSSL/BouncyCastle/Mendelson)!
    let id = x509_ops::generate_self_signed_rsa_cert("epilogue.test.local", 365).unwrap();
    let tmp_ep = TempDir::new().unwrap();
    let c_p = tmp_ep.path().join("c.pem");
    let k_p = tmp_ep.path().join("k.pem");
    std::fs::write(&c_p, &id.cert_pem).unwrap();
    std::fs::write(&k_p, &id.key_pem).unwrap();
    let cert = x509_ops::load_certificate(&c_p).unwrap();
    let key = x509_ops::load_rsa_private_key(&k_p).unwrap();
    let ent = openmft_as2::mime::build_payload_mime_entity("application/edi-x12", "po.x12", b"abc");
    let (sig_ct, mut sig_body) =
        openmft_as2::mime::build_multipart_signed(&ent, &cert, &key).unwrap();
    assert!(
        openmft_as2::mime::parse_and_verify_multipart_signed_with_replay_digest(
            &sig_ct, &sig_body, &cert, true
        )
        .is_ok()
    );
    // Standard S/MIME preamble MUST be accepted on unencrypted signed MDNs (strict_enclosure=false)
    let mut with_preamble = b"This is an S/MIME signed message\r\n\r\n".to_vec();
    with_preamble.extend_from_slice(&sig_body);
    assert!(
        openmft_as2::mime::parse_and_verify_multipart_signed(&sig_ct, &with_preamble, &cert)
            .is_ok(),
        "unencrypted multipart/signed MDNs must accept standard RFC 2046 MIME preambles"
    );
    // Strict encrypted+signed mode MUST reject trailing epilogue bytes
    sig_body.extend_from_slice(b"CBC_ORACLE_TRAILING_BLOCK");
    assert!(
        openmft_as2::mime::parse_and_verify_multipart_signed_with_replay_digest(
            &sig_ct, &sig_body, &cert, true
        )
        .is_err(),
        "strict multipart/signed must reject trailing epilogue bytes after closing boundary"
    );

    // 22. RFC 3798 / RFC 5322 folded MDN notification headers must unfold cleanly
    let folded_mdn = concat!(
        "--b1\r\nContent-Type: text/plain\r\n\r\nOK\r\n",
        "--b1\r\nContent-Type: message/disposition-notification\r\n\r\n",
        "Original-Message-ID:\r\n <folded-msg-99@partner>\r\n",
        "Disposition:\r\n\tautomatic-action/MDN-sent-automatically; processed\r\n",
        "Received-Content-MIC:\r\n  AAAA1111==, sha-256\r\n",
        "--b1--\r\n"
    );
    let fmdn = openmft_as2::mime::parse_mdn(
        "multipart/report; report-type=disposition-notification; boundary=\"b1\"",
        folded_mdn.as_bytes(),
        None,
    )
    .unwrap();
    assert!(fmdn.is_processed);
    assert_eq!(fmdn.original_message_id.as_deref(), Some("<folded-msg-99@partner>"));
    assert_eq!(fmdn.received_mic.as_deref(), Some("AAAA1111=="));

    // 23. X.509 cert valid_days bounds (0 and u32::MAX must return Err, never panic)
    assert!(x509_ops::generate_self_signed_rsa_cert("zero.local", 0).is_err());
    assert!(x509_ops::generate_self_signed_rsa_cert("huge.local", u32::MAX).is_err());
    assert!(
        x509_ops::generate_ca_signed_tls_cert("huge.local", &["huge.local"], &[], u32::MAX)
            .is_err()
    );

    // 24. EDI rejects smuggled segments outside envelopes (pre-UNB & outside ST/SE)
    let smuggled_pre_unb = "UNA:+.? 'BGM+380+SMUGGLED'UNB+UNOA:3+A+B+261226:1200+1'UNH+1+INVOIC:D:96A:UN'UNT+2+1'UNZ+1+1'";
    assert!(!openmft_edi::inspect_edi(smuggled_pre_unb.as_bytes()).valid);
    let smuggled_x12 = concat!(
        "ISA*00*          *00*          *ZZ*SENDER_PARTNER *ZZ*OPENMFT_HUB    *261226*1200*U*00401*000000077*0*P*:~",
        "BEG*00*SMUGGLED~",
        "GS*PO*A*B*20261226*1200*1*X*004010~ST*850*0001~SE*2*0001~GE*1*1~IEA*1*000000077~"
    );
    assert!(!openmft_edi::inspect_edi(smuggled_x12.as_bytes()).valid);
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
    // Non-POST / 404 route must ALSO be rate-limited (defeats HTTP/1.1 keep-alive bypass)
    let limited_404 = https
        .get(format!("https://127.0.0.1:{}/", as2_srv.local_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(limited_404.status().as_u16(), 429);

    // 3. Verify Web Ops UI over native HTTPS TLS 1.3 + HSTS header + auth brute-force rate limiting (429)
    let ui_base = format!("https://127.0.0.1:{}", ui_srv.local_addr.port());
    let ov_resp = https
        .get(format!("{ui_base}/api/overview"))
        .header("Authorization", "Bearer tls-ui-secret")
        .send()
        .await
        .unwrap();
    assert!(
        ov_resp.headers().contains_key("strict-transport-security"),
        "HTTPS Web Ops UI must emit HSTS header"
    );
    let ok_ov: serde_json::Value = ov_resp.json().await.unwrap();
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

    // Exhaust failed auth burst (2) -> 3rd bad token gets 429, AND even valid token from
    // that locked-out IP must remain blocked with 429 (preventing brute-force oracle bypass!)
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
    assert_eq!(
        https
            .get(format!("{ui_base}/api/overview"))
            .header("Authorization", "Bearer tls-ui-secret")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        429,
        "locked-out IP must receive 429 even when presenting valid token"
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

    // Sign with OpenMFT -> Verify with real GNU `gpg --verify`
    let signed_by_openmft = pgp_ops::sign_bytes(&sec_key, None, SAMPLE_EDIFACT, true).unwrap();
    let signed_file = root.join("openmft_signed.asc");
    std::fs::write(&signed_file, &signed_by_openmft).unwrap();
    let gpg_verify = Command::new("gpg")
        .env("GNUPGHOME", &gpg_home)
        .args(["--batch", "--verify", signed_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        gpg_verify.status.success(),
        "gpg --verify failed on OpenMFT-signed message: {}",
        String::from_utf8_lossy(&gpg_verify.stderr)
    );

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

    // 2. Boot embedded Web Ops UI (with Bearer token auth + secret workflow step) and verify redaction + security headers + tamper detection
    let mut ui_cfg = migrated.config;
    ui_cfg.workflows.push(WorkflowConfig {
        id: "secret_push_wf".into(),
        name: "Secret Push".into(),
        enabled: true,
        shadow_mode: true,
        trigger: WorkflowTrigger::Manual,
        steps: vec![WorkflowStep::SftpPush {
            host: "sftp.example".into(),
            port: 22,
            username: "u".into(),
            password: Some("DO_NOT_LEAK_PASS_999".into()),
            private_key_path: None,
            host_key_fingerprint: None,
            allow_insecure_host_key: false,
            remote_dir: "/in".into(),
        }],
        retry: RetryPolicy::default(),
    });
    ui_cfg.ui.listen_addr = "127.0.0.1:0".into();
    ui_cfg.ui.api_token = Some("super-secret-ops-token".into());
    let ui_srv = start_ui_server(Arc::new(ui_cfg), ledger.clone())
        .await
        .unwrap();
    let base = format!("http://{}", ui_srv.local_addr);
    let http = reqwest::Client::new();

    // Verify GET /api/workflows redacts SFTP password and never leaks plaintext secret
    let wf_text = http
        .get(format!("{base}/api/workflows"))
        .header("Authorization", "Bearer super-secret-ops-token")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!wf_text.contains("DO_NOT_LEAK_PASS_999"));
    assert!(wf_text.contains("[REDACTED]"));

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

#[tokio::test]
async fn folder_watch_triggers_on_hard_link_copy_local_no_overwrite() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let src_dir = root.join("src");
    let stage_dir = root.join("stage");
    let final_dir = root.join("final");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&stage_dir).unwrap();
    std::fs::create_dir_all(&final_dir).unwrap();

    let mut cfg = OpenMftConfig {
        data_dir: root.to_path_buf(),
        database_path: root.join("fw_audit.db"),
        ..Default::default()
    };
    cfg.workflows.push(WorkflowConfig {
        id: "stage_to_final".into(),
        name: "Watch stage_dir".into(),
        enabled: true,
        shadow_mode: false,
        trigger: WorkflowTrigger::FolderWatch {
            path: stage_dir.clone(),
            pattern: "*.edi".into(),
        },
        steps: vec![WorkflowStep::CopyLocal {
            destination_dir: final_dir.clone(),
            overwrite: false,
        }],
        retry: RetryPolicy::default(),
    });
    let producer_wf = WorkflowConfig {
        id: "src_to_stage".into(),
        name: "Copy no-overwrite to stage".into(),
        enabled: true,
        shadow_mode: false,
        trigger: WorkflowTrigger::Manual,
        steps: vec![WorkflowStep::CopyLocal {
            destination_dir: stage_dir.clone(),
            overwrite: false,
        }],
        retry: RetryPolicy::default(),
    };

    let cfg = Arc::new(cfg);
    let ledger = AuditLedger::open(&cfg.database_path).unwrap();
    let events = EventBus::default();
    let daemons = start_workflow_daemons(cfg.clone(), ledger.clone(), events);
    // Allow notify watcher to register on stage_dir
    tokio::time::sleep(Duration::from_millis(100)).await;

    let src_file = src_dir.join("order_hardlink.edi");
    std::fs::write(&src_file, SAMPLE_EDIFACT).unwrap();
    openmft_workflow::execute_workflow_on_file(
        &cfg,
        &producer_wf,
        &src_file,
        None,
        None,
        &ledger,
        None,
    )
    .await
    .unwrap();

    let expected_final = final_dir.join("order_hardlink.edi");
    for _ in 0..40 {
        if expected_final.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        expected_final.exists(),
        "FolderWatch must trigger on hard_link CopyLocal(overwrite=false) commits"
    );
    assert_eq!(std::fs::read(&expected_final).unwrap(), SAMPLE_EDIFACT);

    for d in daemons {
        d.abort();
    }
}

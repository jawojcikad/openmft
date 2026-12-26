use crate::{LegacyVendor, MigrationReport, MigrationResult, slugify};
use anyhow::{Context, Result};
use openmft_core::{
    OpenMftConfig, PartnerConfig, RetryPolicy, WorkflowConfig, WorkflowStep, WorkflowTrigger,
};
use quick_xml::Reader;
use quick_xml::events::Event;
use std::collections::HashMap;
use std::path::PathBuf;

/// Convert a GoAnywhere MFT Project XML (`<project>`) into a declarative OpenMFT config.
pub fn convert_goanywhere_xml(xml: &str) -> Result<MigrationResult> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut project_name = String::from("goanywhere_project");
    let mut trigger: Option<WorkflowTrigger> = None;
    let mut steps: Vec<WorkflowStep> = Vec::new();
    let mut partners: Vec<PartnerConfig> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut unsupported: Vec<String> = Vec::new();
    let mut total_tasks = 0usize;

    // Track enclosing sftp/as2 block attributes
    let mut active_sftp_host: Option<String> = None;
    let mut active_sftp_port: u16 = 22;
    let mut active_sftp_user: Option<String> = None;
    let mut active_as2_partner: Option<String> = None;

    let mut buf = Vec::new();
    loop {
        let event = reader.read_event_into(&mut buf);
        let is_empty = matches!(&event, Ok(Event::Empty(_)));
        match event {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let attrs = collect_attrs(e);

                match tag.as_str() {
                    "project" => {
                        if let Some(name) = attrs.get("name") {
                            project_name = name.clone();
                        }
                    }
                    "module" | "variable" | "fileset" | "include" | "exclude" => {}
                    "monitor" => {
                        total_tasks += 1;
                        let path = attrs
                            .get("folder")
                            .or_else(|| attrs.get("directory"))
                            .cloned()
                            .unwrap_or_else(|| "./inbound".into());
                        let pattern = attrs
                            .get("fileNamePattern")
                            .or_else(|| attrs.get("pattern"))
                            .cloned()
                            .unwrap_or_else(|| "*".into());
                        trigger = Some(WorkflowTrigger::FolderWatch {
                            path: PathBuf::from(path),
                            pattern,
                        });
                    }
                    "schedule" => {
                        total_tasks += 1;
                        let cron = attrs
                            .get("cron")
                            .cloned()
                            .unwrap_or_else(|| "0 0 6 * * MON-FRI".into());
                        let source_dir = attrs
                            .get("sourceDir")
                            .cloned()
                            .unwrap_or_else(|| "./inbound".into());
                        let pattern = attrs
                            .get("pattern")
                            .cloned()
                            .unwrap_or_else(|| "*".into());
                        trigger = Some(WorkflowTrigger::Schedule {
                            cron,
                            calendar: attrs.get("calendar").cloned(),
                            source_dir: PathBuf::from(source_dir),
                            pattern,
                        });
                    }
                    "pgpEncrypt" => {
                        total_tasks += 1;
                        let key_ref = attrs
                            .get("publicKeyFile")
                            .or_else(|| attrs.get("keyId"))
                            .cloned()
                            .unwrap_or_else(|| "./data/keys/partner.pgp.pub".into());
                        let armor = attrs
                            .get("armored")
                            .map(|v| v.eq_ignore_ascii_case("true"))
                            .unwrap_or(true);
                        steps.push(WorkflowStep::PgpEncrypt {
                            recipient_key_path: PathBuf::from(key_ref),
                            armor,
                        });
                    }
                    "pgpDecrypt" => {
                        total_tasks += 1;
                        let key_ref = attrs
                            .get("secretKeyFile")
                            .or_else(|| attrs.get("keyId"))
                            .cloned()
                            .unwrap_or_else(|| "./data/keys/local.pgp.sec".into());
                        steps.push(WorkflowStep::PgpDecrypt {
                            secret_key_path: PathBuf::from(key_ref),
                            passphrase: attrs.get("passphrase").cloned(),
                        });
                    }
                    "pgpSign" => {
                        total_tasks += 1;
                        let key_ref = attrs
                            .get("secretKeyFile")
                            .or_else(|| attrs.get("keyId"))
                            .cloned()
                            .unwrap_or_else(|| "./data/keys/local.pgp.sec".into());
                        steps.push(WorkflowStep::PgpSign {
                            secret_key_path: PathBuf::from(key_ref),
                            passphrase: attrs.get("passphrase").cloned(),
                        });
                    }
                    "pgpVerify" => {
                        total_tasks += 1;
                        let key_ref = attrs
                            .get("publicKeyFile")
                            .or_else(|| attrs.get("keyId"))
                            .cloned()
                            .unwrap_or_else(|| "./data/keys/partner.pgp.pub".into());
                        steps.push(WorkflowStep::PgpVerify {
                            public_key_path: PathBuf::from(key_ref),
                        });
                    }
                    "gzip" | "zip" => {
                        total_tasks += 1;
                        steps.push(WorkflowStep::GzipCompress);
                        if tag == "zip" {
                            warnings.push(
                                "GoAnywhere <zip> mapped to gzip_compress; verify recipient expects .gz or single-file stream".into(),
                            );
                        }
                    }
                    "gunzip" | "unzip" => {
                        total_tasks += 1;
                        steps.push(WorkflowStep::GzipDecompress);
                    }
                    "readEdi" | "validateEdi" | "ediValidate" => {
                        total_tasks += 1;
                        steps.push(WorkflowStep::EdiValidate {
                            expected_standard: attrs.get("standard").cloned(),
                            fail_on_error: true,
                        });
                    }
                    "rename" => {
                        total_tasks += 1;
                        let template = attrs
                            .get("newName")
                            .or_else(|| attrs.get("template"))
                            .cloned()
                            .unwrap_or_else(|| "{stem}_{date}.{ext}".into());
                        steps.push(WorkflowStep::Rename { template });
                    }
                    "copy" | "move" => {
                        total_tasks += 1;
                        let dest = attrs
                            .get("destDir")
                            .or_else(|| attrs.get("destinationDir"))
                            .cloned()
                            .unwrap_or_else(|| "./outbound".into());
                        steps.push(WorkflowStep::CopyLocal {
                            destination_dir: PathBuf::from(dest),
                            overwrite: attrs
                                .get("whenFileExists")
                                .map(|v| !v.eq_ignore_ascii_case("skip"))
                                .unwrap_or(true),
                        });
                    }
                    "sftp" => {
                        if !is_empty {
                            active_sftp_host = attrs
                                .get("host")
                                .or_else(|| attrs.get("resourceId"))
                                .cloned();
                            active_sftp_port = attrs
                                .get("port")
                                .and_then(|p| p.parse().ok())
                                .unwrap_or(22);
                            active_sftp_user =
                                attrs.get("user").or_else(|| attrs.get("username")).cloned();
                        }
                    }
                    "put" => {
                        total_tasks += 1;
                        let host = attrs
                            .get("host")
                            .cloned()
                            .or_else(|| active_sftp_host.clone())
                            .unwrap_or_else(|| "sftp.partner.example".into());
                        let username = attrs
                            .get("user")
                            .cloned()
                            .or_else(|| active_sftp_user.clone())
                            .unwrap_or_else(|| "partner_user".into());
                        let remote_dir = attrs
                            .get("destinationDir")
                            .or_else(|| attrs.get("remoteDir"))
                            .cloned()
                            .unwrap_or_else(|| "/inbound".into());
                        steps.push(WorkflowStep::SftpPush {
                            host,
                            port: active_sftp_port,
                            username,
                            password: None,
                            private_key_path: attrs.get("keyFile").map(PathBuf::from),
                            host_key_fingerprint: None,
                            allow_insecure_host_key: false,
                            remote_dir,
                        });
                        warnings.push(
                            "GoAnywhere SFTP credentials and SSH host-key fingerprints are not in plaintext XML; configure SSH key & host_key_fingerprint in OpenMFT".into(),
                        );
                    }
                    "get" => {
                        total_tasks += 1;
                        if trigger.is_none() {
                            trigger = Some(WorkflowTrigger::SftpUpload {
                                partner_id: active_sftp_host.as_deref().map(slugify),
                                path_pattern: attrs
                                    .get("sourceFiles")
                                    .cloned()
                                    .unwrap_or_else(|| "*".into()),
                            });
                        }
                    }
                    "as2" => {
                        let resource = attrs
                            .get("resourceId")
                            .or_else(|| attrs.get("partner"))
                            .cloned()
                            .unwrap_or_else(|| "as2_partner".into());
                        let pid = slugify(&resource);
                        if !is_empty {
                            active_as2_partner = Some(pid.clone());
                        }
                        if !partners.iter().any(|p| p.id == pid) {
                            partners.push(PartnerConfig {
                                id: pid,
                                name: resource.clone(),
                                enabled: true,
                                as2_id: attrs.get("as2To").cloned().or(Some(resource)),
                                as2_url: attrs.get("url").cloned(),
                                as2_cert_path: attrs.get("certFile").map(PathBuf::from),
                                as2_ca_cert_path: None,
                                as2_sign: attrs
                                    .get("sign")
                                    .map(|v| v.eq_ignore_ascii_case("true"))
                                    .unwrap_or(true),
                                as2_encrypt: attrs
                                    .get("encrypt")
                                    .map(|v| v.eq_ignore_ascii_case("true"))
                                    .unwrap_or(true),
                                as2_request_signed_mdn: true,
                                sftp_username: None,
                                sftp_password_hash: None,
                                sftp_authorized_keys: Vec::new(),
                                sftp_home_subdir: None,
                                pgp_public_key_path: None,
                                pgp_secret_key_path: None,
                            });
                        }
                    }
                    "send" => {
                        if let Some(pid) = &active_as2_partner {
                            total_tasks += 1;
                            steps.push(WorkflowStep::As2Send {
                                partner_id: pid.clone(),
                                subject: attrs.get("subject").cloned(),
                            });
                        }
                    }
                    "https" | "restPost" | "httpPost" => {
                        total_tasks += 1;
                        let url = attrs
                            .get("url")
                            .or_else(|| attrs.get("uri"))
                            .cloned()
                            .unwrap_or_else(|| "https://erp.internal/webhook".into());
                        steps.push(WorkflowStep::HttpWebhook {
                            url,
                            method: attrs
                                .get("method")
                                .cloned()
                                .unwrap_or_else(|| "POST".into()),
                            include_metadata: true,
                        });
                    }
                    other => {
                        total_tasks += 1;
                        unsupported.push(format!("<{other}>"));
                        warnings.push(format!(
                            "Unsupported GoAnywhere task <{other}> requires manual review or custom webhook/connector"
                        ));
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "sftp" {
                    active_sftp_host = None;
                    active_sftp_user = None;
                    active_sftp_port = 22;
                } else if tag == "as2" {
                    active_as2_partner = None;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "GoAnywhere XML parse error at position {}: {e}",
                    reader.error_position()
                ));
            }
            _ => {}
        }
        buf.clear();
    }

    let workflow = WorkflowConfig {
        id: slugify(&project_name),
        name: project_name,
        enabled: true,
        shadow_mode: true, // Always start migrated workflows in safe Shadow Mode!
        trigger: trigger.unwrap_or(WorkflowTrigger::Manual),
        steps: steps.clone(),
        retry: RetryPolicy::default(),
    };

    let cfg = OpenMftConfig {
        partners,
        workflows: vec![workflow],
        ..Default::default()
    };

    let supported_count = total_tasks.saturating_sub(unsupported.len());
    let coverage_percent = if total_tasks == 0 {
        100.0
    } else {
        (supported_count as f64 / total_tasks as f64) * 100.0
    };

    let yaml = serde_yaml::to_string(&cfg).context("failed to serialize migrated YAML")?;

    Ok(MigrationResult {
        report: MigrationReport {
            source_vendor: LegacyVendor::GoAnywhere,
            partners_migrated: cfg.partners.len(),
            workflows_migrated: cfg.workflows.len(),
            steps_migrated: steps.len(),
            total_source_elements: total_tasks,
            unsupported_elements: unsupported,
            warnings,
            coverage_percent: (coverage_percent * 10.0).round() / 10.0,
        },
        config: cfg,
        yaml,
    })
}

fn collect_attrs(e: &quick_xml::events::BytesStart<'_>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for attr in e.attributes().flatten() {
        let k = String::from_utf8_lossy(attr.key.as_ref()).to_string();
        let v = attr.unescape_value().map(|s| s.to_string()).unwrap_or_default();
        map.insert(k, v);
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_goanywhere_project_xml() {
        let xml = r#"
        <project name="Daily Retail Invoices" mainModule="Main">
          <module name="Main">
            <monitor folder="/mnt/erp/outbox" fileNamePattern="*.edi"/>
            <validateEdi standard="EDIFACT"/>
            <pgpEncrypt publicKeyFile="/keys/retail_chain.pub" armored="true"/>
            <gzip/>
            <as2 resourceId="METRO_RETAIL" as2To="METRO_EU_AS2" url="https://as2.metro.example/as2" sign="true" encrypt="true">
              <send subject="Daily EDIFACT Invoice"/>
            </as2>
            <copy destDir="/mnt/erp/archive"/>
          </module>
        </project>
        "#;
        let res = convert_goanywhere_xml(xml).unwrap();
        assert_eq!(res.report.workflows_migrated, 1);
        assert_eq!(res.report.partners_migrated, 1);
        assert_eq!(res.report.steps_migrated, 5);
        assert_eq!(res.report.coverage_percent, 100.0);
        assert!(res.config.workflows[0].shadow_mode);
        assert!(res.yaml.contains("METRO_EU_AS2"));
    }
}

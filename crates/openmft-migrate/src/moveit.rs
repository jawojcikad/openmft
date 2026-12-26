use crate::{LegacyVendor, MigrationReport, MigrationResult, slugify};
use anyhow::{Context, Result};
use openmft_core::{
    OpenMftConfig, PartnerConfig, RetryPolicy, WorkflowConfig, WorkflowStep, WorkflowTrigger,
};
use quick_xml::Reader;
use quick_xml::events::Event;
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone)]
struct MoveItHost {
    id: String,
    host: Option<String>,
    port: u16,
    username: Option<String>,
}

/// Convert a Progress MOVEit Automation `miccfg.xml` export into an OpenMFT YAML config.
pub fn convert_moveit_xml(xml: &str) -> Result<MigrationResult> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut hosts: HashMap<String, MoveItHost> = HashMap::new();
    let mut partners: Vec<PartnerConfig> = Vec::new();
    let mut workflows: Vec<WorkflowConfig> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut unsupported: Vec<String> = Vec::new();
    let mut total_elements = 0usize;

    // Active task state
    let mut in_hosts = false;
    let mut current_task_name: Option<String> = None;
    let mut current_task_enabled = true;
    let mut pending_source: Option<(String, String, String, Option<String>)> = None;
    let mut current_steps: Vec<WorkflowStep> = Vec::new();
    let mut pending_cron: Option<String> = None;

    let mut buf = Vec::new();
    loop {
        let event = reader.read_event_into(&mut buf);
        let is_empty = matches!(&event, Ok(Event::Empty(_)));
        match event {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let attrs = collect_attrs(e);

                match tag.as_str() {
                    "Settings" | "GlobalParameters" | "Tasks" | "Schedules" | "Frequency"
                    | "Days" => {}
                    "Hosts" if !is_empty => {
                        in_hosts = true;
                    }
                    "Hosts" => {}
                    "SFTP" | "SSHFTP" if in_hosts => {
                        total_elements += 1;
                        let id = attrs.get("ID").cloned().unwrap_or_else(|| "sftp_host".into());
                        let name = attrs.get("Name").cloned().unwrap_or_else(|| id.clone());
                        let host = attrs.get("Host").cloned();
                        let port = attrs
                            .get("Port")
                            .and_then(|p| p.parse().ok())
                            .unwrap_or(22);
                        let username = attrs.get("Username").cloned();
                        let slug = slugify(&name);
                        hosts.insert(
                            id.clone(),
                            MoveItHost {
                                id: slug.clone(),
                                host,
                                port,
                                username: username.clone(),
                            },
                        );
                        partners.push(PartnerConfig {
                            id: slug,
                            name,
                            enabled: true,
                            as2_id: None,
                            as2_url: None,
                            as2_cert_path: None,
                            as2_ca_cert_path: None,
                            as2_sign: false,
                            as2_encrypt: false,
                            as2_request_signed_mdn: false,
                            sftp_username: username,
                            sftp_password_hash: None,
                            sftp_authorized_keys: Vec::new(),
                            sftp_home_subdir: None,
                            pgp_public_key_path: None,
                            pgp_secret_key_path: None,
                        });
                    }
                    "AS2" if in_hosts => {
                        total_elements += 1;
                        let id = attrs.get("ID").cloned().unwrap_or_else(|| "as2_host".into());
                        let name = attrs.get("Name").cloned().unwrap_or_else(|| id.clone());
                        let as2_id = attrs
                            .get("PartnerName")
                            .or_else(|| attrs.get("AS2To"))
                            .cloned()
                            .or_else(|| Some(name.clone()));
                        let url = attrs.get("URL").or_else(|| attrs.get("Host")).cloned();
                        let slug = slugify(&name);
                        hosts.insert(
                            id.clone(),
                            MoveItHost {
                                id: slug.clone(),
                                host: None,
                                port: 443,
                                username: None,
                            },
                        );
                        partners.push(PartnerConfig {
                            id: slug,
                            name,
                            enabled: true,
                            as2_id,
                            as2_url: url,
                            as2_cert_path: attrs.get("CertFile").map(PathBuf::from),
                            as2_ca_cert_path: None,
                            as2_sign: attrs.get("Sign").map(|v| v != "0").unwrap_or(true),
                            as2_encrypt: attrs.get("Encrypt").map(|v| v != "0").unwrap_or(true),
                            as2_request_signed_mdn: true,
                            sftp_username: None,
                            sftp_password_hash: None,
                            sftp_authorized_keys: Vec::new(),
                            sftp_home_subdir: None,
                            pgp_public_key_path: None,
                            pgp_secret_key_path: None,
                        });
                    }
                    "Task" => {
                        let task_name = attrs
                            .get("Name")
                            .cloned()
                            .unwrap_or_else(|| "moveit_task".into());
                        let enabled = attrs.get("Active").map(|v| v != "0").unwrap_or(true);
                        if is_empty {
                            workflows.push(WorkflowConfig {
                                id: slugify(&task_name),
                                name: task_name,
                                enabled,
                                shadow_mode: true,
                                trigger: WorkflowTrigger::Manual,
                                steps: Vec::new(),
                                retry: RetryPolicy::default(),
                            });
                        } else {
                            current_task_name = Some(task_name);
                            current_task_enabled = enabled;
                            pending_source = None;
                            current_steps.clear();
                            pending_cron = None;
                        }
                    }
                    "Schedule" if current_task_name.is_some() => {
                        total_elements += 1;
                        let interval_mins = attrs
                            .get("EveryMinutes")
                            .and_then(|v| v.parse::<u32>().ok());
                        let cron = if let Some(mins) = interval_mins {
                            if (1..=59).contains(&mins) {
                                format!("0 */{mins} * * * *")
                            } else {
                                warnings.push(format!(
                                    "MOVEit Schedule EveryMinutes='{mins}' out of range 1..=59; defaulted to hourly"
                                ));
                                "0 0 * * * *".to_string()
                            }
                        } else if let Some(time) = attrs.get("StartTime") {
                            let parts: Vec<&str> = time.split(':').collect();
                            let h = parts.first().copied().unwrap_or("6");
                            let m = parts.get(1).copied().unwrap_or("0");
                            format!("0 {m} {h} * * MON-FRI")
                        } else {
                            "0 0 * * * *".to_string()
                        };
                        pending_cron = Some(cron);
                    }
                    "Source" if current_task_name.is_some() => {
                        total_elements += 1;
                        let stype = attrs
                            .get("Type")
                            .cloned()
                            .unwrap_or_else(|| "FileSystem".into());
                        let path = attrs.get("Path").cloned().unwrap_or_else(|| "./inbound".into());
                        let mask = attrs
                            .get("FileMask")
                            .cloned()
                            .unwrap_or_else(|| "*".into());
                        let host_slug = attrs
                            .get("HostID")
                            .and_then(|id| hosts.get(id))
                            .map(|h| h.id.clone());
                        pending_source = Some((stype, path, mask, host_slug));
                    }
                    "Process" if current_task_name.is_some() => {
                        total_elements += 1;
                        let script = attrs
                            .get("ScriptName")
                            .or_else(|| attrs.get("Type"))
                            .cloned()
                            .unwrap_or_default();
                        let lower = script.to_ascii_lowercase();
                        if lower.contains("pgp encrypt") || lower.contains("pgpencrypt") {
                            current_steps.push(WorkflowStep::PgpEncrypt {
                                recipient_key_path: PathBuf::from(
                                    attrs
                                        .get("KeyFile")
                                        .cloned()
                                        .unwrap_or_else(|| "./data/keys/partner.pgp.pub".into()),
                                ),
                                armor: true,
                            });
                        } else if lower.contains("pgp decrypt") || lower.contains("pgpdecrypt") {
                            current_steps.push(WorkflowStep::PgpDecrypt {
                                secret_key_path: PathBuf::from(
                                    attrs
                                        .get("KeyFile")
                                        .cloned()
                                        .unwrap_or_else(|| "./data/keys/local.pgp.sec".into()),
                                ),
                                passphrase: None,
                            });
                        } else if lower.contains("gzip") || lower.contains("zip") {
                            if lower.contains("un") || lower.contains("de") {
                                current_steps.push(WorkflowStep::GzipDecompress);
                            } else {
                                current_steps.push(WorkflowStep::GzipCompress);
                            }
                        } else if lower.contains("edi") {
                            current_steps.push(WorkflowStep::EdiValidate {
                                expected_standard: None,
                                fail_on_error: true,
                            });
                        } else if lower.contains("rename") {
                            current_steps.push(WorkflowStep::Rename {
                                template: attrs
                                    .get("Template")
                                    .cloned()
                                    .unwrap_or_else(|| "{stem}_{date}.{ext}".into()),
                            });
                        } else {
                            unsupported.push(format!("Process(ScriptName={script})"));
                            warnings.push(format!(
                                "MOVEit custom process script '{script}' requires manual porting (VBScript/PowerShell scripts are intentionally not executed by OpenMFT for security)"
                            ));
                        }
                    }
                    "Destination" if current_task_name.is_some() => {
                        total_elements += 1;
                        let dtype = attrs
                            .get("Type")
                            .map(|s| s.as_str())
                            .unwrap_or("FileSystem");
                        let host_ref = attrs.get("HostID").and_then(|id| hosts.get(id));
                        match dtype {
                            "AS2" => {
                                let pid = host_ref
                                    .map(|h| h.id.clone())
                                    .unwrap_or_else(|| "as2_partner".into());
                                current_steps.push(WorkflowStep::As2Send {
                                    partner_id: pid,
                                    subject: attrs.get("Subject").cloned(),
                                });
                            }
                            "SFTP" | "SSHFTP" => {
                                let host = host_ref
                                    .and_then(|h| h.host.clone())
                                    .unwrap_or_else(|| "sftp.partner.example".into());
                                let port = host_ref.map(|h| h.port).unwrap_or(22);
                                let username = host_ref
                                    .and_then(|h| h.username.clone())
                                    .unwrap_or_else(|| "partner_user".into());
                                current_steps.push(WorkflowStep::SftpPush {
                                    host,
                                    port,
                                    username,
                                    password: None,
                                    private_key_path: None,
                                    host_key_fingerprint: None,
                                    allow_insecure_host_key: false,
                                    remote_dir: attrs
                                        .get("Path")
                                        .cloned()
                                        .unwrap_or_else(|| "/inbound".into()),
                                });
                            }
                            "HTTP" | "HTTPS" => {
                                current_steps.push(WorkflowStep::HttpWebhook {
                                    url: attrs
                                        .get("URL")
                                        .cloned()
                                        .unwrap_or_else(|| "https://erp.internal/upload".into()),
                                    method: "POST".into(),
                                    include_metadata: true,
                                });
                            }
                            _ => {
                                current_steps.push(WorkflowStep::CopyLocal {
                                    destination_dir: PathBuf::from(
                                        attrs.get("Path").cloned().unwrap_or_else(|| "./outbound".into()),
                                    ),
                                    overwrite: true,
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(ref e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "Hosts" {
                    in_hosts = false;
                } else if tag == "Task"
                    && let Some(name) = current_task_name.take()
                {
                    let trigger = match pending_source.take() {
                        Some((stype, path, mask, host_slug)) => match stype.as_str() {
                            "AS2" => WorkflowTrigger::As2Receive {
                                partner_id: host_slug,
                            },
                            "SFTP" | "SSHFTP" => WorkflowTrigger::SftpUpload {
                                partner_id: host_slug,
                                path_pattern: mask,
                            },
                            _ => {
                                if let Some(cron) = pending_cron.take() {
                                    WorkflowTrigger::Schedule {
                                        cron,
                                        calendar: Some("eu_business_days".into()),
                                        source_dir: PathBuf::from(path),
                                        pattern: mask,
                                    }
                                } else {
                                    WorkflowTrigger::FolderWatch {
                                        path: PathBuf::from(path),
                                        pattern: mask,
                                    }
                                }
                            }
                        },
                        None => WorkflowTrigger::Manual,
                    };
                    workflows.push(WorkflowConfig {
                        id: slugify(&name),
                        name,
                        enabled: current_task_enabled,
                        shadow_mode: true,
                        trigger,
                        steps: std::mem::take(&mut current_steps),
                        retry: RetryPolicy::default(),
                    });
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "MOVEit miccfg.xml parse error at position {}: {e}",
                    reader.error_position()
                ));
            }
            _ => {}
        }
        buf.clear();
    }

    let steps_migrated: usize = workflows.iter().map(|w| w.steps.len()).sum();
    let cfg = OpenMftConfig {
        partners,
        workflows,
        ..Default::default()
    };

    let supported = total_elements.saturating_sub(unsupported.len());
    let coverage_percent = if total_elements == 0 {
        100.0
    } else {
        (supported as f64 / total_elements as f64) * 100.0
    };

    let yaml = serde_yaml::to_string(&cfg).context("failed to serialize migrated YAML")?;

    Ok(MigrationResult {
        report: MigrationReport {
            source_vendor: LegacyVendor::MoveIt,
            partners_migrated: cfg.partners.len(),
            workflows_migrated: cfg.workflows.len(),
            steps_migrated,
            total_source_elements: total_elements,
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
    fn converts_moveit_miccfg_xml() {
        let xml = r#"
        <Settings>
          <Hosts>
            <SFTP ID="101" Name="Bank SFTP Gateway" Host="sftp.bank.eu" Port="22" Username="corp_treasury"/>
            <AS2 ID="102" Name="Carrefour EDI" PartnerName="CARREFOUR_AS2" URL="https://as2.carrefour.example/as2" Sign="1" Encrypt="1"/>
          </Hosts>
          <Tasks>
            <Task ID="1" Name="Treasury SEPA Export" Active="1">
              <Schedules>
                <Schedule StartTime="17:30"/>
              </Schedules>
              <Source Type="FileSystem" Path="/erp/sepa/out" FileMask="*.xml"/>
              <Process ScriptName="PGP Encrypt" KeyFile="/keys/bank.pub"/>
              <Destination Type="SFTP" HostID="101" Path="/incoming/sepa"/>
            </Task>
            <Task ID="2" Name="Inbound Retail Orders" Active="1">
              <Source Type="AS2" HostID="102"/>
              <Process ScriptName="EDI Validate"/>
              <Destination Type="FileSystem" Path="/erp/orders/in"/>
            </Task>
          </Tasks>
        </Settings>
        "#;
        let res = convert_moveit_xml(xml).unwrap();
        assert_eq!(res.report.partners_migrated, 2);
        assert_eq!(res.report.workflows_migrated, 2);
        assert_eq!(res.report.steps_migrated, 4);
        assert_eq!(res.report.coverage_percent, 100.0);
        assert!(res.yaml.contains("CARREFOUR_AS2"));
        assert!(res.yaml.contains("sftp.bank.eu"));
    }
}

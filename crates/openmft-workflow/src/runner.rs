use crate::engine::execute_workflow_on_file;
use chrono::Utc;
use cron::Schedule;
use glob::Pattern;
use notify::event::{AccessKind, AccessMode};
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use openmft_core::{AuditLedger, EventBus, MftEvent, OpenMftConfig, WorkflowTrigger};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::Semaphore;
use tracing::{info, warn};

const MAX_CONCURRENT_WATCH_RUNS: usize = 16;
const MAX_TRACKED_FILE_SIGNATURES: usize = 4096;

/// Spawn background workflow runners:
/// 1) Event-driven trigger listener (SftpUpload & As2Receive)
/// 2) Filesystem FolderWatch triggers
/// 3) Business-calendar-aware Cron Schedule triggers
pub fn start_workflow_daemons(
    config: Arc<OpenMftConfig>,
    ledger: AuditLedger,
    events: EventBus,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();

    // 1. Event-driven workflows (SFTP upload & AS2 receive)
    {
        let cfg = config.clone();
        let l = ledger.clone();
        let bus = events.clone();
        let mut rx = events.subscribe();
        handles.push(tokio::spawn(async move {
            while let Ok(ev) = rx.recv().await {
                match ev {
                    MftEvent::SftpUploaded {
                        partner_id,
                        virtual_path,
                        local_path,
                        ..
                    } => {
                        for wf in cfg.workflows.iter().filter(|w| w.enabled) {
                            if let WorkflowTrigger::SftpUpload {
                                partner_id: filter_pid,
                                path_pattern,
                            } = &wf.trigger
                            {
                                let partner_ok = filter_pid
                                    .as_deref()
                                    .map(|p| p == partner_id)
                                    .unwrap_or(true);
                                let fname = local_path
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or(&virtual_path);
                                let pat_ok = Pattern::new(path_pattern)
                                    .map(|p| p.matches(fname) || p.matches(&virtual_path))
                                    .unwrap_or(true);
                                if partner_ok && pat_ok {
                                    let cfg2 = cfg.clone();
                                    let wf2 = wf.clone();
                                    let lp = local_path.clone();
                                    let pid = partner_id.clone();
                                    let l2 = l.clone();
                                    let b2 = bus.clone();
                                    tokio::spawn(async move {
                                        if let Err(e) = execute_workflow_on_file(
                                            &cfg2,
                                            &wf2,
                                            &lp,
                                            Some(&pid),
                                            None,
                                            &l2,
                                            Some(&b2),
                                        )
                                        .await
                                        {
                                            warn!(workflow = %wf2.id, "SFTP workflow error: {e}");
                                        }
                                    });
                                }
                            }
                        }
                    }
                    MftEvent::As2Received {
                        partner_id,
                        local_path,
                        ..
                    } => {
                        for wf in cfg.workflows.iter().filter(|w| w.enabled) {
                            if let WorkflowTrigger::As2Receive {
                                partner_id: filter_pid,
                            } = &wf.trigger
                            {
                                let partner_ok = filter_pid
                                    .as_deref()
                                    .map(|p| p == partner_id)
                                    .unwrap_or(true);
                                if partner_ok {
                                    let cfg2 = cfg.clone();
                                    let wf2 = wf.clone();
                                    let lp = local_path.clone();
                                    let pid = partner_id.clone();
                                    let l2 = l.clone();
                                    let b2 = bus.clone();
                                    tokio::spawn(async move {
                                        if let Err(e) = execute_workflow_on_file(
                                            &cfg2,
                                            &wf2,
                                            &lp,
                                            Some(&pid),
                                            None,
                                            &l2,
                                            Some(&b2),
                                        )
                                        .await
                                        {
                                            warn!(workflow = %wf2.id, "AS2 workflow error: {e}");
                                        }
                                    });
                                }
                            }
                        }
                    }
                    MftEvent::WorkflowCompleted { .. } => {}
                }
            }
        }));
    }

    // 2. FolderWatch triggers
    for wf in config.workflows.iter().filter(|w| w.enabled) {
        if let WorkflowTrigger::FolderWatch { path, pattern } = &wf.trigger {
            let watch_dir = path.clone();
            let glob_pat = pattern.clone();
            let cfg = config.clone();
            let wf_clone = wf.clone();
            let l = ledger.clone();
            let bus = events.clone();

            handles.push(tokio::spawn(async move {
                if let Err(e) = tokio::fs::create_dir_all(&watch_dir).await {
                    warn!(dir = ?watch_dir, "cannot create FolderWatch dir: {e}");
                    return;
                }
                let (tx, mut rx) = tokio::sync::mpsc::channel(128);
                let mut watcher: RecommendedWatcher = match notify::recommended_watcher(move |res| {
                    if let Ok(ev) = res {
                        let _ = tx.blocking_send(ev);
                    }
                }) {
                    Ok(w) => w,
                    Err(e) => {
                        warn!("notify watcher init failed: {e}");
                        return;
                    }
                };
                if let Err(e) = watcher.watch(&watch_dir, RecursiveMode::NonRecursive) {
                    warn!(dir = ?watch_dir, "watcher failed: {e}");
                    return;
                }
                info!(workflow = %wf_clone.id, dir = ?watch_dir, "FolderWatch active");
                let mut seen_files: HashMap<PathBuf, (u64, Option<SystemTime>)> = HashMap::new();
                let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_WATCH_RUNS));

                while let Some(ev) = rx.recv().await {
                    // Prefer Close(Write) / Create / Name(rename-into-dir) to avoid firing mid-write
                    let trigger_event = matches!(
                        ev.kind,
                        EventKind::Access(AccessKind::Close(AccessMode::Write))
                            | EventKind::Create(_)
                            | EventKind::Modify(notify::event::ModifyKind::Name(_))
                    );
                    if trigger_event {
                        if seen_files.len() > MAX_TRACKED_FILE_SIGNATURES {
                            seen_files.retain(|k, _| k.exists());
                        }
                        for p in ev.paths {
                            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                            // Ignore hidden atomic staging files like `.tmp.*`
                            if fname.starts_with('.') || !p.is_file() {
                                continue;
                            }
                            let matched = Pattern::new(&glob_pat)
                                .map(|pat| pat.matches(fname))
                                .unwrap_or(true);
                            if !matched {
                                continue;
                            }
                            if let Some(sig) = file_signature(&p) {
                                if seen_files.get(&p) == Some(&sig) {
                                    continue;
                                }
                                seen_files.insert(p.clone(), sig);
                            }
                            let Ok(permit) = sem.clone().acquire_owned().await else {
                                break;
                            };
                            let cfg2 = cfg.clone();
                            let wf2 = wf_clone.clone();
                            let l2 = l.clone();
                            let b2 = bus.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Err(e) = execute_workflow_on_file(
                                    &cfg2,
                                    &wf2,
                                    &p,
                                    None,
                                    None,
                                    &l2,
                                    Some(&b2),
                                )
                                .await
                                {
                                    warn!(workflow = %wf2.id, file = ?p, "FolderWatch run failed: {e}");
                                }
                            });
                        }
                    }
                }
                drop(watcher);
            }));
        }
    }

    // 3. Cron schedule triggers (respecting business calendars)
    let has_schedules = config
        .workflows
        .iter()
        .any(|w| w.enabled && matches!(w.trigger, WorkflowTrigger::Schedule { .. }));
    if has_schedules {
        let cfg = config.clone();
        let l = ledger.clone();
        let bus = events.clone();
        handles.push(tokio::spawn(async move {
            let mut last_fired: HashMap<String, i64> = HashMap::new();
            let mut processed_files: HashMap<(String, PathBuf), (u64, Option<SystemTime>)> =
                HashMap::new();
            let mut ticker = tokio::time::interval(Duration::from_secs(15));
            loop {
                ticker.tick().await;
                if processed_files.len() > MAX_TRACKED_FILE_SIGNATURES {
                    processed_files.retain(|(_, path), _| path.exists());
                }
                let now = Utc::now();
                let minute_bucket = now.timestamp() / 60;
                for wf in cfg.workflows.iter().filter(|w| w.enabled) {
                    if let WorkflowTrigger::Schedule {
                        cron: expr,
                        calendar,
                        source_dir,
                        pattern,
                    } = &wf.trigger
                    {
                        if last_fired.get(&wf.id) == Some(&minute_bucket) {
                            continue;
                        }
                        if let Some(cal_name) = calendar
                            && let Some(cal) = cfg.find_calendar(cal_name)
                            && !cal.is_business_day(now.date_naive())
                        {
                            continue;
                        }
                        let normalized = normalize_cron_expr(expr);
                        let Ok(schedule) = Schedule::from_str(&normalized) else {
                            warn!(workflow = %wf.id, cron = %expr, "invalid cron expression");
                            continue;
                        };
                        let window_start = now - chrono::Duration::seconds(60);
                        if let Some(next) = schedule.after(&window_start).next()
                            && next <= now
                        {
                            last_fired.insert(wf.id.clone(), minute_bucket);
                            if let Ok(mut rd) = tokio::fs::read_dir(source_dir).await {
                                while let Ok(Some(entry)) = rd.next_entry().await {
                                    let p = entry.path();
                                    let fname = p
                                        .file_name()
                                        .and_then(|s| s.to_str())
                                        .unwrap_or("");
                                    if fname.starts_with('.') || !p.is_file() {
                                        continue;
                                    }
                                    let ok = Pattern::new(pattern)
                                        .map(|pat| pat.matches(fname))
                                        .unwrap_or(true);
                                    if !ok {
                                        continue;
                                    }
                                    let key = (wf.id.clone(), p.clone());
                                    if let Some(sig) = file_signature(&p) {
                                        if processed_files.get(&key) == Some(&sig) {
                                            continue;
                                        }
                                        processed_files.insert(key, sig);
                                    }
                                    let _ = execute_workflow_on_file(
                                        &cfg,
                                        wf,
                                        &p,
                                        None,
                                        None,
                                        &l,
                                        Some(&bus),
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
            }
        }));
    }

    handles
}

fn file_signature(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()))
}

/// Convert standard 5-field Unix cron ("0 6 * * MON-FRI") into 6-field cron ("0 0 6 * * MON-FRI").
pub fn normalize_cron_expr(expr: &str) -> String {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() == 5 {
        format!("0 {}", fields.join(" "))
    } else {
        expr.trim().to_string()
    }
}

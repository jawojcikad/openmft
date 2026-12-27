use crate::engine::{DlqPersistenceError, execute_workflow_on_file};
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
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Notify;
use tracing::{info, warn};

const MAX_CONCURRENT_WATCH_RUNS: usize = 16;
const MAX_TRACKED_FILE_SIGNATURES: usize = 4096;

struct QueuedJob {
    workflow_id: String,
    input_path: PathBuf,
    partner_id: Option<String>,
}

/// Spawn background workflow runners backed by a durable SQLite job queue and bounded worker pool:
/// 1) Non-blocking Event-driven trigger listener (SftpUpload & As2Receive) — never stalls EventBus
/// 2) Filesystem FolderWatch triggers (non-blocking enqueue)
/// 3) Business-calendar-aware Cron Schedule triggers
pub fn start_workflow_daemons(
    config: Arc<OpenMftConfig>,
    ledger: AuditLedger,
    events: EventBus,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();

    // Recover any workflow jobs left `in_progress` by an unexpected crash or restart
    if let Ok(recovered) = ledger.reset_inflight_workflow_jobs()
        && recovered > 0
    {
        info!(recovered, "re-queued interrupted in-flight workflow jobs");
    }

    // Shared durable job dispatcher: unbounded MPSC -> SQLite workflow_queue (leased) -> Notify -> 16 workers.
    // Note: SFTP and AS2 servers persist matching jobs directly into SQLite `workflow_queue` BEFORE
    // acknowledging the partner, and use EventBus as a fast wakeup signal.
    let (job_tx, mut job_rx) = tokio::sync::mpsc::unbounded_channel::<QueuedJob>();
    let work_notify = Arc::new(Notify::new());

    // 0A. Durable SQLite enqueuer task
    {
        let l = ledger.clone();
        let notify = work_notify.clone();
        handles.push(tokio::spawn(async move {
            while let Some(job) = job_rx.recv().await {
                let l_bg = l.clone();
                let wf_id = job.workflow_id;
                let path_str = job.input_path.to_string_lossy().to_string();
                let pid = job.partner_id;
                match tokio::task::spawn_blocking(move || {
                    l_bg.enqueue_workflow_job(&wf_id, &path_str, pid.as_deref())
                })
                .await
                {
                    Ok(Ok(_)) => notify.notify_one(),
                    Ok(Err(e)) => warn!("failed to enqueue workflow job: {e}"),
                    Err(e) => warn!("workflow enqueue worker join error: {e}"),
                }
            }
        }));
    }

    // 0B. Bounded worker pool (MAX_CONCURRENT_WATCH_RUNS) leasing & acking SQLite workflow_queue
    for _ in 0..MAX_CONCURRENT_WATCH_RUNS {
        let cfg = config.clone();
        let l = ledger.clone();
        let bus = events.clone();
        let notify = work_notify.clone();
        handles.push(tokio::spawn(async move {
            loop {
                // Register interest BEFORE checking queue so no notification is missed between check & wait
                let notified = notify.notified();
                let l_bg = l.clone();
                let popped = tokio::task::spawn_blocking(move || l_bg.dequeue_workflow_job())
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .flatten();
                let Some(job) = popped else {
                    notified.await;
                    continue;
                };
                // Wake another idle worker if more jobs may remain queued
                notify.notify_one();
                let mut dlq_failed = false;
                if let Some(wf) = cfg
                    .workflows
                    .iter()
                    .find(|w| w.enabled && w.id == job.workflow_id)
                    .cloned()
                {
                    let lp = PathBuf::from(&job.input_path);
                    if let Err(e) = execute_workflow_on_file(
                        &cfg,
                        &wf,
                        &lp,
                        job.partner_id.as_deref(),
                        None,
                        &l,
                        Some(&bus),
                    )
                    .await
                    {
                        if e.downcast_ref::<DlqPersistenceError>().is_some() {
                            dlq_failed = true;
                        }
                        warn!(workflow = %wf.id, file = ?lp, "workflow execution error: {e}");
                    }
                }
                // Acknowledge & delete from SQLite ONLY if execution succeeded or DLQ persisted safely;
                // if DLQ persistence failed, retain the job in `dlq_failed` state for operator recovery!
                let l_ack = l.clone();
                let job_id = job.id;
                let _ = tokio::task::spawn_blocking(move || {
                    if dlq_failed {
                        l_ack.mark_workflow_job_state(job_id, "dlq_failed")
                    } else {
                        l_ack.ack_workflow_job(job_id)
                    }
                })
                .await;
            }
        }));
    }
    // Kick workers once at startup to drain any jobs persisted before a restart
    work_notify.notify_waiters();

    // 1. EventBus fast-wakeup listener: SFTP & AS2 already persisted matching jobs into SQLite
    // `workflow_queue` prior to partner acknowledgement; this simply wakes idle workers immediately
    // (and wakes them on lag too so zero persisted jobs ever wait).
    {
        let mut rx = events.subscribe();
        let notify = work_notify.clone();
        handles.push(tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(MftEvent::SftpUploaded { .. } | MftEvent::As2Received { .. }) => {
                        notify.notify_waiters();
                    }
                    Ok(MftEvent::WorkflowCompleted { .. }) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(skipped, "workflow event bus lagged; waking workers to drain durable queue");
                        notify.notify_waiters();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }));
    }

    // 2. FolderWatch triggers (non-blocking enqueue into durable job queue)
    for wf in config.workflows.iter().filter(|w| w.enabled) {
        if let WorkflowTrigger::FolderWatch { path, pattern } = &wf.trigger {
            let watch_dir = path.clone();
            let glob_pat = pattern.clone();
            let wf_id = wf.id.clone();
            let tx_jobs = job_tx.clone();

            handles.push(tokio::spawn(async move {
                if let Err(e) = tokio::fs::create_dir_all(&watch_dir).await {
                    warn!(dir = ?watch_dir, "cannot create FolderWatch dir: {e}");
                    return;
                }
                let (tx, mut rx) = tokio::sync::mpsc::channel(256);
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
                info!(workflow = %wf_id, dir = ?watch_dir, "FolderWatch active");
                let mut seen_files: HashMap<PathBuf, (u64, Option<SystemTime>, Instant)> =
                    HashMap::new();

                while let Some(ev) = rx.recv().await {
                    // Trigger on Close(Write) (including post-hard_link touch) or atomic move-in (Name)
                    let trigger_event = matches!(
                        ev.kind,
                        EventKind::Access(AccessKind::Close(AccessMode::Write))
                            | EventKind::Modify(notify::event::ModifyKind::Name(_))
                    );
                    if trigger_event {
                        evict_oldest_signatures(&mut seen_files);
                        for p in ev.paths {
                            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                            // Ignore hidden atomic staging files like `.tmp.*`
                            if fname.starts_with('.') {
                                continue;
                            }
                            let matched = Pattern::new(&glob_pat)
                                .map(|pat| pat.matches(fname))
                                .unwrap_or(false);
                            if !matched {
                                continue;
                            }
                            let Some((len, mtime)) = async_file_signature(&p).await else {
                                continue;
                            };
                            if let Some((prev_len, prev_mt, last_seen)) = seen_files.get_mut(&p)
                                && *prev_len == len
                                && *prev_mt == mtime
                            {
                                *last_seen = Instant::now();
                                continue;
                            }
                            seen_files.insert(p.clone(), (len, mtime, Instant::now()));
                            let _ = tx_jobs.send(QueuedJob {
                                workflow_id: wf_id.clone(),
                                input_path: p,
                                partner_id: None,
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
        let tx_jobs = job_tx;
        handles.push(tokio::spawn(async move {
            // Track exact scheduled occurrence timestamp (prevents double-firing non-zero-second crons)
            let mut last_fired_occurrence: HashMap<String, chrono::DateTime<Utc>> = HashMap::new();
            let mut processed_files: HashMap<(String, PathBuf), (u64, Option<SystemTime>, Instant)> =
                HashMap::new();
            let mut ticker = tokio::time::interval(Duration::from_secs(15));
            loop {
                ticker.tick().await;
                evict_oldest_signatures(&mut processed_files);
                let now = Utc::now();
                for wf in cfg.workflows.iter().filter(|w| w.enabled) {
                    if let WorkflowTrigger::Schedule {
                        cron: expr,
                        calendar,
                        source_dir,
                        pattern,
                    } = &wf.trigger
                    {
                        if let Some(cal_name) = calendar
                            && let Some(cal) = cfg.find_calendar(cal_name)
                            && !cal.is_business_day(now.date_naive())
                        {
                            // Advance cursor across non-business days so skipped weekend/holiday
                            // occurrences are NEVER replayed at 00:00 on the next business day!
                            last_fired_occurrence.insert(wf.id.clone(), now);
                            continue;
                        }
                        let normalized = normalize_cron_expr(expr);
                        let Ok(schedule) = Schedule::from_str(&normalized) else {
                            warn!(workflow = %wf.id, cron = %expr, "invalid cron expression");
                            continue;
                        };
                        let search_after = last_fired_occurrence
                            .get(&wf.id)
                            .copied()
                            .unwrap_or_else(|| now - chrono::Duration::seconds(60));
                        // Advance to the latest due occurrence <= now (fires at most once per window)
                        let latest_due = schedule
                            .after(&search_after)
                            .take_while(|dt| *dt <= now)
                            .last();
                        if let Some(occurrence) = latest_due {
                            last_fired_occurrence.insert(wf.id.clone(), occurrence);
                            if let Ok(mut rd) = tokio::fs::read_dir(source_dir).await {
                                while let Ok(Some(entry)) = rd.next_entry().await {
                                    let p = entry.path();
                                    let fname = p
                                        .file_name()
                                        .and_then(|s| s.to_str())
                                        .unwrap_or("");
                                    if fname.starts_with('.') {
                                        continue;
                                    }
                                    let ok = Pattern::new(pattern)
                                        .map(|pat| pat.matches(fname))
                                        .unwrap_or(false);
                                    if !ok {
                                        continue;
                                    }
                                    let Some((len, mtime)) = async_file_signature(&p).await else {
                                        continue;
                                    };
                                    let key = (wf.id.clone(), p.clone());
                                    if let Some((prev_len, prev_mt, last_seen)) =
                                        processed_files.get_mut(&key)
                                        && *prev_len == len
                                        && *prev_mt == mtime
                                    {
                                        *last_seen = Instant::now();
                                        continue;
                                    }
                                    processed_files.insert(key, (len, mtime, Instant::now()));
                                    let _ = tx_jobs.send(QueuedJob {
                                        workflow_id: wf.id.clone(),
                                        input_path: p,
                                        partner_id: None,
                                    });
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

async fn async_file_signature(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    if !meta.is_file() {
        return None;
    }
    Some((meta.len(), meta.modified().ok()))
}

/// Pure in-memory bounded LRU eviction (zero blocking `stat()` syscalls on Tokio workers).
fn evict_oldest_signatures<K: Clone + Eq + std::hash::Hash>(
    map: &mut HashMap<K, (u64, Option<SystemTime>, Instant)>,
) {
    if map.len() < MAX_TRACKED_FILE_SIGNATURES {
        return;
    }
    let mut ages: Vec<(K, Instant)> = map.iter().map(|(k, (_, _, ts))| (k.clone(), *ts)).collect();
    ages.sort_by_key(|(_, ts)| *ts);
    let drop_n = (MAX_TRACKED_FILE_SIGNATURES / 4).max(1);
    for (k, _) in ages.into_iter().take(drop_n) {
        map.remove(&k);
    }
}

pub use openmft_core::config::normalize_cron_expr;

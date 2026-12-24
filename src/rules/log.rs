//! LOG: logs that grow without rotation, unscheduled logrotate, journal
//! limits, and deleted files still being written (RFC 0003).
//!
//! Danger is judged by growth and time to full, never by file size alone: a
//! large or unlimited log is fine while something rotates it or the
//! filesystem has room for a long time.

use std::collections::BTreeMap;

use crate::collectors::block::FsUsage;
use crate::collectors::logs::{LogSource, TrackedLog, fs_key, log_key};
use crate::engine::registry::{Context, Domain, Rule, RuleMeta};
use crate::model::{Action, Finding, Outcome, Remediation, Scope};
use crate::rules::needs_window;
use crate::util::{fmt_bytes, fmt_duration_ms, shell_quote};

pub static RULES: &[&dyn Rule] = &[&Unrotated, &LogrotateIdle, &JournalLimit, &DeletedOpen];

/// Time to full below which unrotated growth is a confirmed issue.
pub const CONFIRM_HORIZON_S: f64 = 7.0 * 86_400.0;
/// Window needed before growth counts as confirmed rather than probable.
pub const CONFIRM_WINDOW_MS: u64 = 10 * 60 * 1000;

const MAX_LISTED: usize = 8;

/// Mount points of real filesystems with their usage.
fn usage_by_mount(ctx: &Context) -> BTreeMap<String, FsUsage> {
    let mut m = BTreeMap::new();
    if let Ok(mounts) = &ctx.inventory.mounts {
        for mt in mounts {
            if let Ok(u) = &mt.usage {
                m.entry(mt.mount_point.clone()).or_insert_with(|| u.clone());
            }
        }
    }
    m
}

/// Growth of a tracked log during the window, in bytes, and whether it was
/// rotated (inode changed or size dropped).
struct Growth {
    bytes: u64,
    rotated: bool,
}

fn growth(ctx: &Context, l: &TrackedLog) -> Option<Growth> {
    let size = ctx.observation.gauge(&log_key(&l.stat_path, "size"))?;
    let ino = ctx.observation.gauge(&log_key(&l.stat_path, "ino"));
    let rotated = size.min < size.first || ino.is_some_and(|i| i.min != i.max);
    // Sum of increases is not available from gauges; growth is last - first
    // when no rotation happened.
    let bytes = if rotated {
        0
    } else {
        (size.last - size.first).max(0.0) as u64
    };
    Some(Growth { bytes, rotated })
}

fn label(l: &TrackedLog) -> String {
    match &l.source {
        // Engine log paths repeat the 64-hex container ID twice; the name
        // identifies the container and `docker inspect` gives the path.
        LogSource::Container { name } => {
            let file = l.path.rsplit('/').next().unwrap_or(&l.path);
            match file.get(..12).filter(|_| file.len() > 24) {
                Some(id) => format!("container {name} log ({id}…)"),
                None => format!("container {name} log ({file})"),
            }
        }
        LogSource::Open { comm, .. } => format!("{} ({comm})", l.path),
        LogSource::Deleted { comm, .. } => format!("{} (deleted, {comm})", l.path),
        LogSource::VarLog => l.path.clone(),
    }
}

fn days(s: f64) -> String {
    const YEAR: f64 = 365.25 * 86_400.0;
    if s >= 2.0 * YEAR {
        format!("about {:.0} years", s / YEAR)
    } else if s >= 2.0 * 86_400.0 {
        format!("about {:.0} days", s / 86_400.0)
    } else {
        format!("about {}", fmt_duration_ms((s * 1000.0) as u64))
    }
}

struct Unrotated;

static UNROTATED: RuleMeta = RuleMeta {
    id: "LOG-001",
    domain: Domain::Log,
    title: "Logs growing without rotation",
    description: "Finds log files that grow during the observation window and that nothing \
                  rotates: no container engine limit, no scheduled logrotate rule, no cron job or \
                  timer referencing them, and no recent rotated copy. Grades each filesystem by \
                  how long its free space lasts at the observed growth. A large or unlimited log \
                  that is rotated, or that leaves ample time, is not a problem.",
    criteria: &[
        "confirmed_issue: unrotated growth fills the filesystem within 7 days, measured over a window of at least 10 minutes",
        "probable_issue: the same, but the window was shorter than 10 minutes",
        "structural_risk: unrotated logs grow, but the filesystem lasts longer than 7 days",
        "insufficient_data: unrotated logs exist but did not grow in a window under 10 minutes, or no window was taken",
        "healthy: every tracked log has rotation evidence, or no tracked log is growing",
        "not_applicable: no log files found",
    ],
    sources: &[
        "container engine LogPath and LogConfig",
        "file sizes and inodes of /var/log and of files open for writing",
        "/etc/logrotate.conf, /etc/logrotate.d/",
        "/etc/crontab, /etc/cron.d/, /etc/cron.{hourly,daily,weekly,monthly}/, /var/spool/cron/",
        "enabled systemd timers and their service units",
        "statvfs of each filesystem",
    ],
    privileges: Some("root to read container logs, other users' crontabs and file descriptors"),
    needs_window: true,
    references: &[
        "logrotate(8)",
        "crontab(5)",
        "systemd.timer(5)",
        "https://docs.docker.com/engine/logging/drivers/json-file/",
    ],
};

impl Rule for Unrotated {
    fn meta(&self) -> &'static RuleMeta {
        &UNROTATED
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = UNROTATED.id;
        let logs = &ctx.inventory.logs;
        let mut out = Vec::new();
        if let Some(d) = &logs.daemon_default {
            if d.bound.is_none() && d.driver == "json-file" {
                out.push(daemon_default_finding(d));
            }
        }
        let tracked: Vec<&TrackedLog> = logs
            .tracked
            .iter()
            .filter(|l| !matches!(l.source, LogSource::Deleted { .. }))
            .collect();
        let denied: Vec<_> = logs.gaps.iter().filter(|g| g.permission_denied).collect();
        if tracked.is_empty() {
            out.push(if let Some(g) = denied.first() {
                Finding::new(
                    id,
                    Outcome::PermissionDenied,
                    Scope::Host,
                    "Log files could not be inspected",
                )
                .evidence("unreadable", format!("{}: {}", g.source, g.reason), "")
                .unlock("re-run with sudo")
            } else {
                Finding::new(
                    id,
                    Outcome::NotApplicable,
                    Scope::Host,
                    "No log files found",
                )
            });
            return out;
        }
        let unrotated: Vec<&&TrackedLog> =
            tracked.iter().filter(|l| l.rotation.is_empty()).collect();
        if !ctx.windowed() {
            if unrotated.is_empty() {
                out.push(healthy(id, &tracked));
            } else {
                out.push(needs_window(id, Scope::Host, "log growth"));
            }
            return out;
        }
        let window_ms = ctx.observation.duration_ms.max(1);
        let window_s = window_ms as f64 / 1000.0;
        let usage = usage_by_mount(ctx);

        // Unrotated logs per filesystem, with their growth.
        let mut by_fs: BTreeMap<String, Vec<(&TrackedLog, u64)>> = BTreeMap::new();
        let mut rotated_now = 0usize;
        for l in &unrotated {
            let g = growth(ctx, l);
            if g.as_ref().is_some_and(|g| g.rotated) {
                rotated_now += 1;
                continue;
            }
            let bytes = g.map_or(0, |g| g.bytes);
            by_fs
                .entry(l.mount.clone().unwrap_or_else(|| "?".into()))
                .or_default()
                .push((l, bytes));
        }
        for (mount, mut files) in by_fs {
            files.sort_by(|a, b| b.1.cmp(&a.1).then(b.0.size.cmp(&a.0.size)));
            let grown: u64 = files.iter().map(|f| f.1).sum();
            let scope = Scope::Mount {
                path: mount.clone(),
            };
            let avail = ctx
                .observation
                .gauge(&fs_key(&mount))
                .map(|g| g.last as u64)
                .or_else(|| usage.get(&mount).map(FsUsage::avail_bytes));
            let mut f;
            if grown == 0 {
                // Size alone is not danger (RFC 0003): an idle log is judged
                // only by whether the window was long enough to trust it.
                if window_ms < CONFIRM_WINDOW_MS {
                    f = Finding::new(
                        id,
                        Outcome::InsufficientData,
                        scope,
                        format!("{mount}: {} unrotated log(s) idle during a {} window", files.len(), fmt_duration_ms(window_ms)),
                    )
                    .detail("A quiet moment proves nothing. Observe across busy hours: `headroom watch --duration 2h`.");
                } else {
                    continue;
                }
            } else {
                let rate = grown as f64 / window_s;
                let to_full = avail.map(|a| a as f64 / rate);
                let urgent = to_full.is_some_and(|t| t <= CONFIRM_HORIZON_S);
                let outcome = if urgent && window_ms >= CONFIRM_WINDOW_MS {
                    Outcome::ConfirmedIssue
                } else if urgent {
                    Outcome::ProbableIssue
                } else {
                    Outcome::StructuralRisk
                };
                let when = to_full
                    .map(days)
                    .unwrap_or_else(|| "unknown (free space not read)".into());
                f = Finding::new(
                    id,
                    outcome,
                    scope,
                    format!("{mount}: unrotated logs grow {}/s; full in {when}", fmt_bytes(rate as u64)),
                )
                .detail(
                    "These logs grow and nothing rotates them, so the filesystem will fill. When it does, \
                     writes fail across every service on it, often including the database and the logs \
                     needed to diagnose the outage.",
                )
                .evidence("growth during window", format!("+{} in {}", fmt_bytes(grown), fmt_duration_ms(window_ms)), "file sizes")
                .evidence(
                    "free space",
                    avail.map(fmt_bytes).unwrap_or_else(|| "unknown".into()),
                    format!("statvfs({mount})"),
                );
                if window_ms < CONFIRM_WINDOW_MS {
                    f = f.note(format!(
                        "Rate measured over {} only, so the deadline is a rough estimate: log traffic varies \
                         a lot from second to second. `headroom watch --duration 1h` across a busy period \
                         gives a reliable one.",
                        fmt_duration_ms(window_ms)
                    ));
                }
            }
            for (l, b) in files.iter().take(MAX_LISTED) {
                f = f.evidence(
                    label(l),
                    format!("{} (+{} in window)", fmt_bytes(l.size), fmt_bytes(*b)),
                    "no rotation found",
                );
            }
            if files.len() > MAX_LISTED {
                f = f.note(format!(
                    "{} more unrotated log(s) on {mount}",
                    files.len() - MAX_LISTED
                ));
            }
            f = f.note(checked_note(ctx));
            if f.outcome.is_actionable() {
                f = f.remediation(remediation(&files));
            }
            out.push(f);
        }
        // Only the daemon-default finding (or nothing) so far: every tracked
        // log is rotated or quiet.
        if !out.iter().any(|f| matches!(f.scope, Scope::Mount { .. })) {
            let mut h = healthy(id, &tracked);
            if rotated_now > 0 {
                h = h.note(format!(
                    "{rotated_now} log(s) without visible rotation config rotated during the window"
                ));
            }
            out.push(h);
        }
        for g in denied.iter().take(3) {
            out.push(
                Finding::new(
                    id,
                    Outcome::PermissionDenied,
                    Scope::Host,
                    format!("{}: not inspected", g.source),
                )
                .evidence("reason", g.reason.clone(), g.source.clone())
                .unlock("re-run with sudo"),
            );
        }
        out
    }
}

fn healthy(id: &str, tracked: &[&TrackedLog]) -> Finding {
    let with = tracked.iter().filter(|l| !l.rotation.is_empty()).count();
    let mut f = Finding::new(
        id,
        Outcome::Healthy,
        Scope::Host,
        format!(
            "{} log file(s) checked: rotated, or not growing",
            tracked.len()
        ),
    );
    if let Some(l) = tracked.iter().find(|l| !l.rotation.is_empty()) {
        f = f.evidence(
            "example",
            format!("{}: {}", l.path, l.rotation[0]),
            "rotation evidence",
        );
    }
    f.evidence("with rotation evidence", with.to_string(), "")
}

fn checked_note(ctx: &Context) -> String {
    let l = &ctx.inventory.logs;
    format!(
        "Rotation looked for: container log limits, {} logrotate rule(s){}, {} cron/timer job(s){}, and rotated copies from the last 7 days. A job that rotates a log without naming its path is not seen.",
        l.logrotate.rules.len(),
        if l.logrotate.scheduled.is_some() {
            ""
        } else {
            " (logrotate not scheduled)"
        },
        l.jobs.len(),
        if l.cron_running == Some(false) {
            ", cron not running"
        } else {
            ""
        }
    )
}

fn remediation(files: &[(&TrackedLog, u64)]) -> Remediation {
    let mut actions = Vec::new();
    let mut containers = Vec::new();
    let mut pm2 = Vec::new();
    for (l, _) in files {
        match &l.source {
            LogSource::Container { name } => containers.push(name.clone()),
            LogSource::Open { comm, .. } if crate::collectors::logs::is_pm2_daemon(comm) => {
                pm2.push(l.path.clone())
            }
            LogSource::Deleted { .. } => {}
            _ => actions.push(Action::Logrotate {
                path: l.path.clone(),
            }),
        }
    }
    if !containers.is_empty() {
        actions.push(Action::AppSetting {
            description: format!(
                "Container logs ({}): set a size limit with `--log-opt max-size=100m --log-opt max-file=3` \
                 (or `logging.options` in compose). This applies only when the container is recreated. \
                 Do not point logrotate at container logs.",
                containers.join(", ")
            ),
        });
    }
    if !pm2.is_empty() {
        actions.push(Action::AppSetting {
            description: format!(
                "PM2 logs ({}): PM2 does not rotate them on its own. As the user that runs PM2: \
                 `pm2 install pm2-logrotate`, then size it with `pm2 set pm2-logrotate:max_size 100M` \
                 and `pm2 set pm2-logrotate:retain 7`. Alternatively `pm2 logrotate -u <user>` writes a \
                 system logrotate rule. [RISK] old log data is deleted.",
                pm2.join(", ")
            ),
        });
    }
    Remediation {
        summary: "Bound these logs: rotate them, or limit them at the source".into(),
        why: "A log with no rotation grows until the filesystem is full; the observed rate shows when.".into(),
        side_effects: vec![
            "Rotation deletes old log data. Check retention requirements (audit, compliance, incident history) first.".into(),
            "copytruncate can lose lines written during the copy; services that reopen logs on a signal can use a postrotate reload instead.".into(),
        ],
        restart: (!containers.is_empty()).then(|| "Containers must be recreated for a new log limit to apply.".into()),
        actions,
        verify: vec!["sudo logrotate -d /etc/logrotate.d/headroom".into()],
    }
}

fn daemon_default_finding(d: &crate::collectors::logs::DaemonDefault) -> Finding {
    Finding::new(
        UNROTATED.id,
        Outcome::StructuralRisk,
        Scope::Host,
        "New containers get unlimited json-file logs",
    )
    .detail(
        "Docker's default log driver keeps every line forever. Every container created without \
         its own --log-opt max-size inherits this.",
    )
    .evidence("log-driver", d.driver.clone(), d.source.clone())
    .evidence("max-size", "not set", d.source.clone())
    .remediation(Remediation {
        summary: "Set a default log size limit for new containers".into(),
        why: "Bounds the logs of every container created from now on.".into(),
        side_effects: vec![
            "Applies only to containers created after the daemon restart; existing ones keep their setting until recreated.".into(),
            "Restarting dockerd restarts containers unless live-restore is enabled.".into(),
        ],
        restart: Some("dockerd (sudo systemctl restart docker)".into()),
        actions: vec![Action::AppSetting {
            description: "In /etc/docker/daemon.json: `\"log-driver\": \"json-file\", \"log-opts\": {\"max-size\": \"100m\", \"max-file\": \"3\"}` (or `\"log-driver\": \"local\"`).".into(),
        }],
        verify: vec!["docker info --format '{{.LoggingDriver}}'".into()],
    })
}

struct LogrotateIdle;

static LOGROTATE: RuleMeta = RuleMeta {
    id: "LOG-002",
    domain: Domain::Log,
    title: "logrotate configured but not scheduled",
    description: "logrotate rules exist, but nothing runs logrotate: no enabled logrotate.timer and \
                  no cron entry (or no running cron daemon). Every log that relies on those rules \
                  is effectively unrotated.",
    criteria: &[
        "structural_risk: logrotate rules exist and no schedule was found",
        "healthy: logrotate is scheduled",
        "not_applicable: no logrotate configuration",
    ],
    sources: &[
        "/etc/logrotate.conf, /etc/logrotate.d/",
        "systemd timers.target.wants",
        "/etc/cron.daily/logrotate, cron entries",
        "process table (cron daemon)",
    ],
    privileges: None,
    needs_window: false,
    references: &["logrotate(8)"],
};

impl Rule for LogrotateIdle {
    fn meta(&self) -> &'static RuleMeta {
        &LOGROTATE
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = LOGROTATE.id;
        let lr = &ctx.inventory.logs.logrotate;
        if lr.rules.is_empty() {
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "No logrotate configuration",
            )];
        }
        if let Some(how) = &lr.scheduled {
            return vec![
                Finding::new(id, Outcome::Healthy, Scope::Host, "logrotate is scheduled")
                    .evidence("schedule", how.clone(), "systemd timers / cron")
                    .evidence("rules", lr.rules.len().to_string(), "/etc/logrotate.d/"),
            ];
        }
        let cron = match ctx.inventory.logs.cron_running {
            Some(false) => "no cron daemon is running",
            Some(true) => "cron runs, but no job calls logrotate",
            None => "cron state unknown",
        };
        vec![Finding::new(id, Outcome::StructuralRisk, Scope::Host, "logrotate has rules but never runs")
            .detail("The rules in /etc/logrotate.d/ do nothing unless logrotate is run periodically.")
            .evidence("rules", lr.rules.len().to_string(), "/etc/logrotate.d/")
            .evidence("logrotate.timer", "not enabled", "timers.target.wants")
            .evidence("cron", cron, "process table, cron files")
            .remediation(Remediation {
                summary: "Schedule logrotate".into(),
                why: "Without a schedule, configured rotation never happens.".into(),
                side_effects: vec!["The first run may rotate and delete large amounts of old logs at once.".into()],
                restart: None,
                actions: vec![Action::AppSetting {
                    description: "`sudo systemctl enable --now logrotate.timer` (systemd), or restore /etc/cron.daily/logrotate and make sure cron runs.".into(),
                }],
                verify: vec!["systemctl list-timers logrotate.timer".into()],
            })]
    }
}

struct JournalLimit;

static JOURNAL: RuleMeta = RuleMeta {
    id: "LOG-003",
    domain: Domain::Log,
    title: "systemd journal limit vs. free space",
    description: "journald caps itself at SystemMaxUse (default 10% of the filesystem, at most 4 GiB) \
                  and keeps SystemKeepFree free (default 15%). An explicit cap larger than the free \
                  space, with no keep-free floor, lets the journal fill the disk.",
    criteria: &[
        "structural_risk: an explicit SystemMaxUse exceeds current usage plus free space, and SystemKeepFree is not set",
        "healthy: defaults, or explicit limits that fit",
        "not_applicable: no journald",
    ],
    sources: &[
        "journald.conf and journald.conf.d/",
        "journal directory size",
        "statvfs",
    ],
    privileges: None,
    needs_window: false,
    references: &["journald.conf(5)"],
};

impl Rule for JournalLimit {
    fn meta(&self) -> &'static RuleMeta {
        &JOURNAL
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = JOURNAL.id;
        let j = &ctx.inventory.logs.journald;
        if !j.present {
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "No systemd journal",
            )];
        }
        let avail = j
            .mount
            .as_ref()
            .and_then(|m| usage_by_mount(ctx).get(m).map(FsUsage::avail_bytes));
        let max = j
            .max_use
            .as_ref()
            .and_then(|(v, _)| crate::util::parse_size_bytes(v).ok());
        let base = || {
            let mut f = Finding::new(
                id,
                Outcome::Healthy,
                Scope::Host,
                "Journal limits fit the filesystem",
            )
            .evidence("journal size", fmt_bytes(j.current_size), j.dir.clone())
            .evidence(
                "SystemMaxUse",
                j.max_use
                    .as_ref()
                    .map(|(v, f)| format!("{v} ({f})"))
                    .unwrap_or_else(|| "default".into()),
                "journald.conf",
            );
            if let Some(a) = avail {
                f = f.evidence("free space", fmt_bytes(a), "statvfs");
            }
            f
        };
        match (max, avail) {
            (Some(m), Some(a)) if j.keep_free.is_none() && m > j.current_size.saturating_add(a) => {
                let mut f = base();
                f.outcome = Outcome::StructuralRisk;
                f.title = format!(
                    "Journal may grow to {} but only {} is free",
                    fmt_bytes(m),
                    fmt_bytes(a)
                );
                f.detail = "With SystemKeepFree unset and an explicit SystemMaxUse above the free space, the journal can fill the filesystem.".into();
                let cap = (j.current_size.saturating_add(a / 2)).max(64 << 20);
                vec![f.remediation(Remediation {
                    summary: "Keep the journal below the free space".into(),
                    why: "journald honours whichever limit is hit first; a keep-free floor protects the filesystem.".into(),
                    side_effects: vec!["Lower limits delete the oldest journal entries.".into()],
                    restart: Some("systemd-journald".into()),
                    actions: vec![
                        Action::Journald { key: "SystemMaxUse".into(), value: format!("{}M", cap >> 20) },
                        Action::Journald { key: "SystemKeepFree".into(), value: "15%".into() },
                    ],
                    verify: vec!["journalctl --disk-usage".into()],
                })]
            }
            _ => vec![base()],
        }
    }
}

struct DeletedOpen;

static DELETED: RuleMeta = RuleMeta {
    id: "LOG-004",
    domain: Domain::Log,
    title: "Deleted files still held open",
    description: "A file deleted while a process holds it open keeps its space until the process \
                  closes it: `df` shows the disk full while `du` finds nothing. Usually rotation \
                  without a reopen signal.",
    criteria: &[
        "confirmed_issue: a deleted file is still being written during the window",
        "structural_risk: deleted files hold more than 1 GiB, or more than 5% of their filesystem",
        "healthy: none, or only small ones",
        "permission_denied: other processes' descriptors could not be read",
    ],
    sources: &["/proc/<pid>/fd", "/proc/<pid>/fdinfo"],
    privileges: Some("root or CAP_SYS_PTRACE to read other processes' descriptors"),
    needs_window: false,
    references: &["proc(5)", "logrotate(8) copytruncate, postrotate"],
};

impl Rule for DeletedOpen {
    fn meta(&self) -> &'static RuleMeta {
        &DELETED
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = DELETED.id;
        let Some(t) = ctx.inventory.process_table() else {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "Process table unavailable",
            )];
        };
        let deleted = &ctx.inventory.logs.deleted;
        let usage = usage_by_mount(ctx);
        let mut out = Vec::new();
        let mut by_fs: BTreeMap<String, Vec<&crate::collectors::logs::DeletedFile>> =
            BTreeMap::new();
        for d in deleted {
            by_fs
                .entry(d.mount.clone().unwrap_or_else(|| "?".into()))
                .or_default()
                .push(d);
        }
        for (mount, mut files) in by_fs {
            files.sort_by_key(|d| std::cmp::Reverse(d.size));
            let held: u64 = files.iter().map(|d| d.size).sum();
            let growing: Vec<_> = files
                .iter()
                .filter(|d| {
                    ctx.windowed()
                        && ctx
                            .observation
                            .gauge(&log_key(&format!("/proc/{}/fd/{}", d.pid, d.fd), "size"))
                            .is_some_and(|g| g.last > g.first)
                })
                .collect();
            let fs_size = usage.get(&mount).map(FsUsage::size_bytes).unwrap_or(0);
            let big = held >= 1 << 30 || (fs_size > 0 && held as f64 / fs_size as f64 >= 0.05);
            let outcome = if !growing.is_empty() {
                Outcome::ConfirmedIssue
            } else if big {
                Outcome::StructuralRisk
            } else {
                continue;
            };
            let mut f = Finding::new(
                id,
                outcome,
                Scope::Mount { path: mount.clone() },
                if growing.is_empty() {
                    format!("{mount}: {} held by deleted files", fmt_bytes(held))
                } else {
                    format!("{mount}: {} deleted file(s) still being written", growing.len())
                },
            )
            .detail("This space is invisible to `du` and is released only when the process closes the file or restarts.");
            for d in files.iter().take(MAX_LISTED) {
                f = f.evidence(
                    format!("{} (pid {}, {})", d.path, d.pid, d.comm),
                    fmt_bytes(d.size),
                    format!("/proc/{}/fd/{}", d.pid, d.fd),
                );
            }
            let units: Vec<String> = files
                .iter()
                .filter_map(|d| d.unit.clone())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            f = f.remediation(Remediation {
                summary: "Make the process reopen its log files".into(),
                why: "The files were rotated or deleted without telling the writer; it keeps writing into the old, unlinked file.".into(),
                side_effects: vec!["A restart interrupts the service; prefer its reload or reopen signal when it has one.".into()],
                restart: (!units.is_empty()).then(|| units.join(", ")),
                actions: vec![Action::AppSetting {
                    description: "Send the service its reopen signal (often SIGHUP or SIGUSR1, or `systemctl reload <unit>`), and add the same to the logrotate rule's postrotate script so it does not recur.".into(),
                }],
                verify: files
                    .iter()
                    .take(3)
                    .map(|d| format!("ls -l /proc/{}/fd | grep -F {}", d.pid, shell_quote("(deleted)")))
                    .collect(),
            });
            out.push(f);
        }
        if out.is_empty() {
            if t.denied_fd_count > 0 && deleted.is_empty() {
                return vec![
                    Finding::new(
                        id,
                        Outcome::PermissionDenied,
                        Scope::Host,
                        "Other processes' open files could not be read",
                    )
                    .evidence(
                        "processes not inspected",
                        t.denied_fd_count.to_string(),
                        "/proc/<pid>/fd",
                    )
                    .unlock(crate::privileges::UNLOCK_FOREIGN_FDS),
                ];
            }
            let held: u64 = deleted.iter().map(|d| d.size).sum();
            out.push(
                Finding::new(
                    id,
                    Outcome::Healthy,
                    Scope::Host,
                    "No significant deleted files held open",
                )
                .evidence(
                    "deleted files held",
                    format!("{} ({})", deleted.len(), fmt_bytes(held)),
                    "/proc/<pid>/fd",
                ),
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::logs::{fs_key, log_key};
    use crate::rules::testkit::Kit;

    const GIB: f64 = (1u64 << 30) as f64;

    fn log(path: &str, source: LogSource, rotation: &[&str]) -> TrackedLog {
        TrackedLog {
            path: path.into(),
            stat_path: path.into(),
            source,
            size: 1 << 20,
            rotation: rotation.iter().map(|s| s.to_string()).collect(),
            mount: Some("/".into()),
            unbounded_container: false,
        }
    }

    /// Runs LOG-001 over a window of `secs` in which `/var/log/app.log`
    /// grows by `grown` bytes and `/` has `avail` bytes free at the end.
    fn run(k: &mut Kit, secs: u64, grown: f64, avail: f64) -> Vec<Finding> {
        let size = log_key("/var/log/app.log", "size");
        let ino = log_key("/var/log/app.log", "ino");
        let fs = fs_key("/");
        k.samples(&[
            (
                0,
                &[],
                &[
                    (size.as_str(), 1000.0),
                    (ino.as_str(), 7.0),
                    (fs.as_str(), avail + grown),
                ],
            ),
            (
                secs,
                &[],
                &[
                    (size.as_str(), 1000.0 + grown),
                    (ino.as_str(), 7.0),
                    (fs.as_str(), avail),
                ],
            ),
        ]);
        k.run(&Unrotated)
    }

    fn kit(rotation: &[&str]) -> Kit {
        let mut k = Kit::new();
        k.inv.logs.tracked = vec![log("/var/log/app.log", LogSource::VarLog, rotation)];
        k.inv.logs.filesystems = vec!["/".into()];
        k
    }

    fn outcome(f: &[Finding]) -> Outcome {
        f.iter()
            .find(|f| matches!(f.scope, Scope::Mount { .. }))
            .map_or(f[0].outcome, |f| f.outcome)
    }

    #[test]
    fn growth_without_rotation_is_graded_by_time_to_full() {
        let week = CONFIRM_HORIZON_S;
        // 1 byte/s: time to full equals the free space in bytes.
        let ten_min = CONFIRM_WINDOW_MS / 1000;
        let mut k = kit(&[]);
        assert_eq!(
            outcome(&run(&mut k, ten_min, ten_min as f64, week)),
            Outcome::ConfirmedIssue,
            "exactly 7 days"
        );
        assert_eq!(
            outcome(&run(&mut k, ten_min, ten_min as f64, week + 1.0)),
            Outcome::StructuralRisk,
            "7 days + 1 s"
        );
        assert_eq!(
            outcome(&run(&mut k, ten_min - 1, (ten_min - 1) as f64, week)),
            Outcome::ProbableIssue,
            "window 1 s short"
        );
        // 200 GiB free and a slow log: a risk with a deadline, not an error.
        let f = run(&mut k, 60, 60.0 * 100_000.0, 200.0 * GIB);
        assert_eq!(outcome(&f), Outcome::StructuralRisk);
        assert!(f.iter().any(|f| f.title.contains("full in about")), "{f:?}");
    }

    #[test]
    fn rotation_makes_growth_healthy_whatever_the_size() {
        let mut k = kit(&[
            "logrotate rule /var/log/*.log in /etc/logrotate.d/app (logrotate.timer is enabled)",
        ]);
        k.inv.logs.tracked[0].size = 22 << 30;
        let f = run(&mut k, 600, 600.0 * 1_000_000.0, 1.0 * GIB);
        assert_eq!(outcome(&f), Outcome::Healthy, "{f:?}");
    }

    #[test]
    fn idle_unrotated_log_needs_a_long_window_and_size_is_not_danger() {
        let mut k = kit(&[]);
        k.inv.logs.tracked[0].size = 22 << 30;
        assert_eq!(
            outcome(&run(&mut k, 60, 0.0, 10.0 * GIB)),
            Outcome::InsufficientData
        );
        assert_eq!(
            outcome(&run(&mut k, 600, 0.0, 10.0 * GIB)),
            Outcome::Healthy
        );
    }

    #[test]
    fn rotation_seen_during_the_window_counts() {
        let mut k = kit(&[]);
        let size = log_key("/var/log/app.log", "size");
        let fs = fs_key("/");
        k.samples(&[
            (0, &[], &[(size.as_str(), 5000.0), (fs.as_str(), GIB)]),
            (300, &[], &[(size.as_str(), 10.0), (fs.as_str(), GIB)]),
        ]);
        assert_eq!(outcome(&k.run(&Unrotated)), Outcome::Healthy);
    }

    #[test]
    fn instant_review_cannot_judge_unrotated_logs() {
        let mut k = kit(&[]);
        assert_eq!(k.run(&Unrotated)[0].outcome, Outcome::InsufficientData);
        let mut k = kit(&["rotated copy app.log.1 written 0 day(s) ago"]);
        assert_eq!(k.run(&Unrotated)[0].outcome, Outcome::Healthy);
    }

    #[test]
    fn pm2_and_container_logs_get_source_specific_plans() {
        let mut k = Kit::new();
        k.inv.logs.filesystems = vec!["/".into()];
        k.inv.logs.tracked = vec![
            log(
                "/home/app/.pm2/logs/api-out.log",
                LogSource::Open {
                    pid: 9,
                    comm: "PM2 v5.3.0: God".into(),
                },
                &[],
            ),
            log(
                "/var/lib/docker/containers/c/c-json.log",
                LogSource::Container { name: "web".into() },
                &[],
            ),
            log("/var/log/app.log", LogSource::VarLog, &[]),
        ];
        let fs = fs_key("/");
        let keys: Vec<String> = k
            .inv
            .logs
            .tracked
            .iter()
            .map(|l| log_key(&l.stat_path, "size"))
            .collect();
        let first: Vec<(&str, f64)> = keys
            .iter()
            .map(|k| (k.as_str(), 0.0))
            .chain([(fs.as_str(), GIB)])
            .collect();
        let second: Vec<(&str, f64)> = keys
            .iter()
            .map(|k| (k.as_str(), 1e6))
            .chain([(fs.as_str(), GIB - 3e6)])
            .collect();
        k.samples(&[(0, &[], &first), (600, &[], &second)]);
        let f = k.run(&Unrotated);
        let r = f
            .iter()
            .find_map(|f| f.remediation.as_ref())
            .expect("remediation");
        let text = format!("{:?}", r.actions);
        assert!(text.contains("pm2 install pm2-logrotate"), "{text}");
        assert!(text.contains("max-size=100m"), "{text}");
        // Only the plain file gets a logrotate rule: never PM2 or container logs.
        let rules: Vec<_> = r
            .actions
            .iter()
            .filter_map(|a| match a {
                Action::Logrotate { path } => Some(path.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(rules, vec!["/var/log/app.log"]);
    }

    #[test]
    fn deadline_wording_boundaries() {
        let day = 86_400.0;
        let year = 365.25 * day;
        assert_eq!(days(day), "about 24h00m");
        assert_eq!(days(2.0 * day), "about 2 days");
        assert_eq!(days(2.0 * year - 1.0), "about 730 days");
        assert_eq!(days(2.0 * year), "about 2 years");
        assert_eq!(days(15_596.0 * day), "about 43 years");
    }
}

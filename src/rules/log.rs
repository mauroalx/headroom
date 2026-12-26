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

pub static RULES: &[&dyn Rule] = &[
    &Unrotated,
    &LogrotateIdle,
    &JournalLimit,
    &DeletedOpen,
    &RotationLag,
];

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
pub(crate) struct Growth {
    pub(crate) bytes: u64,
    pub(crate) rotated: bool,
}

pub(crate) fn growth(ctx: &Context, l: &TrackedLog) -> Option<Growth> {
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

pub(crate) fn label(l: &TrackedLog) -> String {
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

/// A growth rate as bytes per minute, the unit people reason about logs in.
pub(crate) fn per_min(bytes_per_s: f64) -> String {
    format!("{}/min", fmt_bytes((bytes_per_s * 60.0) as u64))
}

/// Growth expected between two rotations of `rule` at `bytes_per_s`, when the
/// rule rotates on a schedule only. `None` when a size or maxsize directive
/// bounds the file regardless of the schedule, or there is no schedule.
pub(crate) fn interval_growth(
    rule: &crate::collectors::logs::LogrotateRule,
    bytes_per_s: f64,
) -> Option<f64> {
    match (rule.period_s, rule.max_bytes) {
        (Some(p), None) => Some(bytes_per_s * p as f64),
        _ => None,
    }
}

/// Whether a log growing at `bytes_per_s` can fill `avail` bytes despite its
/// rotation: it has none, or its schedule lets more than `avail` accumulate
/// between two rotations.
pub(crate) fn outgrows_rotation(l: &TrackedLog, bytes_per_s: f64, avail: f64) -> bool {
    l.rotation.is_empty()
        || l.logrotate
            .as_ref()
            .and_then(|r| interval_growth(r, bytes_per_s))
            .is_some_and(|g| g >= avail)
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
                .evidence(
                    "growth during window",
                    format!("+{} in {} ({})", fmt_bytes(grown), fmt_duration_ms(window_ms), per_min(rate)),
                    "file sizes",
                )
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

struct RotationLag;

/// Share of a full filesystem's used space one rotated log must hold to be
/// named as the cause.
const CULPRIT_SHARE: f64 = 0.10;

static LAG: RuleMeta = RuleMeta {
    id: "LOG-005",
    domain: Domain::Log,
    title: "Rotation that does not keep up",
    description: "A logrotate rule only helps if rotation keeps pace with the log. Checks logs that \
                  logrotate covers: whether they fill a full filesystem anyway, whether rotation has \
                  stalled (logrotate's state file), and whether one rotation interval of growth fits \
                  in the free space.",
    criteria: &[
        "confirmed_issue: the filesystem is full (IO-004 confirmed level) and a covered log holds >= 10% of its used space",
        "confirmed_issue: one rotation interval of the growth measured over >= 10 min exceeds the free space and the rule has no size/maxsize",
        "probable_issue: the same over a shorter window",
        "structural_risk: the last rotation recorded is older than twice the rule's interval plus a day",
        "healthy: covered logs fit within their rotation",
        "not_applicable: no log is covered by a logrotate rule",
    ],
    sources: &[
        "/etc/logrotate.conf and included files (frequency, size, maxsize)",
        "/var/lib/logrotate/status (last rotation per file)",
        "log file sizes, sampled every interval",
        "statvfs(2)",
    ],
    privileges: Some("root, to read logs and logrotate state that are not world-readable"),
    needs_window: false,
    references: &["logrotate(8)"],
};

fn period_word(s: u64) -> String {
    match s {
        3600 => "hourly".into(),
        86_400 => "daily".into(),
        604_800 => "weekly".into(),
        2_678_400 => "monthly".into(),
        31_622_400 => "yearly".into(),
        _ => format!("every {}", fmt_duration_ms(s.saturating_mul(1000))),
    }
}

impl Rule for RotationLag {
    fn meta(&self) -> &'static RuleMeta {
        &LAG
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = LAG.id;
        let covered: Vec<&TrackedLog> = ctx
            .inventory
            .logs
            .tracked
            .iter()
            .filter(|l| l.logrotate.is_some() && !matches!(l.source, LogSource::Deleted { .. }))
            .collect();
        if covered.is_empty() {
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "No log is covered by a logrotate rule",
            )];
        }
        let usage = usage_by_mount(ctx);
        let now_s = ((ctx.observation.start_unix_ms + ctx.observation.duration_ms) / 1000) as i64;
        let window_ms = ctx.observation.duration_ms;
        let mut out = Vec::new();
        // One finding per (rule file, filesystem): logs sharing a rule get
        // the same fix, so the plan shows it once.
        let mut groups: BTreeMap<(String, String), Vec<Hit>> = BTreeMap::new();
        for l in &covered {
            let Some(rule) = &l.logrotate else { continue };
            let u = l.mount.as_ref().and_then(|m| usage.get(m));
            let mut reasons: Vec<(Outcome, String)> = Vec::new();
            if let Some(u) = u {
                let size_b = u.blocks.saturating_mul(u.frsize);
                let used = u.blocks.saturating_sub(u.bfree).saturating_mul(u.frsize);
                let pct = if size_b == 0 {
                    0.0
                } else {
                    100.0 * used as f64 / (used + u.avail_bytes()) as f64
                };
                let full = crate::rules::io::capacity_outcome(pct, 0.0, u.avail_bytes())
                    == Outcome::ConfirmedIssue;
                if full && used > 0 && l.size as f64 >= CULPRIT_SHARE * used as f64 {
                    reasons.push((
                        Outcome::ConfirmedIssue,
                        format!(
                            "holds {} ({:.0}% of the used space) on a full filesystem",
                            fmt_bytes(l.size),
                            100.0 * l.size as f64 / used as f64
                        ),
                    ));
                }
                if let (Some(p), true) = (rule.period_s, ctx.windowed()) {
                    let per_period = growth(ctx, l)
                        .filter(|g| !g.rotated && g.bytes > 0)
                        .and_then(|g| {
                            interval_growth(
                                rule,
                                g.bytes as f64 / (window_ms.max(1) as f64 / 1000.0),
                            )
                        });
                    if let Some(per_period) = per_period {
                        if per_period >= u.avail_bytes() as f64 {
                            let o = if window_ms >= CONFIRM_WINDOW_MS {
                                Outcome::ConfirmedIssue
                            } else {
                                Outcome::ProbableIssue
                            };
                            reasons.push((
                                o,
                                format!(
                                    "grows ~{} per {} rotation interval, more than the {} free",
                                    fmt_bytes(per_period as u64),
                                    period_word(p),
                                    fmt_bytes(u.avail_bytes())
                                ),
                            ));
                        }
                    }
                }
            }
            // logrotate skips a scheduled rotation for `size` rules (size
            // only), files under `minsize`, and empty files with
            // `notifempty`: an old rotation date is expected for those.
            let schedule_applies = !rule.size_only
                && rule.min_bytes.is_none_or(|m| l.size >= m)
                && !(rule.notifempty && l.size == 0);
            if let (Some(p), Some(last), true) = (rule.period_s, l.last_rotated, schedule_applies) {
                let age = now_s.saturating_sub(last);
                if age > 2 * p as i64 + 86_400 {
                    reasons.push((
                        Outcome::StructuralRisk,
                        format!(
                            "last rotated {} ago although the rule is {}",
                            days(age as f64),
                            period_word(p)
                        ),
                    ));
                }
            }
            let Some(worst) = reasons.iter().map(|r| r.0).min_by_key(|o| outcome_rank(*o)) else {
                continue;
            };
            let key = (
                rule.file.clone(),
                l.mount.clone().unwrap_or_else(|| "/".into()),
            );
            groups.entry(key).or_default().push(Hit {
                log: l,
                rule,
                reasons,
                worst,
            });
        }
        for ((file, mount), mut hits) in groups {
            hits.sort_by_key(|h| std::cmp::Reverse(h.log.size));
            out.push(lag_finding(&file, &mount, &hits, usage.get(&mount), now_s));
        }
        if out.is_empty() {
            out.push(
                Finding::new(
                    id,
                    Outcome::Healthy,
                    Scope::Host,
                    format!(
                        "{} log(s) covered by logrotate keep up with their rotation",
                        covered.len()
                    ),
                )
                .evidence(
                    "logs checked",
                    covered.len().to_string(),
                    "logrotate rules",
                ),
            );
        }
        out
    }
}

struct Hit<'a> {
    log: &'a TrackedLog,
    rule: &'a crate::collectors::logs::LogrotateRule,
    reasons: Vec<(Outcome, String)>,
    worst: Outcome,
}

/// One LOG-005 finding for logs that share a logrotate file and filesystem.
fn lag_finding(file: &str, mount: &str, hits: &[Hit], u: Option<&FsUsage>, now_s: i64) -> Finding {
    let worst = hits
        .iter()
        .map(|h| h.worst)
        .min_by_key(|o| outcome_rank(*o))
        .unwrap_or(Outcome::StructuralRisk);
    let first = &hits[0];
    let paths: Vec<&str> = hits.iter().map(|h| h.log.path.as_str()).collect();
    let title = if hits.len() == 1 {
        format!(
            "{}: logrotate covers it, but {}",
            first.log.path, first.reasons[0].1
        )
    } else {
        format!(
            "{}: logrotate covers them, but {} {}",
            paths.join(", "),
            first.log.path.rsplit('/').next().unwrap_or(&first.log.path),
            first.reasons[0].1
        )
    };
    let mut f = Finding::new(
        LAG.id,
        worst,
        Scope::Mount {
            path: mount.to_string(),
        },
        title,
    )
    .detail(
        "A logrotate rule only rotates when logrotate runs and the rule's interval has passed. \
         Without size/maxsize, a log that grows fast fills the disk between two runs, and a \
         full disk can then stop rotation itself (compression needs space).",
    );
    for h in hits {
        let why: Vec<&str> = h.reasons.iter().map(|r| r.1.as_str()).collect();
        f = f.evidence(
            format!("{} ({})", h.log.path, fmt_bytes(h.log.size)),
            why.join("; "),
            "stat",
        );
        if let Some(last) = h.log.last_rotated {
            let age = now_s.saturating_sub(last);
            let mut v = crate::util::rfc3339_utc(last.max(0) as u64 * 1000);
            // Since the last rotation the file started from empty, so its
            // size over its age is the average write rate.
            if age >= 3600 {
                v.push_str(&format!(
                    " (since then ~{}/day)",
                    fmt_bytes((h.log.size as f64 / age as f64 * 86_400.0) as u64)
                ));
            }
            f = f.evidence(
                format!("last rotation of {}", h.log.path),
                v,
                "/var/lib/logrotate/status",
            );
        }
    }
    let rule = first.rule;
    f = f.evidence(
        "rule",
        format!(
            "{} ({}, {})",
            file,
            rule.period_s.map_or("no frequency".into(), period_word),
            rule.max_bytes.map_or("no size limit".into(), |b| format!(
                "maxsize {}",
                fmt_bytes(b)
            ))
        ),
        file.to_string(),
    );
    if let Some(u) = u {
        f = f.evidence(
            "free space",
            fmt_bytes(u.avail_bytes()),
            format!("statvfs({mount})"),
        );
    }
    if worst == Outcome::ProbableIssue {
        f = f.note(
            "Growth measured over a short window; `headroom watch --duration 1h` confirms it.",
        );
    }
    let quoted: Vec<String> = paths.iter().map(|p| shell_quote(p)).collect();
    let largest = shell_quote(&first.log.path);
    f.remediation(Remediation {
        summary: format!("Make rotation keep up in {file}"),
        why: "Rotation must run before the logs outgrow the free space; a size limit rotates on size, not only on the calendar.".into(),
        side_effects: vec![
            "[RISK] Rotating or truncating deletes old log data: check retention needs first.".into(),
            "maxsize is checked only when logrotate runs: run it at least hourly for a size limit to act within the hour.".into(),
        ],
        restart: None,
        actions: vec![
            Action::AppSetting {
                description: format!(
                    "Add `maxsize 500M` (sized to the free space) to the block for {} in {file}, then dry-run it: `sudo logrotate -d {}`.",
                    paths.join(", "),
                    shell_quote(file)
                ),
            },
            Action::AppSetting {
                description: "Run logrotate hourly: `sudo systemctl edit logrotate.timer` with `[Timer]` `OnCalendar=` and `OnCalendar=hourly`.".into(),
            },
            Action::AppSetting {
                description: format!(
                    "Find what writes so much: `sudo tail -n 20000 {largest} | cut -c17-80 | sort | uniq -c | sort -rn | head`. A noisy service is the root cause; rotation only contains it."
                ),
            },
            Action::AppSetting {
                description: format!(
                    "To free space now: `sudo logrotate -f {}`; if the disk is too full for that, `sudo truncate -s 0 {}` ([RISK] discards their content).",
                    shell_quote(file),
                    quoted.join(" ")
                ),
            },
        ],
        verify: vec![format!("ls -l {}; df -h {}", quoted.join(" "), shell_quote(mount))],
    })
}

/// Lower is worse.
fn outcome_rank(o: Outcome) -> u8 {
    match o {
        Outcome::ConfirmedIssue => 0,
        Outcome::ProbableIssue => 1,
        Outcome::StructuralRisk => 2,
        _ => 3,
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
            logrotate: None,
            last_rotated: None,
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

    fn covered(
        path: &str,
        period: Option<u64>,
        max: Option<u64>,
        size: u64,
        last: Option<i64>,
    ) -> TrackedLog {
        let mut l = log(path, LogSource::VarLog, &["logrotate rule"]);
        l.size = size;
        l.mount = Some("/var/log".into());
        l.logrotate = Some(crate::collectors::logs::LogrotateRule {
            pattern: path.into(),
            file: "/etc/logrotate.d/rsyslog".into(),
            period_s: period,
            max_bytes: max,
            ..Default::default()
        });
        l.last_rotated = last;
        l
    }

    fn fs(k: &mut Kit, total: u64, avail: u64) {
        k.inv.mounts = Ok(vec![crate::collectors::block::Mount {
            mount_point: "/var/log".into(),
            source: "/dev/mapper/vg-varlog".into(),
            fstype: "ext4".into(),
            options: vec![],
            usage: Ok(FsUsage {
                blocks: total,
                bfree: avail,
                bavail: avail,
                frsize: 1,
                files: 0,
                ffree: 0,
            }),
        }]);
    }

    #[test]
    fn lag_names_a_rotated_log_that_fills_a_full_filesystem() {
        let gib = 1u64 << 30;
        let mut k = Kit::new();
        fs(&mut k, 20 * gib, 20 * 1024);
        // 10% of used space exactly is enough; just below is not.
        let used = 20 * gib - 20 * 1024;
        k.inv.logs.tracked = vec![covered(
            "/var/log/syslog",
            Some(604_800),
            None,
            used / 10,
            None,
        )];
        let f = k.run(&RotationLag);
        assert_eq!(f[0].outcome, Outcome::ConfirmedIssue, "{f:#?}");
        assert!(
            f[0].title.contains("logrotate covers it, but holds"),
            "{}",
            f[0].title
        );
        k.inv.logs.tracked = vec![covered(
            "/var/log/syslog",
            Some(604_800),
            None,
            used / 10 - 1,
            None,
        )];
        assert_eq!(k.run(&RotationLag)[0].outcome, Outcome::Healthy);
        // Not full: a big rotated log is not a problem by itself.
        fs(&mut k, 20 * gib, 10 * gib);
        k.inv.logs.tracked = vec![covered(
            "/var/log/syslog",
            Some(604_800),
            None,
            9 * gib,
            None,
        )];
        assert_eq!(k.run(&RotationLag)[0].outcome, Outcome::Healthy);
    }

    #[test]
    fn lag_detects_stalled_rotation_from_the_state_file() {
        let mut k = Kit::new();
        fs(&mut k, 100 << 30, 50 << 30);
        let day = 86_400i64;
        k.samples(&[(1_000_000, &[], &[])]);
        let now = 1_000_000i64;
        let limit = 2 * day + day; // daily rule: 2 intervals + 1 day
        k.inv.logs.tracked = vec![covered(
            "/var/log/syslog",
            Some(86_400),
            None,
            1 << 20,
            Some(now - limit),
        )];
        assert_eq!(
            k.run(&RotationLag)[0].outcome,
            Outcome::Healthy,
            "exactly at the limit"
        );
        k.inv.logs.tracked[0].last_rotated = Some(now - limit - 1);
        let f = k.run(&RotationLag);
        assert_eq!(f[0].outcome, Outcome::StructuralRisk);
        assert!(
            f[0].title.contains("last rotated") && f[0].title.contains("daily"),
            "{}",
            f[0].title
        );
        // minsize: a file below it is not rotated on schedule (Debian's wtmp).
        let set = |k: &mut Kit, f: &dyn Fn(&mut crate::collectors::logs::LogrotateRule)| {
            f(k.inv.logs.tracked[0].logrotate.as_mut().unwrap())
        };
        set(&mut k, &|r| r.min_bytes = Some((1 << 20) + 1));
        assert_eq!(
            k.run(&RotationLag)[0].outcome,
            Outcome::Healthy,
            "size 1 MiB < minsize"
        );
        set(&mut k, &|r| r.min_bytes = Some(1 << 20));
        assert_eq!(
            k.run(&RotationLag)[0].outcome,
            Outcome::StructuralRisk,
            "size == minsize rotates"
        );
        set(&mut k, &|r| {
            r.min_bytes = None;
            r.size_only = true;
        });
        assert_eq!(
            k.run(&RotationLag)[0].outcome,
            Outcome::Healthy,
            "size-only rule ignores the calendar"
        );
        set(&mut k, &|r| {
            r.size_only = false;
            r.notifempty = true;
        });
        k.inv.logs.tracked[0].size = 0;
        assert_eq!(
            k.run(&RotationLag)[0].outcome,
            Outcome::Healthy,
            "empty with notifempty"
        );
        k.inv.logs.tracked[0].size = 1 << 20;
        // No frequency known: no staleness claim.
        k.inv.logs.tracked = vec![covered("/var/log/syslog", None, None, 1 << 20, Some(0))];
        assert_eq!(k.run(&RotationLag)[0].outcome, Outcome::Healthy);
    }

    #[test]
    fn lag_compares_one_interval_of_growth_with_free_space() {
        let mut k = Kit::new();
        let key = log_key("/var/log/syslog", "size");
        let run = |k: &mut Kit, secs: u64, grown: f64, avail: u64, max: Option<u64>| {
            fs(k, 100 << 30, avail);
            k.inv.logs.tracked = vec![covered("/var/log/syslog", Some(86_400), max, 1 << 20, None)];
            k.samples(&[
                (0, &[], &[(key.as_str(), 0.0)]),
                (secs, &[], &[(key.as_str(), grown)]),
            ]);
            k.run(&RotationLag)[0].outcome
        };
        // 1 byte/s for a day = 86_400 bytes per interval.
        assert_eq!(
            run(&mut k, 600, 600.0, 86_400, None),
            Outcome::ConfirmedIssue,
            "exactly the free space"
        );
        assert_eq!(
            run(&mut k, 600, 600.0, 86_401, None),
            Outcome::Healthy,
            "one byte more free"
        );
        assert_eq!(
            run(&mut k, 599, 599.0, 86_400, None),
            Outcome::ProbableIssue,
            "short window"
        );
        assert_eq!(
            run(&mut k, 600, 600.0, 86_400, Some(100 << 20)),
            Outcome::Healthy,
            "maxsize rotates on size"
        );
    }

    #[test]
    fn lag_not_applicable_without_covered_logs() {
        let mut k = kit(&[]);
        assert_eq!(k.run(&RotationLag)[0].outcome, Outcome::NotApplicable);
    }
}

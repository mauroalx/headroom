//! File-descriptor rules: live usage against the effective `RLIMIT_NOFILE`,
//! and the lineage of where that limit comes from (kernel ceiling, systemd
//! manager default, unit directive, PAM, container runtime).

use std::collections::BTreeMap;

use crate::collectors::processes::{FdState, ProcessInfo, ProcessTable};
use crate::collectors::systemd::{self, BUILTIN_DEFAULT_NOFILE};
use crate::engine::registry::{Context, Domain, Rule, RuleMeta};
use crate::model::{Action, Evidence, Finding, Outcome, Remediation, Scope};
use crate::plugins::workloads::{self, WorkloadKind};
use crate::privileges::UNLOCK_FOREIGN_FDS;
use crate::rules::{pct, process_in_focus, process_scope, unit_in_focus};
use crate::util::fmt_int;
use crate::util::shell_quote;

pub static RULES: &[&dyn Rule] = &[&FdUsage, &FdLowLimit, &FdPamIgnored, &FdSystemCeiling];

/// Soft NOFILE at or below this caps a network service at a few thousand
/// concurrent connections. Shared with the container ulimit rule.
pub const LOW_NOFILE: u64 = 4096;

/// Values at or above 2^62 (systemd sets fs.file-max to LONG_MAX) are
/// unlimited for any practical purpose.
const EFFECTIVELY_UNLIMITED: u64 = 1 << 62;
/// Baseline recommendation for network daemons.
const RECOMMENDED_NOFILE: u64 = 65_536;

/// Processes that matter for service-level checks: listener owners and
/// detected workloads (the topmost process of each).
fn service_processes<'a>(ctx: &'a Context) -> Vec<&'a ProcessInfo> {
    let Some(t) = ctx.inventory.process_table() else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = t.inode_owners.values().flatten().copied().collect();
    pids.extend(ctx.workloads.iter().map(|w| w.pid));
    pids.sort_unstable();
    pids.dedup();
    pids.into_iter()
        .filter_map(|p| t.get(p))
        .filter(|p| p.pid != 1 && p.comm != "systemd")
        .filter(|p| process_in_focus(ctx, p))
        .collect()
}

fn soft_nofile(p: &ProcessInfo) -> Option<Option<u64>> {
    p.limits
        .as_ref()
        .ok()
        .and_then(|l| l.nofile.as_ref())
        .map(|r| r.soft)
}

fn hard_nofile(p: &ProcessInfo) -> Option<Option<u64>> {
    p.limits
        .as_ref()
        .ok()
        .and_then(|l| l.nofile.as_ref())
        .map(|r| r.hard)
}

fn fmt_limit(v: Option<u64>) -> String {
    match v {
        Some(n) if n < EFFECTIVELY_UNLIMITED => fmt_int(n),
        _ => "unlimited".into(),
    }
}

/// Where the process's NOFILE limit most likely comes from.
fn lineage(ctx: &Context, p: &ProcessInfo) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    if let Some(v) = ctx.inventory.sysctl("fs.nr_open") {
        out.push((
            "kernel per-process ceiling (fs.nr_open)".into(),
            v.parse::<u64>()
                .map(fmt_int)
                .unwrap_or_else(|_| v.to_string()),
            "/proc/sys/fs/nr_open".into(),
        ));
    }
    if let Some(c) = &p.container_id {
        out.push((
            "container".into(),
            c.chars().take(12).collect(),
            "cgroup path".into(),
        ));
        return out;
    }
    let Some(unit) = &p.unit else { return out };
    let m = &ctx.inventory.manager;
    match &m.default_limit_nofile {
        Some(d) => out.push((
            "systemd DefaultLimitNOFILE".into(),
            d.value.clone(),
            d.source.clone(),
        )),
        None => out.push((
            "systemd DefaultLimitNOFILE (built-in)".into(),
            format!(
                "{}:{}",
                fmt_limit(BUILTIN_DEFAULT_NOFILE.0),
                fmt_limit(BUILTIN_DEFAULT_NOFILE.1)
            ),
            "systemd default".into(),
        )),
    }
    if let Some(l) = ctx.inventory.units.get(unit) {
        match l.directives.get("LimitNOFILE") {
            Some(d) => out.push((
                format!("{unit} LimitNOFILE"),
                d.value.clone(),
                d.source.clone(),
            )),
            None => out.push((
                format!("{unit} LimitNOFILE"),
                "not set (inherits manager default)".into(),
                l.fragment
                    .clone()
                    .unwrap_or_else(|| "unit file not found".into()),
            )),
        }
    }
    out
}

fn with_lineage(mut f: Finding, ctx: &Context, p: &ProcessInfo) -> Finding {
    for (label, value, source) in lineage(ctx, p) {
        f = f.evidence(&label, value, &source);
    }
    f
}

/// Remediation raising NOFILE for the process's owner (unit or container).
fn raise_nofile(ctx: &Context, p: &ProcessInfo, open: Option<u64>) -> Remediation {
    let nr_open = ctx.inventory.sysctl_u64("fs.nr_open");
    let mut target = RECOMMENDED_NOFILE.max(open.unwrap_or(0).saturating_mul(4));
    // A "raise" must actually raise: never propose the current value.
    let soft = soft_nofile(p).flatten();
    if let Some(s) = soft.filter(|s| *s >= target) {
        target = s.saturating_mul(2);
    }
    // The kernel's per-process ceiling caps any limit: stay under it when
    // that still raises the limit, otherwise fs.nr_open must go up first.
    let mut raise_ceiling = None;
    if let Some(n) = nr_open.filter(|n| target > *n) {
        if n > soft.unwrap_or(0) {
            target = n;
        } else {
            raise_ceiling = Some(n);
        }
    }
    let target_s = target.to_string();
    let mut r = Remediation {
        summary: format!("Raise the open-file limit of {} to {}", p.comm, fmt_int(target)),
        why: "Every socket, pipe and file consumes a descriptor. When a process reaches its soft \
              RLIMIT_NOFILE, accept() and open() fail with EMFILE: new connections are refused or \
              reset while the process otherwise looks healthy."
            .into(),
        side_effects: vec![
            "Descriptors themselves are cheap; kernel memory grows with the sockets/files actually open, not with the limit.".into(),
            "Some software (select()-based code) misbehaves with descriptors above 1024; confirm the application uses poll/epoll.".into(),
        ],
        restart: None,
        actions: Vec::new(),
        verify: vec![format!("grep 'Max open files' /proc/{}/limits", p.pid)],
    };
    if let Some(n) = raise_ceiling {
        r.actions.push(Action::Sysctl {
            key: "fs.nr_open".into(),
            value: target_s.clone(),
            current: Some(n.to_string()),
        });
    }
    if let Some(c) = &p.container_id {
        r.actions.push(Action::AppSetting {
            description: format!(
                "Recreate container {} with `--ulimit nofile={target_s}:{target_s}` (docker run) or \
                 `ulimits: {{nofile: {{soft: {target_s}, hard: {target_s}}}}}` (compose). A running container's limit cannot be changed in place.",
                &c[..c.len().min(12)]
            ),
        });
        r.restart = Some("the container must be recreated".into());
    } else if let Some(unit) = p
        .unit
        .as_ref()
        .filter(|u| crate::rules::overridable_unit(u))
    {
        r.actions.push(Action::SystemdOverride {
            unit: unit.clone(),
            section: "Service".into(),
            directives: vec![("LimitNOFILE".into(), target_s.clone())],
        });
        r.restart = Some(format!(
            "{unit} must be restarted; active connections will be dropped"
        ));
        r.verify.push(format!(
            "systemctl show {} -p LimitNOFILE",
            shell_quote(unit)
        ));
    } else if let Some(unit) = &p.unit {
        // A scope (login session, transient run) or other non-service
        // unit: there is nothing to override or restart.
        r.actions.push(Action::AppSetting {
            description: format!(
                "{} runs in {unit}, which is not a service (it was started from a login session or a \
                 transient scope). Run it as a systemd service with `LimitNOFILE={target_s}`, or raise the \
                 limit in the shell that launches it (`ulimit -n {target_s}`, up to the hard limit).",
                p.comm
            ),
        });
    } else {
        r.actions.push(Action::AppSetting {
            description: format!(
                "{} is not managed by systemd or a container runtime; raise the limit in whatever starts it \
                 (e.g. `ulimit -n {target_s}` in its launcher script, or its supervisor's configuration).",
                p.comm
            ),
        });
    }
    r
}

struct FdUsage;

static FD_USAGE: RuleMeta = RuleMeta {
    id: "FD-001",
    domain: Domain::Fd,
    title: "Open file descriptors vs. the process soft limit",
    description: "Counts live descriptors in /proc/<pid>/fd for network-facing services and detected \
                  workloads and compares them with the soft RLIMIT_NOFILE the process actually runs with.",
    criteria: &[
        "confirmed_issue: open descriptors >= 95% of the soft limit (EMFILE imminent or occurring)",
        "structural_risk: open descriptors >= 70% of the soft limit",
        "healthy: below 70%",
        "permission_denied: the fd table could not be listed (other users' processes need root or CAP_SYS_PTRACE)",
    ],
    sources: &["/proc/<pid>/fd", "/proc/<pid>/limits"],
    privileges: Some("root or CAP_SYS_PTRACE for processes of other users"),
    needs_window: false,
    references: &[
        "getrlimit(2)",
        "proc_pid_limits(5)",
        "https://www.kernel.org/doc/html/latest/filesystems/proc.html",
    ],
};

impl Rule for FdUsage {
    fn meta(&self) -> &'static RuleMeta {
        &FD_USAGE
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = FD_USAGE.id;
        let Some(table) = ctx.inventory.process_table() else {
            if let Err(e) = &ctx.inventory.processes {
                return vec![crate::rules::unreadable(
                    id,
                    Scope::Host,
                    "process table",
                    e,
                )];
            }
            return Vec::new();
        };
        let mut out = Vec::new();
        // Healthy processes grouped by prefork master (nginx, gunicorn,
        // php-fpm workers): one line per group instead of one per worker.
        let mut healthy: BTreeMap<u32, Vec<(&ProcessInfo, u64, u64)>> = BTreeMap::new();
        for p in service_processes(ctx) {
            let scope = process_scope(p);
            let soft = soft_nofile(p);
            match (&p.fds, soft) {
                (FdState::Denied, _) => out.push(
                    Finding::new(id, Outcome::PermissionDenied, scope, format!("Process FD count for pid {} ({})", p.pid, p.comm))
                        .detail("The kernel refused to list this process's descriptor table.")
                        .unlock(UNLOCK_FOREIGN_FDS),
                ),
                (FdState::BudgetExhausted, _) => out.push(
                    Finding::new(id, Outcome::InsufficientData, scope, format!("Process FD count for pid {} ({}) skipped", p.pid, p.comm))
                        .detail("The per-run descriptor-scan budget was spent before this process was reached."),
                ),
                (FdState::Unavailable(e), _) => out.push(crate::rules::unreadable(id, scope, &format!("FD table of pid {}", p.pid), e)),
                (FdState::Counted { .. }, None) => out.push(
                    Finding::new(id, Outcome::InsufficientData, scope, format!("Limits of pid {} ({}) unreadable", p.pid, p.comm))
                        .detail("/proc/<pid>/limits could not be read, so usage cannot be compared with a ceiling."),
                ),
                (FdState::Counted { open, .. }, Some(None)) => out.push(
                    Finding::new(id, Outcome::Healthy, scope, format!("{}: {} open files, no soft limit", p.comm, fmt_int(*open)))
                        .evidence("open descriptors", fmt_int(*open), "/proc/<pid>/fd"),
                ),
                (FdState::Counted { open, .. }, Some(Some(limit))) => {
                    let used = pct(*open as f64, limit as f64);
                    if used < 70.0 {
                        healthy.entry(group_root(table, p).pid).or_default().push((p, *open, limit));
                        continue;
                    }
                    let (outcome, title) = if used >= 95.0 {
                        (Outcome::ConfirmedIssue, format!("{} at {:.0}% of its open-file limit", p.comm, used))
                    } else if used >= 70.0 {
                        (Outcome::StructuralRisk, format!("{} at {:.0}% of its open-file limit", p.comm, used))
                    } else {
                        (Outcome::Healthy, format!("{}: {} open files of {} ({:.0}%)", p.comm, fmt_int(*open), fmt_int(limit), used))
                    };
                    let mut f = Finding::new(id, outcome, scope, title)
                        .evidence("open descriptors", fmt_int(*open), "/proc/<pid>/fd")
                        .evidence("soft limit (Max open files)", fmt_int(limit), "/proc/<pid>/limits");
                    if outcome.is_actionable() {
                        f = with_lineage(f, ctx, p)
                            .detail("Once the soft limit is reached, accept() and open() fail with EMFILE.")
                            .remediation(raise_nofile(ctx, p, Some(*open)));
                    }
                    out.push(f);
                }
            }
        }
        for (root, members) in healthy {
            out.push(healthy_fd_group(table, root, &members));
        }
        // Processes outside the service set: report only problems, plus one
        // aggregate blind-spot line so nothing is silently skipped.
        let service: Vec<u32> = service_processes(ctx).iter().map(|p| p.pid).collect();
        let mut denied_other = 0usize;
        for p in table.processes.iter().filter(|p| !service.contains(&p.pid)) {
            if ctx.focus.service.is_some() || ctx.focus.port.is_some() {
                continue;
            }
            match (&p.fds, soft_nofile(p)) {
                (FdState::Denied, _) => denied_other += 1,
                (FdState::Counted { open, .. }, Some(Some(limit)))
                    if pct(*open as f64, limit as f64) >= 95.0 && *open >= 64 =>
                {
                    out.push(
                        with_lineage(
                            Finding::new(
                                id,
                                Outcome::ConfirmedIssue,
                                process_scope(p),
                                format!("{} at its open-file limit", p.comm),
                            )
                            .evidence("open descriptors", fmt_int(*open), "/proc/<pid>/fd")
                            .evidence(
                                "soft limit",
                                fmt_int(limit),
                                "/proc/<pid>/limits",
                            ),
                            ctx,
                            p,
                        )
                        .remediation(raise_nofile(ctx, p, Some(*open))),
                    );
                }
                _ => {}
            }
        }
        if denied_other > 0 {
            out.push(
                Finding::new(
                    id,
                    Outcome::PermissionDenied,
                    Scope::Host,
                    format!("FD usage of {denied_other} other processes not inspected"),
                )
                .unlock(UNLOCK_FOREIGN_FDS),
            );
        }
        if table.fd_budget_exhausted {
            out.push(Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "Descriptor scan budget exhausted; some processes were not counted",
            ));
        }
        out
    }
}

struct FdLowLimit;

static FD_LOW: RuleMeta = RuleMeta {
    id: "FD-002",
    domain: Domain::Fd,
    title: "Open-file limit of network services",
    description: "A process that owns listening sockets (or is a known server workload) running with a \
                  soft RLIMIT_NOFILE of 4096 or less can only hold that many concurrent connections, \
                  files and pipes combined. Reports the lineage of the limit: kernel ceiling, systemd \
                  manager default, unit directive, or container runtime.",
    criteria: &[
        "structural_risk: soft NOFILE <= 4096 on a listener owner or detected server workload \
         (for prefork servers, the lowest limit among the workers, not the master's)",
        "healthy: process-per-connection servers whose per-process limit is not a connection cap: \
         PostgreSQL with soft NOFILE >= 1000 (bounded by max_files_per_process), sshd with >= 256",
        "healthy: soft NOFILE above 4096 or unlimited",
        "insufficient_data: /proc/<pid>/limits unreadable",
    ],
    sources: &[
        "/proc/<pid>/limits",
        "/etc/systemd/system.conf(.d)",
        "unit files and drop-ins",
        "/proc/sys/fs/nr_open",
    ],
    privileges: None,
    needs_window: false,
    references: &[
        "systemd.exec(5) LimitNOFILE=",
        "systemd-system.conf(5) DefaultLimitNOFILE=",
        "https://0pointer.net/blog/file-descriptor-limits.html",
    ],
};

impl Rule for FdLowLimit {
    fn meta(&self) -> &'static RuleMeta {
        &FD_LOW
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = FD_LOW.id;
        let mut out = Vec::new();
        let Some(table) = ctx.inventory.process_table() else {
            return out;
        };
        let children = children_index(table);
        let mut seen = std::collections::BTreeSet::new();
        for candidate in service_processes(ctx) {
            // Prefork servers (nginx, gunicorn, ...) accept connections in
            // worker processes that either inherit the master's limit or
            // raise their own (nginx `worker_rlimit_nofile`), so the limit
            // that matters is the workers'. Evaluate each group once.
            let master = group_root(table, candidate);
            if !seen.insert(master.pid) {
                continue;
            }
            let workers: Vec<&ProcessInfo> = children
                .get(&master.pid)
                .map(|c| {
                    c.iter()
                        .copied()
                        .filter(|w| w.comm == master.comm)
                        .collect()
                })
                .unwrap_or_default();
            let scope = process_scope(master);
            if let Some(f) = per_connection_finding(id, master, scope.clone()) {
                out.push(f);
                continue;
            }
            // The worker with the lowest soft limit bounds the group.
            let p = workers
                .iter()
                .copied()
                .filter(|w| soft_nofile(w).is_some())
                .min_by_key(|w| soft_nofile(w).flatten().unwrap_or(u64::MAX))
                .unwrap_or(master);
            let measured = if workers.is_empty() {
                None
            } else {
                Some(format!(
                    "{} worker(s) of pid {}; lowest limit on pid {}",
                    workers.len(),
                    master.pid,
                    p.pid
                ))
            };
            let before = out.len();
            match soft_nofile(p) {
                None => out.push(Finding::new(
                    id,
                    Outcome::InsufficientData,
                    scope,
                    format!("Limits of pid {} ({}) unreadable", p.pid, p.comm),
                )),
                Some(Some(soft)) if soft <= LOW_NOFILE => {
                    let open = match p.fds {
                        FdState::Counted { open, .. } => Some(open),
                        _ => None,
                    };
                    let mut f = Finding::new(
                        id,
                        Outcome::StructuralRisk,
                        scope,
                        format!("{} (pid {}) capped at {} open files", p.comm, p.pid, fmt_int(soft)),
                    )
                    .detail(
                        "This process serves network traffic but can hold at most this many sockets and files at once. \
                         It is not necessarily saturated now; it will fail with EMFILE under a connection burst.",
                    )
                    .evidence("soft limit", fmt_int(soft), "/proc/<pid>/limits")
                    .evidence("hard limit", fmt_limit(hard_nofile(p).flatten()), "/proc/<pid>/limits");
                    if let Some(o) = open {
                        f = f.evidence("open descriptors now", fmt_int(o), "/proc/<pid>/fd");
                    }
                    if p.unit.is_some()
                        && ctx.inventory.manager.default_limit_nofile.is_none()
                        && soft == 1024
                    {
                        f = f.note("1024 is systemd's built-in DefaultLimitNOFILE soft value; the unit does not override it.");
                    }
                    out.push(with_lineage(f, ctx, p).remediation(raise_nofile(ctx, p, open)));
                }
                Some(limit) => out.push(
                    Finding::new(
                        id,
                        Outcome::Healthy,
                        scope,
                        format!("{} open-file limit {}", p.comm, fmt_limit(limit)),
                    )
                    .evidence(
                        "soft limit",
                        fmt_limit(limit),
                        "/proc/<pid>/limits",
                    ),
                ),
            }
            if let (Some(m), Some(f)) = (measured, out.get_mut(before)) {
                f.evidence.insert(
                    0,
                    Evidence::new("measured on", m, "/proc/<pid>/stat (ppid)"),
                );
            }
        }
        out
    }
}

/// A server that handles each connection in its own process, so a
/// per-process NOFILE limit does not cap the number of connections.
struct PerConnection {
    name: &'static str,
    /// Soft limits below this are still too low for one connection's work.
    min_nofile: u64,
    note: &'static str,
}

const POSTGRES: PerConnection = PerConnection {
    name: "PostgreSQL",
    // PostgreSQL's default `max_files_per_process`.
    min_nofile: 1000,
    note: "PostgreSQL uses one process per connection and limits its own files via max_files_per_process \
           (closing and reopening through its virtual-FD cache); connection capacity is governed by \
           max_connections, not by this limit.",
};

const OPENSSH: PerConnection = PerConnection {
    name: "OpenSSH",
    min_nofile: 256,
    note: "sshd forks a separate process per connection; each holds only a handful of descriptors \
           (plus forwarded channels), so this limit does not cap the number of sessions.",
};

fn per_connection_kind(p: &ProcessInfo) -> Option<&'static PerConnection> {
    if workloads::classify(p).map(|(k, _)| k) == Some(WorkloadKind::Postgres) {
        return Some(&POSTGRES);
    }
    matches!(p.comm.as_str(), "sshd" | "sshd-session" | "sshd-auth").then_some(&OPENSSH)
}

/// Healthy verdict for process-per-connection servers whose limit is at
/// least the per-process minimum. Returns `None` otherwise, so the generic
/// check applies.
fn per_connection_finding(id: &str, p: &ProcessInfo, scope: Scope) -> Option<Finding> {
    let kind = per_connection_kind(p)?;
    let soft = soft_nofile(p)?;
    if soft.is_some_and(|s| s < kind.min_nofile) {
        return None;
    }
    Some(
        Finding::new(
            id,
            Outcome::Healthy,
            scope,
            format!(
                "{} ({}) open-file limit {}: not a connection cap",
                p.comm,
                kind.name,
                fmt_limit(soft)
            ),
        )
        .evidence("soft limit", fmt_limit(soft), "/proc/<pid>/limits")
        .note(kind.note),
    )
}

/// One healthy FD-001 finding for a process, or for a prefork group
/// reported by its busiest member.
fn healthy_fd_group(t: &ProcessTable, root: u32, members: &[(&ProcessInfo, u64, u64)]) -> Finding {
    let id = FD_USAGE.id;
    let &(p, open, limit) = members
        .iter()
        .max_by_key(|(_, open, limit)| open.saturating_mul(10_000).checked_div(*limit).unwrap_or(0))
        .expect("group has at least one member");
    let used = pct(open as f64, limit as f64);
    let mut f = if members.len() == 1 {
        Finding::new(
            id,
            Outcome::Healthy,
            process_scope(p),
            format!(
                "{}: {} open files of {} ({:.0}%)",
                p.comm,
                fmt_int(open),
                fmt_int(limit),
                used
            ),
        )
    } else {
        let scope = t.get(root).map_or_else(|| process_scope(p), process_scope);
        Finding::new(
            id,
            Outcome::Healthy,
            scope,
            format!(
                "{} (pid {root} and {} more): at most {} open files of {} ({:.0}%)",
                p.comm,
                members.len() - 1,
                fmt_int(open),
                fmt_int(limit),
                used
            ),
        )
        .evidence("busiest member", format!("pid {}", p.pid), "/proc/<pid>/fd")
    };
    f = f
        .evidence("open descriptors", fmt_int(open), "/proc/<pid>/fd")
        .evidence(
            "soft limit (Max open files)",
            fmt_int(limit),
            "/proc/<pid>/limits",
        );
    f
}

fn children_index(t: &ProcessTable) -> BTreeMap<u32, Vec<&ProcessInfo>> {
    let mut m: BTreeMap<u32, Vec<&ProcessInfo>> = BTreeMap::new();
    for p in &t.processes {
        m.entry(p.ppid).or_default().push(p);
    }
    m
}

/// Walks up through parents with the same command name: the master of a
/// prefork group. Bounded so malformed parent links cannot loop.
fn group_root<'a>(t: &'a ProcessTable, mut p: &'a ProcessInfo) -> &'a ProcessInfo {
    for _ in 0..MAX_GROUP_DEPTH {
        match t.get(p.ppid) {
            Some(parent) if parent.pid != p.pid && parent.pid != 1 && parent.comm == p.comm => {
                p = parent
            }
            _ => break,
        }
    }
    p
}

const MAX_GROUP_DEPTH: usize = 16;

struct FdPamIgnored;

static FD_PAM: RuleMeta = RuleMeta {
    id: "FD-003",
    domain: Domain::Fd,
    title: "limits.conf nofile entries that systemd services ignore",
    description: "pam_limits applies /etc/security/limits.conf only to login sessions. Services started \
                  by systemd never pass through PAM, so a nofile entry there does not raise a daemon's \
                  limit. Flags services whose effective limit is lower than what limits.conf suggests.",
    criteria: &[
        "structural_risk: limits.conf sets nofile above the effective limit of a systemd-managed service, and that limit is below 65,536",
        "healthy: every service runs at or above the limits.conf value, or with at least 65,536 (the mismatch is then noted, not flagged)",
        "not_applicable: no nofile entries in limits.conf or not a systemd host",
    ],
    sources: &[
        "/etc/security/limits.conf",
        "/etc/security/limits.d/*.conf",
        "/proc/<pid>/limits",
    ],
    privileges: None,
    needs_window: false,
    references: &[
        "limits.conf(5)",
        "pam_limits(8)",
        "systemd.exec(5) Process properties",
    ],
};

impl Rule for FdPamIgnored {
    fn meta(&self) -> &'static RuleMeta {
        &FD_PAM
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = FD_PAM.id;
        let pam = &ctx.inventory.pam_nofile;
        if !ctx.host.systemd || pam.is_empty() {
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "No limits.conf nofile entries affecting services",
            )];
        }
        let wanted: Option<u64> = pam
            .iter()
            .filter_map(|e| {
                if e.value == "unlimited" || e.value == "infinity" {
                    Some(u64::MAX)
                } else {
                    e.value.parse().ok()
                }
            })
            .max();
        let Some(wanted) = wanted else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for p in service_processes(ctx)
            .into_iter()
            .filter(|p| p.unit.is_some() && p.container_id.is_none())
        {
            let Some(Some(soft)) = soft_nofile(p) else {
                continue;
            };
            // The mismatch only matters when the limit the service really
            // has is low; a generous limit that differs from limits.conf
            // constrains nothing.
            if soft < wanted && soft < RECOMMENDED_NOFILE {
                let mut f = Finding::new(
                    id,
                    Outcome::StructuralRisk,
                    process_scope(p),
                    format!("{} runs with nofile {} although limits.conf sets {}", p.comm, fmt_int(soft), if wanted == u64::MAX { "unlimited".into() } else { fmt_int(wanted) }),
                )
                .detail("limits.conf is applied by PAM at login only; systemd services ignore it. Set LimitNOFILE= on the unit instead.");
                for e in pam {
                    f = f.evidence(
                        format!("{} {} nofile", e.domain, e.kind),
                        e.value.clone(),
                        &e.source,
                    );
                }
                f = f.evidence("effective soft limit", fmt_int(soft), "/proc/<pid>/limits");
                out.push(f.remediation(raise_nofile(ctx, p, None)));
            }
        }
        if out.is_empty() {
            out.push(
                Finding::new(id, Outcome::Healthy, Scope::Host, "limits.conf nofile entries do not mask a lower service limit")
                    .note("limits.conf only affects login sessions; systemd services take LimitNOFILE= from their unit."),
            );
        }
        out
    }
}

struct FdSystemCeiling;

static FD_SYS: RuleMeta = RuleMeta {
    id: "FD-004",
    domain: Domain::Fd,
    title: "System-wide file handle table and per-process ceiling",
    description: "Compares allocated file handles (fs.file-nr) with fs.file-max, and checks that unit \
                  LimitNOFILE= values do not exceed fs.nr_open (setrlimit above it fails and the service \
                  does not start).",
    criteria: &[
        "confirmed_issue: allocated handles >= 95% of fs.file-max",
        "structural_risk: allocated handles >= 80% of fs.file-max, or a unit requests LimitNOFILE above fs.nr_open",
        "healthy: otherwise",
    ],
    sources: &[
        "/proc/sys/fs/file-nr",
        "/proc/sys/fs/file-max",
        "/proc/sys/fs/nr_open",
        "unit files",
    ],
    privileges: None,
    needs_window: false,
    references: &[
        "proc_sys_fs(5)",
        "https://www.kernel.org/doc/html/latest/admin-guide/sysctl/fs.html",
    ],
};

impl Rule for FdSystemCeiling {
    fn meta(&self) -> &'static RuleMeta {
        &FD_SYS
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = FD_SYS.id;
        let mut out = Vec::new();
        let inv = ctx.inventory;
        let file_nr = inv.sysctl("fs.file-nr").map(|v| {
            v.split_whitespace()
                .filter_map(|t| t.parse::<u64>().ok())
                .collect::<Vec<_>>()
        });
        match (file_nr.as_deref(), inv.sysctl_u64("fs.file-max")) {
            (Some([alloc, _, max, ..]), _) => {
                let used = pct(*alloc as f64, *max as f64);
                let outcome = if used >= 95.0 {
                    Outcome::ConfirmedIssue
                } else if used >= 80.0 {
                    Outcome::StructuralRisk
                } else {
                    Outcome::Healthy
                };
                let mut f = Finding::new(
                    id,
                    outcome,
                    Scope::Host,
                    if *max >= EFFECTIVELY_UNLIMITED {
                        format!(
                            "{} system file handles allocated (fs.file-max effectively unlimited)",
                            fmt_int(*alloc)
                        )
                    } else {
                        format!(
                            "{} of {} system file handles allocated ({:.1}%)",
                            fmt_int(*alloc),
                            fmt_int(*max),
                            used
                        )
                    },
                )
                .evidence(
                    "fs.file-nr allocated",
                    fmt_int(*alloc),
                    "/proc/sys/fs/file-nr",
                )
                .evidence(
                    "fs.file-max",
                    fmt_limit(Some(*max)),
                    "/proc/sys/fs/file-max",
                );
                if outcome.is_actionable() {
                    f = f.remediation(Remediation {
                        summary: "Raise fs.file-max".into(),
                        why: "When the system-wide table is full every process gets ENFILE on open()/accept(), regardless of its own limit.".into(),
                        side_effects: vec!["Each allocated handle costs roughly 1 KiB of kernel memory; the limit itself costs nothing.".into()],
                        restart: None,
                        actions: vec![Action::Sysctl {
                            key: "fs.file-max".into(),
                            value: (max.saturating_mul(2)).to_string(),
                            current: Some(max.to_string()),
                        }],
                        verify: vec!["cat /proc/sys/fs/file-nr".into()],
                    });
                }
                out.push(f);
            }
            _ => out.push(Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "fs.file-nr unreadable",
            )),
        }
        if let Some(nr_open) = inv.sysctl_u64("fs.nr_open") {
            for (unit, l) in &inv.units {
                if !unit_in_focus(ctx, Some(unit)) {
                    continue;
                }
                let Some(d) = l.directives.get("LimitNOFILE") else {
                    continue;
                };
                let Some((soft, hard)) = systemd::parse_limit(&d.value) else {
                    continue;
                };
                // `infinity` is resolved by systemd to fs.nr_open, which is fine.
                if [soft, hard].into_iter().flatten().any(|v| v > nr_open) {
                    out.push(
                        Finding::new(id, Outcome::StructuralRisk, Scope::Unit { name: unit.clone() }, format!("{unit} requests LimitNOFILE={} above fs.nr_open {}", d.value, fmt_int(nr_open)))
                            .detail("setrlimit() cannot exceed fs.nr_open; the unit fails to start (or is clamped, depending on systemd version).")
                            .evidence("LimitNOFILE", d.value.clone(), &d.source)
                            .evidence("fs.nr_open", fmt_int(nr_open), "/proc/sys/fs/nr_open"),
                    );
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn port_focus_selects_the_owner_without_a_unit() {
        use crate::model::Focus;
        let counted = || FdState::Counted {
            open: 8,
            listener_inodes: vec![],
        };
        let mut k = Kit::new();
        k.listener_proc(600, "python3", None, 8080, counted(), Some(1024));
        k.listener_proc(601, "other", None, 9090, counted(), Some(1024));
        k.focus = Focus {
            service: None,
            port: Some(8080),
        };
        let f = k.run(&FdLowLimit);
        assert_eq!(f.len(), 1, "{f:#?}");
        assert!(matches!(f[0].scope, Scope::Process { pid: 600, .. }));
        k.focus = Focus {
            service: None,
            port: Some(1),
        };
        assert!(k.run(&FdLowLimit).is_empty(), "nobody owns port 1");
    }

    #[test]
    fn scope_units_get_guidance_not_an_override() {
        let counted = || FdState::Counted {
            open: 8,
            listener_inodes: vec![],
        };
        let mut k = Kit::new();
        k.listener_proc(
            500,
            "python",
            Some("session-672.scope"),
            8000,
            counted(),
            Some(1024),
        );
        let f = k.run(&FdLowLimit);
        let r = f[0].remediation.as_ref().expect("remediation");
        assert!(
            r.actions
                .iter()
                .all(|a| !matches!(a, Action::SystemdOverride { .. })),
            "{r:#?}"
        );
        assert!(
            matches!(&r.actions[0], Action::AppSetting { description } if description.contains("not a service"))
        );
        assert!(r.restart.is_none(), "a scope cannot be restarted");
    }

    #[test]
    fn sshd_is_process_per_connection() {
        let counted = || FdState::Counted {
            open: 8,
            listener_inodes: vec![],
        };
        for (comm, soft, exp) in [
            ("sshd", 1024, Outcome::Healthy),
            ("sshd-session", 1024, Outcome::Healthy),
            ("sshd", 256, Outcome::Healthy),
            ("sshd", 255, Outcome::StructuralRisk),
            ("sshdx", 1024, Outcome::StructuralRisk),
        ] {
            let mut k = Kit::new();
            k.listener_proc(400, comm, Some("ssh.service"), 22, counted(), Some(soft));
            assert_eq!(k.run(&FdLowLimit)[0].outcome, exp, "{comm} {soft}");
        }
    }

    #[test]
    fn healthy_prefork_group_is_one_fd001_line_but_problems_stay_per_process() {
        let c = |open| FdState::Counted {
            open,
            listener_inodes: vec![],
        };
        let mut k = Kit::new();
        k.listener_proc(100, "nginx", Some("nginx.service"), 443, c(73), Some(1024));
        for (pid, open) in [(101, 43), (102, 56), (103, 43)] {
            k.proc(pid, "nginx", Some("nginx.service"), c(open), Some(1024))
                .set_ppid(pid, 100);
        }
        // A fourth worker near its limit must still be reported on its own.
        k.proc(104, "nginx", Some("nginx.service"), c(1000), Some(1024))
            .set_ppid(104, 100);
        // Workers share the master's listening socket.
        let inode = k.inv.listeners.as_ref().unwrap()[0].inode;
        for pid in [101, 102, 103, 104] {
            k.own(inode, pid);
        }
        let f = k.run(&FdUsage);
        let healthy: Vec<_> = f.iter().filter(|f| f.outcome == Outcome::Healthy).collect();
        assert_eq!(healthy.len(), 1, "{f:#?}");
        assert_eq!(
            healthy[0].title,
            "nginx (pid 100 and 3 more): at most 73 open files of 1,024 (7%)"
        );
        assert!(
            f.iter().any(
                |f| f.outcome == Outcome::ConfirmedIssue && f.title.starts_with("nginx at 98%")
            )
        );
        // A lone process keeps the single-process title.
        let mut k = Kit::new();
        k.listener_proc(200, "redis-server", None, 6379, c(10), Some(1024));
        assert_eq!(
            k.run(&FdUsage)[0].title,
            "redis-server: 10 open files of 1,024 (1%)"
        );
    }

    #[test]
    fn prefork_workers_not_master_decide_the_limit() {
        let counted = || FdState::Counted {
            open: 10,
            listener_inodes: vec![],
        };
        // nginx master at 1024 whose workers raised their limit: healthy.
        let mut k = Kit::new();
        k.listener_proc(
            100,
            "nginx",
            Some("nginx.service"),
            80,
            counted(),
            Some(1024),
        );
        k.proc(101, "nginx", Some("nginx.service"), counted(), Some(65_536))
            .set_ppid(101, 100);
        k.proc(102, "nginx", Some("nginx.service"), counted(), Some(65_536))
            .set_ppid(102, 100);
        k.own(k.inv.listeners.as_ref().unwrap()[0].inode, 101);
        let f = k.run(&FdLowLimit);
        assert_eq!(
            f.len(),
            1,
            "one finding per prefork group, not per worker: {f:#?}"
        );
        assert_eq!(f[0].outcome, Outcome::Healthy);
        assert!(f[0].evidence[0].value.contains("2 worker(s) of pid 100"));

        // Same group where one worker kept 1024: risk, measured on that worker.
        let mut k = Kit::new();
        k.listener_proc(
            100,
            "nginx",
            Some("nginx.service"),
            80,
            counted(),
            Some(65_536),
        );
        k.proc(101, "nginx", Some("nginx.service"), counted(), Some(65_536))
            .set_ppid(101, 100);
        k.proc(102, "nginx", Some("nginx.service"), counted(), Some(1024))
            .set_ppid(102, 100);
        let f = k.run(&FdLowLimit);
        assert_eq!((f.len(), f[0].outcome), (1, Outcome::StructuralRisk));
        assert!(f[0].evidence[0].value.contains("lowest limit on pid 102"));

        // A child with a different comm is not a worker of the group.
        let mut k = Kit::new();
        k.listener_proc(100, "app", None, 80, counted(), Some(1024));
        k.proc(101, "helper", None, counted(), Some(65_536))
            .set_ppid(101, 100);
        assert_eq!(k.run(&FdLowLimit)[0].outcome, Outcome::StructuralRisk);
    }

    #[test]
    fn postgres_is_process_per_connection() {
        let counted = || FdState::Counted {
            open: 10,
            listener_inodes: vec![],
        };
        for (soft, exp) in [
            (999, Outcome::StructuralRisk),
            (1000, Outcome::Healthy),
            (1024, Outcome::Healthy),
        ] {
            let mut k = Kit::new();
            k.listener_proc(
                300,
                "postgres",
                Some("postgresql@18-main.service"),
                5432,
                counted(),
                Some(soft),
            );
            let f = k.run(&FdLowLimit);
            assert_eq!(f[0].outcome, exp, "soft {soft}");
        }
        // MySQL is thread-per-connection: 1024 stays a risk.
        let mut k = Kit::new();
        k.listener_proc(
            301,
            "mysqld",
            Some("mysql.service"),
            3306,
            counted(),
            Some(1024),
        );
        assert_eq!(k.run(&FdLowLimit)[0].outcome, Outcome::StructuralRisk);
    }

    #[test]
    fn group_root_is_bounded_on_cyclic_parent_links() {
        let counted = || FdState::Counted {
            open: 1,
            listener_inodes: vec![],
        };
        let mut k = Kit::new();
        k.listener_proc(10, "x", None, 80, counted(), Some(1024));
        k.proc(11, "x", None, counted(), Some(1024));
        k.set_ppid(10, 11).set_ppid(11, 10);
        let f = k.run(&FdLowLimit);
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn file_max_long_max_renders_unlimited() {
        assert_eq!(fmt_limit(Some(9_223_372_036_854_775_807)), "unlimited");
        assert_eq!(fmt_limit(Some((1 << 62) - 1)), fmt_int((1 << 62) - 1));
        assert_eq!(fmt_limit(None), "unlimited");
    }

    use super::*;
    use crate::rules::testkit::*;

    #[test]
    fn usage_thresholds_and_boundaries() {
        // 949/1000 = 94.9% -> risk; 950 -> confirmed; 699 -> healthy; 700 -> risk
        for (open, expected) in [
            (699, Outcome::Healthy),
            (700, Outcome::StructuralRisk),
            (949, Outcome::StructuralRisk),
            (950, Outcome::ConfirmedIssue),
            (1000, Outcome::ConfirmedIssue),
        ] {
            let mut k = Kit::new();
            k.listener_proc(
                100,
                "uvicorn",
                Some("api.service"),
                7547,
                FdState::Counted {
                    open,
                    listener_inodes: vec![],
                },
                Some(1000),
            );
            let f = k.run(&FdUsage);
            assert_eq!(f[0].outcome, expected, "open={open}");
            assert_eq!(f[0].remediation.is_some(), expected.is_actionable());
        }
    }

    #[test]
    fn denied_fd_table_is_orange_not_green() {
        let mut k = Kit::new();
        k.listener_proc(
            4192,
            "postgres",
            Some("postgresql.service"),
            5432,
            FdState::Denied,
            Some(1024),
        );
        let f = k.run(&FdUsage);
        assert_eq!(f[0].outcome, Outcome::PermissionDenied);
        assert!(f[0].unlock.is_some());
        assert!(f.iter().all(|x| x.outcome != Outcome::Healthy));
    }

    #[test]
    fn low_limit_lineage_and_systemd_override() {
        let mut k = Kit::new();
        k.listener_proc(
            100,
            "uvicorn",
            Some("api.service"),
            7547,
            FdState::Counted {
                open: 40,
                listener_inodes: vec![],
            },
            Some(1024),
        );
        k.unit("api.service", &[]);
        k.sysctl("fs.nr_open", "1048576");
        let f = k.run(&FdLowLimit);
        assert_eq!(f[0].outcome, Outcome::StructuralRisk);
        assert!(
            f[0].evidence
                .iter()
                .any(|e| e.label.contains("DefaultLimitNOFILE"))
        );
        let r = f[0].remediation.as_ref().unwrap();
        assert!(
            matches!(&r.actions[0], Action::SystemdOverride { unit, directives, .. } if unit == "api.service" && directives[0].1 == "65536")
        );
        // Boundary: 4096 is still low, 4097 is not.
        for (lim, exp) in [(4096, Outcome::StructuralRisk), (4097, Outcome::Healthy)] {
            let mut k = Kit::new();
            k.listener_proc(200, "x", None, 80, FdState::Denied, Some(lim));
            assert_eq!(k.run(&FdLowLimit)[0].outcome, exp);
        }
    }

    #[test]
    fn recommendation_clamped_to_nr_open() {
        let mut k = Kit::new();
        k.listener_proc(
            100,
            "app",
            Some("app.service"),
            80,
            FdState::Counted {
                open: 1000,
                listener_inodes: vec![],
            },
            Some(1024),
        );
        k.sysctl("fs.nr_open", "20000");
        let f = k.run(&FdLowLimit);
        let r = f[0].remediation.as_ref().unwrap();
        assert!(
            matches!(&r.actions[0], Action::SystemdOverride { directives, .. } if directives[0].1 == "20000")
        );
    }

    #[test]
    fn pam_entries_ignored_by_services() {
        let mut k = Kit::new();
        k.listener_proc(
            100,
            "app",
            Some("app.service"),
            80,
            FdState::Denied,
            Some(1024),
        );
        k.pam("*", "soft", "65535");
        assert_eq!(k.run(&FdPamIgnored)[0].outcome, Outcome::StructuralRisk);
        let mut k = Kit::new();
        assert_eq!(k.run(&FdPamIgnored)[0].outcome, Outcome::NotApplicable);
        k.listener_proc(
            100,
            "app",
            Some("app.service"),
            80,
            FdState::Denied,
            Some(70000),
        );
        k.pam("*", "soft", "65535");
        assert_eq!(k.run(&FdPamIgnored)[0].outcome, Outcome::Healthy);
    }

    #[test]
    fn system_file_table() {
        for (alloc, exp) in [
            (799, Outcome::Healthy),
            (800, Outcome::StructuralRisk),
            (950, Outcome::ConfirmedIssue),
        ] {
            let mut k = Kit::new();
            k.sysctl("fs.file-nr", &format!("{alloc}\t0\t1000"));
            assert_eq!(k.run(&FdSystemCeiling)[0].outcome, exp, "{alloc}");
        }
        let mut k = Kit::new();
        assert_eq!(
            k.run(&FdSystemCeiling)[0].outcome,
            Outcome::InsufficientData
        );
    }

    #[test]
    fn unit_limit_above_nr_open() {
        let mut k = Kit::new();
        k.sysctl("fs.file-nr", "1 0 1000");
        k.sysctl("fs.nr_open", "1048576");
        k.unit("db.service", &[("LimitNOFILE", "2000000")]);
        k.unit("ok.service", &[("LimitNOFILE", "infinity")]);
        let f = k.run(&FdSystemCeiling);
        assert_eq!(f.len(), 2);
        assert_eq!(
            f[1].scope,
            Scope::Unit {
                name: "db.service".into()
            }
        );
    }

    #[test]
    fn raise_never_proposes_the_current_limit() {
        let c = |open| FdState::Counted {
            open,
            listener_inodes: vec![],
        };
        // FD-001: 950k open of a 1M limit, fs.nr_open = 1M: the limit can
        // only go up by raising the kernel ceiling first.
        let mut k = Kit::new();
        k.listener_proc(
            100,
            "app",
            Some("app.service"),
            80,
            c(950_000),
            Some(1_048_576),
        );
        k.sysctl("fs.nr_open", "1048576");
        let f = k.run(&FdUsage);
        let r = f.iter().find_map(|f| f.remediation.as_ref()).unwrap();
        assert!(
            r.actions.iter().any(|a| matches!(a, Action::Sysctl { key, value, .. } if key == "fs.nr_open" && value == "3800000")),
            "{:?}", r.actions
        );
        assert!(r.actions.iter().any(|a| matches!(a, Action::SystemdOverride { directives, .. } if directives[0].1 == "3800000")));
    }

    #[test]
    fn pam_mismatch_is_only_a_risk_when_the_real_limit_is_low() {
        let c = || FdState::Counted {
            open: 4,
            listener_inodes: vec![],
        };
        for (soft, risky) in [(65_535, true), (65_536, false), (1024, true)] {
            let mut k = Kit::new();
            k.listener_proc(100, "python", Some("ui.service"), 80, c(), Some(soft));
            k.pam("*", "soft", "1048576");
            let f = k.run(&FdPamIgnored);
            assert_eq!(
                f[0].outcome == Outcome::StructuralRisk,
                risky,
                "soft {soft}: {f:#?}"
            );
            if risky {
                let r = f[0].remediation.as_ref().unwrap();
                assert!(
                    matches!(&r.actions[0], Action::SystemdOverride { directives, .. } if directives[0].1.parse::<u64>().unwrap() > soft)
                );
            }
        }
    }

    #[test]
    fn raise_nofile_target_always_exceeds_the_current_limit() {
        use crate::engine::registry::Context;
        let c = FdState::Counted {
            open: 10,
            listener_inodes: vec![],
        };
        for (soft, nr_open, want_target, want_ceiling) in [
            (1024u64, None, 65_536u64, false),
            (100_000, None, 200_000, false),
            (100_000, Some(150_000u64), 150_000, false),
            (100_000, Some(100_000), 200_000, true),
        ] {
            let mut k = Kit::new();
            k.listener_proc(100, "app", Some("app.service"), 80, c.clone(), Some(soft));
            if let Some(n) = nr_open {
                k.sysctl("fs.nr_open", &n.to_string());
            }
            let w = Vec::new();
            let ctx = Context {
                host: &k.host,
                privileges: &k.privileges,
                inventory: &k.inv,
                observation: &k.obs,
                workloads: &w,
                focus: &k.focus,
            };
            let p = k.inv.process_table().unwrap().get(100).unwrap();
            let r = raise_nofile(&ctx, p, None);
            let target = r.actions.iter().find_map(|a| match a {
                Action::SystemdOverride { directives, .. } => directives[0].1.parse::<u64>().ok(),
                _ => None,
            });
            assert_eq!(
                target,
                Some(want_target),
                "soft {soft}, nr_open {nr_open:?}"
            );
            assert!(target.unwrap() > soft);
            let ceiling = r
                .actions
                .iter()
                .any(|a| matches!(a, Action::Sysctl { key, .. } if key == "fs.nr_open"));
            assert_eq!(ceiling, want_ceiling, "soft {soft}, nr_open {nr_open:?}");
        }
    }
}

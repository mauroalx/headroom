//! TCP stack rules: listen/accept queue lineage, SYN queue, conntrack,
//! ephemeral ports and socket memory.

use crate::collectors::netlink_diag::{Listener, TCP_TIME_WAIT};
use crate::engine::registry::{Context, Domain, Rule, RuleMeta};
use crate::model::{Action, Finding, Outcome, Remediation, Scope};
use crate::plugins::workloads::WorkloadKind;
use crate::rules::{in_focus, listener_scope, needs_window, pct, unreadable};
use crate::util::{fmt_bytes, fmt_int, fmt_rate};

pub static RULES: &[&dyn Rule] = &[
    &ListenOverflow,
    &BacklogSizing,
    &SynQueue,
    &Conntrack,
    &EphemeralPorts,
    &SocketMemory,
];

const OVERFLOWS: &str = "netstat.TcpExt.ListenOverflows";
const LISTEN_DROPS: &str = "netstat.TcpExt.ListenDrops";

fn listeners<'a>(ctx: &'a Context) -> Vec<&'a Listener> {
    let Ok(ls) = &ctx.inventory.listeners else {
        return Vec::new();
    };
    ls.iter()
        .filter(|l| {
            let unit = ctx
                .inventory
                .listener_owners(l.inode)
                .first()
                .and_then(|p| p.unit.clone());
            in_focus(ctx, unit.as_deref(), Some(l.port))
        })
        .collect()
}

/// Peak accept-queue depth seen for a listener during the window.
fn peak_queue(ctx: &Context, l: &Listener) -> u32 {
    let key = format!("listen.{}:{}.queue", l.addr, l.port);
    let observed = ctx
        .observation
        .gauge(&key)
        .map(|g| g.max as u32)
        .unwrap_or(0);
    observed.max(l.ack_backlog)
}

fn owner_kind(ctx: &Context, l: &Listener) -> Option<WorkloadKind> {
    let owners = ctx.inventory.listener_owners(l.inode);
    let table = ctx.inventory.process_table()?;
    for o in owners {
        // Walk up to the detected workload (pre-fork workers own sockets too).
        let mut pid = o.pid;
        for _ in 0..16 {
            if let Some(w) = ctx.workloads.iter().find(|w| w.pid == pid) {
                return Some(w.kind);
            }
            match table.get(pid) {
                Some(p) if p.ppid > 1 => pid = p.ppid,
                _ => break,
            }
        }
    }
    None
}

/// How to raise the listen() backlog for a known application.
fn app_backlog_hint(kind: Option<WorkloadKind>, want: u64) -> String {
    match kind {
        Some(WorkloadKind::PythonAsgi) => format!(
            "Start the ASGI server with a larger backlog: `uvicorn --backlog {want}` (default 2048) or \
             `gunicorn --backlog {want}` (default 2048)."
        ),
        Some(WorkloadKind::PythonWsgi) => format!(
            "Pass `--backlog {want}` to gunicorn (default 2048) or `listen = {want}` to uWSGI (default 100)."
        ),
        Some(WorkloadKind::Nginx) => {
            format!("Add `backlog={want}` to the `listen` directive (default 511 on Linux).")
        }
        Some(WorkloadKind::Redis) => {
            format!("Set `tcp-backlog {want}` in redis.conf (default 511).")
        }
        Some(WorkloadKind::HaProxy) => {
            format!("Set `backlog {want}` in the frontend/bind (default derives from maxconn).")
        }
        Some(WorkloadKind::Node) => {
            format!("Pass `backlog: {want}` to `server.listen()` (default 511).")
        }
        _ => format!(
            "Raise the backlog argument the application passes to listen() to about {want}."
        ),
    }
}

fn somaxconn_action(ctx: &Context, value: u64) -> Action {
    Action::Sysctl {
        key: "net.core.somaxconn".into(),
        value: value.to_string(),
        current: ctx
            .inventory
            .sysctl("net.core.somaxconn")
            .map(str::to_string),
    }
}

struct ListenOverflow;

static LISTEN: RuleMeta = RuleMeta {
    id: "NET-001",
    domain: Domain::Net,
    title: "TCP accept-queue overflows and their cause",
    description: "Correlates the kernel's ListenOverflows/ListenDrops counters over the observation \
                  window with each listening socket's live accept queue (INET_DIAG Recv-Q) and its \
                  effective backlog (Send-Q), and with net.core.somaxconn, to determine whether drops \
                  come from the kernel cap, the backlog the application passed to listen(), or workers \
                  that do not call accept() fast enough.",
    criteria: &[
        "confirmed_issue: ListenOverflows or ListenDrops increased during the window",
        "healthy: no increase during the window",
        "insufficient_data: no window (since-boot totals alone do not say when drops happened)",
        "cause: effective backlog == somaxconn -> kernel cap; backlog < somaxconn -> application listen() backlog; queue full with a large backlog -> accept() not draining",
    ],
    sources: &[
        "/proc/net/netstat (TcpExt)",
        "NETLINK_SOCK_DIAG inet_diag (LISTEN sockets)",
        "/proc/sys/net/core/somaxconn",
        "/proc/<pid>/fd socket inodes",
    ],
    privileges: Some("root to attribute sockets owned by other users' processes"),
    needs_window: true,
    references: &[
        "listen(2) (backlog and somaxconn)",
        "ss(8) Recv-Q/Send-Q for LISTEN sockets",
        "https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html",
    ],
};

impl Rule for ListenOverflow {
    fn meta(&self) -> &'static RuleMeta {
        &LISTEN
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = LISTEN.id;
        let obs = ctx.observation;
        if !ctx.windowed() {
            let mut f = needs_window(id, Scope::Host, "TCP listen queue overflows");
            if let Some(raw) = obs.last_raw(OVERFLOWS).filter(|v| *v > 0) {
                f = f.evidence(
                    "ListenOverflows since boot",
                    fmt_int(raw),
                    "/proc/net/netstat",
                );
            }
            return vec![f];
        }
        let (Some(ovf), drops) = (obs.delta(OVERFLOWS), obs.delta(LISTEN_DROPS)) else {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "TcpExt listen counters unavailable",
            )];
        };
        let drops = drops.unwrap_or(0);
        let somaxconn = ctx.inventory.sysctl_u64("net.core.somaxconn");
        if ovf == 0 && drops == 0 {
            let mut f = Finding::new(
                id,
                Outcome::Healthy,
                Scope::Host,
                format!(
                    "TCP listen queues: 0 drops observed over {}",
                    crate::util::fmt_duration_ms(obs.duration_ms)
                ),
            )
            .evidence("ListenOverflows delta", "0", "/proc/net/netstat");
            if let Some(s) = somaxconn {
                f = f.evidence(
                    "net.core.somaxconn",
                    fmt_int(s),
                    "/proc/sys/net/core/somaxconn",
                );
            }
            return vec![f];
        }

        let rate = obs
            .rate(OVERFLOWS)
            .unwrap_or(0.0)
            .max(obs.rate(LISTEN_DROPS).unwrap_or(0.0));
        let counters = |f: Finding| {
            f.evidence(
                "ListenOverflows",
                format!(
                    "+{} ({})",
                    fmt_int(ovf),
                    fmt_rate(obs.rate(OVERFLOWS).unwrap_or(0.0))
                ),
                "/proc/net/netstat",
            )
            .evidence(
                "ListenDrops",
                format!(
                    "+{} ({})",
                    fmt_int(drops),
                    fmt_rate(obs.rate(LISTEN_DROPS).unwrap_or(0.0))
                ),
                "/proc/net/netstat",
            )
        };

        // Attribute to listeners whose queue reached their backlog.
        let ls = match &ctx.inventory.listeners {
            Ok(_) => listeners(ctx),
            Err(e) => {
                let f = counters(Finding::new(
                    id,
                    Outcome::ConfirmedIssue,
                    Scope::Host,
                    format!(
                        "TCP accept queue drops: +{} ({})",
                        fmt_int(ovf.max(drops)),
                        fmt_rate(rate)
                    ),
                ));
                return vec![
                    f,
                    unreadable(id, Scope::Host, "listening socket table (INET_DIAG)", e),
                ];
            }
        };
        let full: Vec<&Listener> = ls
            .iter()
            .copied()
            .filter(|l| l.max_ack_backlog > 0 && peak_queue(ctx, l) >= l.max_ack_backlog)
            .collect();
        let mut out = Vec::new();
        if full.is_empty() {
            let mut f = counters(Finding::new(
                id,
                if ctx.focus.port.is_some() || ctx.focus.service.is_some() { Outcome::ProbableIssue } else { Outcome::ConfirmedIssue },
                Scope::Host,
                format!("TCP accept queue drops: +{} ({}); no listener caught with a full queue", fmt_int(ovf.max(drops)), fmt_rate(rate)),
            ))
            .detail(
                "The kernel dropped connection attempts because an accept queue was full, but the queue \
                 snapshots did not catch which socket. Bursts shorter than the sampling interval are \
                 common; a longer `headroom watch` with a shorter --interval narrows it down.",
            );
            if ctx.focus.port.is_some() || ctx.focus.service.is_some() {
                f = f.note("Counters are host-wide; the drops may belong to a socket outside the requested focus.");
            }
            for l in ls.iter().take(8) {
                f = f.evidence(
                    format!("{}:{} queue/backlog", l.addr, l.port),
                    format!("peak {} / {}", peak_queue(ctx, l), l.max_ack_backlog),
                    "inet_diag",
                );
            }
            out.push(f);
            return out;
        }
        for l in full {
            let backlog = l.max_ack_backlog as u64;
            let kind = owner_kind(ctx, l);
            let want = (backlog * 4).clamp(4096, 65_535);
            let mut f = counters(Finding::new(
                id,
                Outcome::ConfirmedIssue,
                listener_scope(ctx, l),
                format!(
                    "TCP accept queue drops on :{}: +{} ({})",
                    l.port,
                    fmt_int(ovf.max(drops)),
                    fmt_rate(rate)
                ),
            ))
            .evidence(
                "accept queue peak (Recv-Q)",
                fmt_int(peak_queue(ctx, l) as u64),
                "inet_diag",
            )
            .evidence("effective backlog (Send-Q)", fmt_int(backlog), "inet_diag");
            if let Some(s) = somaxconn {
                f = f.evidence(
                    "net.core.somaxconn",
                    fmt_int(s),
                    "/proc/sys/net/core/somaxconn",
                );
            }
            let mut actions = Vec::new();
            let (cause, why) = match somaxconn {
                Some(s) if backlog >= s && s < 65_535 => {
                    actions.push(somaxconn_action(ctx, want.max(s * 2).min(65_535)));
                    actions.push(Action::AppSetting {
                        description: app_backlog_hint(kind, want),
                    });
                    (
                        "the kernel cap net.core.somaxconn limits the backlog",
                        "listen() backlogs are silently truncated to net.core.somaxconn. The socket's queue is full at that cap, so the kernel drops new handshakes. Raising somaxconn only helps for sockets created afterwards, and only if the application asks for a larger backlog.",
                    )
                }
                Some(s) if backlog < s && backlog < 4096 => {
                    actions.push(Action::AppSetting {
                        description: app_backlog_hint(kind, want.min(s)),
                    });
                    (
                        "the application's own listen() backlog is the limit",
                        "net.core.somaxconn already allows a larger queue; the application asked the kernel for a small backlog. Raising sysctls will not help until the application's backlog is raised.",
                    )
                }
                _ => {
                    actions.push(Action::AppSetting {
                        description: "Increase accept() throughput: more workers/processes, move blocking work off the accept/event loop, or add CPU. A larger backlog only buys time if the server is consistently slower than the arrival rate.".into(),
                    });
                    (
                        "the backlog is already large; workers are not accepting fast enough",
                        "The queue is large, so it fills because accept() is not called fast enough: workers are busy, blocked, or CPU-starved. Correlate with CPU throttling and PSI findings for the same service.",
                    )
                }
            };
            f = f.detail(format!("Cause: {cause}.")).remediation(Remediation {
                summary: format!("Stop accept-queue drops on :{}", l.port),
                why: why.into(),
                side_effects: vec![
                    "A larger accept queue holds more fully established connections waiting for the application, adding latency instead of refusing them; clients with short timeouts may still give up.".into(),
                    "Each queued connection uses socket memory until accepted.".into(),
                ],
                restart: Some("the service must re-create its listening socket (restart) for a new backlog to apply".into()),
                actions,
                verify: vec![
                    format!("ss -ltn 'sport = :{}'   # Send-Q shows the effective backlog", l.port),
                    "nstat -az TcpExtListenOverflows TcpExtListenDrops".into(),
                ],
            });
            out.push(f);
        }
        out
    }
}

struct BacklogSizing;

static BACKLOG: RuleMeta = RuleMeta {
    id: "NET-002",
    domain: Domain::Net,
    title: "Listener backlog sizing and current queue occupancy",
    description: "Inspects each listening socket's effective backlog and current accept-queue depth. \
                  Flags sockets that are nearly full right now, and server workloads whose effective \
                  backlog is very small (<= 128) or truncated by a low net.core.somaxconn.",
    criteria: &[
        "probable_issue: accept queue currently >= 80% of the backlog",
        "structural_risk: a detected server workload listens with an effective backlog <= 128, or its backlog is capped by somaxconn <= 1024",
        "healthy: otherwise",
    ],
    sources: &[
        "NETLINK_SOCK_DIAG inet_diag",
        "/proc/sys/net/core/somaxconn",
    ],
    privileges: None,
    needs_window: false,
    references: &[
        "listen(2)",
        "https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html",
    ],
};

impl Rule for BacklogSizing {
    fn meta(&self) -> &'static RuleMeta {
        &BACKLOG
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = BACKLOG.id;
        if let Err(e) = &ctx.inventory.listeners {
            return vec![unreadable(
                id,
                Scope::Host,
                "listening socket table (INET_DIAG)",
                e,
            )];
        }
        let somaxconn = ctx.inventory.sysctl_u64("net.core.somaxconn");
        let mut out = Vec::new();
        for l in listeners(ctx) {
            let backlog = l.max_ack_backlog as u64;
            let kind = owner_kind(ctx, l);
            let scope = listener_scope(ctx, l);
            let base = |f: Finding| {
                f.evidence(
                    "accept queue now (Recv-Q)",
                    fmt_int(l.ack_backlog as u64),
                    "inet_diag",
                )
                .evidence(
                    "effective backlog (Send-Q)",
                    fmt_int(backlog),
                    "inet_diag",
                )
            };
            if backlog > 0 && pct(peak_queue(ctx, l) as f64, backlog as f64) >= 80.0 {
                out.push(base(Finding::new(id, Outcome::ProbableIssue, scope, format!(":{} accept queue {:.0}% full", l.port, pct(peak_queue(ctx, l) as f64, backlog as f64))))
                    .detail("Connections are waiting to be accepted; the application is falling behind the arrival rate."));
                continue;
            }
            let capped = matches!(somaxconn, Some(s) if backlog == s && s <= 1024);
            if kind.is_some() && (backlog <= 128 || capped) {
                let want = 4096u64;
                let mut actions = vec![Action::AppSetting {
                    description: app_backlog_hint(kind, want),
                }];
                if capped {
                    actions.insert(0, somaxconn_action(ctx, want));
                }
                let mut f = base(Finding::new(
                    id,
                    Outcome::StructuralRisk,
                    scope,
                    format!(":{} ({}) listens with backlog {}", l.port, kind.map(|k| k.name()).unwrap_or("server"), backlog),
                ))
                .detail(if capped {
                    "The backlog equals net.core.somaxconn, so the kernel truncated what the application asked for. A connection burst larger than this queue is dropped."
                } else {
                    "The application asked for a very small backlog; a short connection burst fills it."
                });
                if let Some(s) = somaxconn {
                    f = f.evidence(
                        "net.core.somaxconn",
                        fmt_int(s),
                        "/proc/sys/net/core/somaxconn",
                    );
                }
                out.push(f.remediation(Remediation {
                    summary: format!("Size the :{} backlog for bursts", l.port),
                    why: "The accept queue absorbs connection bursts while workers are busy; when it is full, new handshakes are dropped and clients retry after a 1s+ SYN timeout.".into(),
                    side_effects: vec!["Queued connections wait longer instead of being refused.".into()],
                    restart: Some("the service must re-create its listening socket".into()),
                    actions,
                    verify: vec![format!("ss -ltn 'sport = :{}'", l.port)],
                }));
                continue;
            }
            out.push(base(Finding::new(
                id,
                Outcome::Healthy,
                scope,
                format!(
                    "{} backlog {} (queue {})",
                    l.endpoint(),
                    backlog,
                    l.ack_backlog
                ),
            )));
        }
        out
    }
}

struct SynQueue;

static SYN: RuleMeta = RuleMeta {
    id: "NET-003",
    domain: Domain::Net,
    title: "SYN queue overflow and SYN cookies",
    description: "Tracks TCPReqQFullDrop (handshakes dropped because the SYN queue was full) and \
                  TCPReqQFullDoCookies (SYN cookies sent) over the window, with \
                  net.ipv4.tcp_max_syn_backlog and tcp_syncookies.",
    criteria: &[
        "confirmed_issue: TCPReqQFullDrop increased",
        "probable_issue: TCPReqQFullDoCookies increased (SYN flood or undersized SYN queue)",
        "structural_risk: tcp_syncookies = 0",
        "healthy: no increase",
    ],
    sources: &[
        "/proc/net/netstat",
        "/proc/sys/net/ipv4/tcp_max_syn_backlog",
        "/proc/sys/net/ipv4/tcp_syncookies",
    ],
    privileges: None,
    needs_window: true,
    references: &[
        "tcp(7) tcp_max_syn_backlog, tcp_syncookies",
        "https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html",
    ],
};

impl Rule for SynQueue {
    fn meta(&self) -> &'static RuleMeta {
        &SYN
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = SYN.id;
        let inv = ctx.inventory;
        let mut out = Vec::new();
        if inv.sysctl("net.ipv4.tcp_syncookies") == Some("0") {
            out.push(
                Finding::new(id, Outcome::StructuralRisk, Scope::Host, "SYN cookies disabled (net.ipv4.tcp_syncookies = 0)")
                    .detail("Without SYN cookies a SYN flood or a large legitimate burst fills the SYN queue and new connections are dropped.")
                    .evidence("net.ipv4.tcp_syncookies", "0", "/proc/sys/net/ipv4/tcp_syncookies")
                    .remediation(Remediation {
                        summary: "Enable SYN cookies as an overflow fallback".into(),
                        why: "With tcp_syncookies=1 the kernel only uses cookies when the SYN queue overflows, so normal handshakes are unaffected.".into(),
                        side_effects: vec!["Connections established via cookies lose some TCP options (e.g. window scaling on very old kernels).".into()],
                        restart: None,
                        actions: vec![Action::Sysctl { key: "net.ipv4.tcp_syncookies".into(), value: "1".into(), current: Some("0".into()) }],
                        verify: vec!["sysctl net.ipv4.tcp_syncookies".into()],
                    }),
            );
        }
        if !ctx.windowed() {
            out.push(needs_window(id, Scope::Host, "SYN queue overflow"));
            return out;
        }
        let obs = ctx.observation;
        let (Some(full), cookies) = (
            obs.delta("netstat.TcpExt.TCPReqQFullDrop"),
            obs.delta("netstat.TcpExt.TCPReqQFullDoCookies"),
        ) else {
            out.push(Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "SYN queue counters unavailable on this kernel",
            ));
            return out;
        };
        let cookies = cookies.unwrap_or(0);
        let syn_backlog = inv
            .sysctl("net.ipv4.tcp_max_syn_backlog")
            .unwrap_or("?")
            .to_string();
        let ev = |f: Finding| {
            f.evidence(
                "TCPReqQFullDrop",
                format!("+{}", fmt_int(full)),
                "/proc/net/netstat",
            )
            .evidence(
                "TCPReqQFullDoCookies",
                format!("+{}", fmt_int(cookies)),
                "/proc/net/netstat",
            )
            .evidence(
                "net.ipv4.tcp_max_syn_backlog",
                syn_backlog.clone(),
                "/proc/sys/net/ipv4/tcp_max_syn_backlog",
            )
        };
        if full > 0 {
            out.push(ev(Finding::new(id, Outcome::ConfirmedIssue, Scope::Host, format!("SYN queue full: +{} handshakes dropped", fmt_int(full))))
                .detail("Half-open connections exceeded the SYN queue. Check for a SYN flood (many distinct sources, no completion) before raising limits."));
        } else if cookies > 0 {
            out.push(ev(Finding::new(id, Outcome::ProbableIssue, Scope::Host, format!("SYN cookies sent {} times", fmt_int(cookies))))
                .detail("The SYN queue overflowed and the kernel fell back to SYN cookies. Legitimate bursts are served, but this indicates either an attack or an undersized SYN/accept queue."));
        } else {
            out.push(ev(Finding::new(
                id,
                Outcome::Healthy,
                Scope::Host,
                "SYN queue: no overflow observed",
            )));
        }
        out
    }
}

struct Conntrack;

static CONNTRACK: RuleMeta = RuleMeta {
    id: "NET-004",
    domain: Domain::Net,
    title: "Connection tracking table saturation, hash sizing and memory cost",
    description: "Compares nf_conntrack_count with nf_conntrack_max, checks insert failures and early \
                  drops over the window, checks the max/buckets ratio (long hash chains cost CPU on \
                  every packet), and estimates the kernel slab memory the configured max can consume.",
    criteria: &[
        "confirmed_issue: conntrack drop/early_drop/insert_failed increased, or count >= 95% of max",
        "structural_risk: count >= 75% of max, or max/buckets > 8",
        "healthy: otherwise",
        "not_applicable: nf_conntrack not loaded",
    ],
    sources: &[
        "/proc/sys/net/netfilter/nf_conntrack_{count,max,buckets}",
        "/proc/net/stat/nf_conntrack",
        "/proc/slabinfo",
    ],
    privileges: Some("root to read /proc/slabinfo for the exact per-entry size"),
    needs_window: false,
    references: &["https://www.kernel.org/doc/html/latest/networking/nf_conntrack-sysctl.html"],
};

/// Typical size of one conntrack entry when slabinfo is unreadable.
const CONNTRACK_ENTRY_BYTES: u64 = 320;

impl Rule for Conntrack {
    fn meta(&self) -> &'static RuleMeta {
        &CONNTRACK
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = CONNTRACK.id;
        let ct = &ctx.inventory.conntrack;
        if !ct.loaded {
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "nf_conntrack not loaded",
            )];
        }
        let obs = ctx.observation;
        let Some(max) = ct.max else {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "nf_conntrack_max unreadable",
            )];
        };
        let count = obs.gauge("conntrack.count").map(|g| g.max as u64);
        let mut out = Vec::new();

        let mut drops = 0u64;
        let mut drop_ev = Vec::new();
        if ctx.windowed() {
            for k in ["drop", "early_drop", "insert_failed"] {
                if let Some(d) = obs.delta(&format!("conntrack.stat.{k}")) {
                    drops = drops.saturating_add(d);
                    drop_ev.push((k, d));
                }
            }
        }
        let entry = ct.slab_object_size.unwrap_or(CONNTRACK_ENTRY_BYTES);
        let mem_at_max = max.saturating_mul(entry);
        let target_max = max.saturating_mul(2);
        let raise = || {
            Remediation {
            summary: "Size the conntrack table for the observed flow count".into(),
            why: "When the table is full the kernel drops packets of new flows (\"nf_conntrack: table full, dropping packet\" in dmesg) even though the services are idle. Raise the max together with the hash size so lookups stay O(1).".into(),
            side_effects: vec![
                format!("Each tracked flow costs about {} of unswappable kernel memory: {} entries can consume up to {}.", fmt_bytes(entry), fmt_int(target_max), fmt_bytes(target_max.saturating_mul(entry))),
                "Do not add NOTRACK/raw-table exemptions blindly: NAT, stateful firewall rules (ESTABLISHED,RELATED) and Docker port publishing depend on conntrack.".into(),
            ],
            restart: None,
            actions: vec![
                Action::Sysctl { key: "net.netfilter.nf_conntrack_max".into(), value: target_max.to_string(), current: Some(max.to_string()) },
                Action::ModprobeOption { module: "nf_conntrack".into(), option: "hashsize".into(), value: (target_max / 4).max(1).to_string() },
            ],
            verify: vec!["cat /proc/sys/net/netfilter/nf_conntrack_{count,max,buckets}".into(), "conntrack -S   # drop/insert_failed per CPU (conntrack-tools)".into()],
        }
        };
        let mut f = Finding::new(id, Outcome::Healthy, Scope::Host, String::new())
            .evidence(
                "nf_conntrack_max",
                fmt_int(max),
                "/proc/sys/net/netfilter/nf_conntrack_max",
            )
            .evidence(
                "memory at max",
                format!(
                    "~{} ({} per entry{})",
                    fmt_bytes(mem_at_max),
                    fmt_bytes(entry),
                    if ct.slab_object_size.is_some() {
                        ""
                    } else {
                        ", estimated"
                    }
                ),
                "/proc/slabinfo",
            );
        if let Some(c) = count {
            f = f.evidence(
                "nf_conntrack_count (peak)",
                fmt_int(c),
                "/proc/sys/net/netfilter/nf_conntrack_count",
            );
        }
        for (k, d) in &drop_ev {
            f = f.evidence(
                format!("stat {k}"),
                format!("+{}", fmt_int(*d)),
                "/proc/net/stat/nf_conntrack",
            );
        }
        let used = count.map(|c| pct(c as f64, max as f64));
        let (outcome, title) = if drops > 0 {
            (
                Outcome::ConfirmedIssue,
                format!(
                    "Conntrack dropping flows: +{} drops/insert failures",
                    fmt_int(drops)
                ),
            )
        } else if used.is_some_and(|u| u >= 95.0) {
            (
                Outcome::ConfirmedIssue,
                format!("Conntrack table {:.0}% full", used.unwrap_or(0.0)),
            )
        } else if used.is_some_and(|u| u >= 75.0) {
            (
                Outcome::StructuralRisk,
                format!("Conntrack table {:.0}% full", used.unwrap_or(0.0)),
            )
        } else if let Some(u) = used {
            (Outcome::Healthy, format!("Conntrack table {u:.0}% used"))
        } else {
            (
                Outcome::InsufficientData,
                "nf_conntrack_count unreadable".into(),
            )
        };
        f.outcome = outcome;
        f.title = title;
        if outcome.is_actionable() {
            f = f.remediation(raise());
        }
        out.push(f);

        if let Some(b) = ct.buckets.filter(|b| *b > 0) {
            let ratio = max as f64 / b as f64;
            if ratio > 8.0 {
                out.push(
                    Finding::new(id, Outcome::StructuralRisk, Scope::Host, format!("Conntrack hash undersized: max/buckets = {ratio:.0}"))
                        .detail("nf_conntrack_max was raised without the hash table. With a full table each packet walks a chain this long, burning softirq CPU. The bucket count is the module's hashsize parameter, not a sysctl in most kernels.")
                        .evidence("nf_conntrack_max", fmt_int(max), "/proc/sys/net/netfilter/nf_conntrack_max")
                        .evidence("nf_conntrack_buckets", fmt_int(b), "/proc/sys/net/netfilter/nf_conntrack_buckets")
                        .remediation(Remediation {
                            summary: "Match the conntrack hash size to nf_conntrack_max".into(),
                            why: "A ratio of 1-4 entries per bucket keeps lookups short. hashsize is set at module load (persist in /etc/modprobe.d) and can be changed at runtime through /sys/module/nf_conntrack/parameters/hashsize.".into(),
                            side_effects: vec![format!("The hash table itself costs 8 bytes per bucket ({} for {} buckets).", fmt_bytes((max / 4).max(1) * 8), fmt_int((max / 4).max(1)))],
                            restart: None,
                            actions: vec![Action::ModprobeOption { module: "nf_conntrack".into(), option: "hashsize".into(), value: (max / 4).max(1).to_string() }],
                            verify: vec!["cat /proc/sys/net/netfilter/nf_conntrack_buckets".into()],
                        }),
                );
            }
        }
        if let Some(e) = &ct.slabinfo_error {
            if *e == crate::sysroot::ReadError::PermissionDenied {
                out.push(Finding::new(id, Outcome::PermissionDenied, Scope::Host, "Conntrack entry size (/proc/slabinfo): permission denied; memory cost estimated").unlock("re-run with sudo"));
            }
        }
        out
    }
}

struct EphemeralPorts;

static EPHEMERAL: RuleMeta = RuleMeta {
    id: "NET-005",
    domain: Domain::Net,
    title: "Ephemeral port pressure and TIME_WAIT",
    description: "Outbound connections to the same destination (ip, port) must each use a distinct local \
                  port from net.ipv4.ip_local_port_range. Counts sockets per destination, including \
                  TIME_WAIT, against the size of that range.",
    criteria: &[
        "probable_issue: one destination uses >= 90% of the ephemeral range",
        "structural_risk: one destination uses >= 60% of the range",
        "healthy: otherwise",
    ],
    sources: &[
        "NETLINK_SOCK_DIAG inet_diag (all TCP sockets)",
        "/proc/sys/net/ipv4/ip_local_port_range",
        "/proc/sys/net/ipv4/tcp_tw_reuse",
    ],
    privileges: None,
    needs_window: false,
    references: &[
        "ip(7) ip_local_port_range",
        "tcp(7) tcp_tw_reuse",
        "https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html",
    ],
};

impl Rule for EphemeralPorts {
    fn meta(&self) -> &'static RuleMeta {
        &EPHEMERAL
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = EPHEMERAL.id;
        let inv = ctx.inventory;
        let conns = match &inv.connections {
            Ok(c) => c,
            Err(e) => {
                return vec![unreadable(
                    id,
                    Scope::Host,
                    "TCP socket table (INET_DIAG)",
                    e,
                )];
            }
        };
        let Some((lo, hi)) = inv.ephemeral_range() else {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "ip_local_port_range unreadable",
            )];
        };
        let range = u64::from(hi - lo) + 1;
        let tw = conns.by_state.get(&TCP_TIME_WAIT).copied().unwrap_or(0);
        let top = conns.top_destinations.first();
        let used = top
            .map(|(_, _, n)| pct(*n as f64, range as f64))
            .unwrap_or(0.0);
        let outcome = if used >= 90.0 {
            Outcome::ProbableIssue
        } else if used >= 60.0 {
            Outcome::StructuralRisk
        } else {
            Outcome::Healthy
        };
        let title = match top {
            Some((ip, port, n)) if outcome.is_actionable() => format!(
                "{} sockets to {ip}:{port} use {used:.0}% of the ephemeral port range",
                fmt_int(*n)
            ),
            _ => format!(
                "Ephemeral ports: busiest destination uses {used:.0}% of {} ports",
                fmt_int(range)
            ),
        };
        let mut f = Finding::new(id, outcome, Scope::Host, title)
            .evidence(
                "ip_local_port_range",
                format!("{lo}-{hi} ({} ports)", fmt_int(range)),
                "/proc/sys/net/ipv4/ip_local_port_range",
            )
            .evidence("TIME_WAIT sockets", fmt_int(tw), "inet_diag")
            .evidence(
                "local ports in ephemeral range",
                fmt_int(conns.ephemeral_in_use),
                "inet_diag",
            );
        if let Some(r) = inv.sysctl("net.ipv4.tcp_tw_reuse") {
            f = f.evidence(
                "net.ipv4.tcp_tw_reuse",
                r.to_string(),
                "/proc/sys/net/ipv4/tcp_tw_reuse",
            );
        }
        if conns.destinations_truncated {
            f = f.note(
                "Destination accounting was capped; the busiest destination may be undercounted.",
            );
        }
        if outcome.is_actionable() {
            f = f.detail("When the range is exhausted for a destination, connect() fails with EADDRNOTAVAIL. This typically comes from opening a new connection per request instead of pooling.").remediation(Remediation {
                summary: "Reduce per-destination port churn".into(),
                why: "Each outbound connection to the same (ip, port) consumes a local port, and closed connections hold it in TIME_WAIT for 60s.".into(),
                side_effects: vec!["Widening the range can collide with services listening on ports inside it; reserve those with net.ipv4.ip_local_reserved_ports.".into()],
                restart: None,
                actions: vec![
                    Action::AppSetting { description: "Use connection pooling / HTTP keep-alive to the upstream instead of a connection per request.".into() },
                    Action::Sysctl { key: "net.ipv4.ip_local_port_range".into(), value: "1024 65535".into(), current: Some(format!("{lo} {hi}")) },
                    Action::Sysctl { key: "net.ipv4.tcp_tw_reuse".into(), value: "1".into(), current: inv.sysctl("net.ipv4.tcp_tw_reuse").map(str::to_string) },
                ],
                verify: vec!["ss -tan state time-wait | wc -l".into()],
            });
        }
        vec![f]
    }
}

struct SocketMemory;

static SOCKMEM: RuleMeta = RuleMeta {
    id: "NET-006",
    domain: Domain::Net,
    title: "TCP socket memory pressure",
    description: "Watches TCPMemoryPressures (entries into the tcp_mem pressure state) and \
                  TCPAbortOnMemory (connections reset because socket memory was exhausted).",
    criteria: &[
        "confirmed_issue: TCPAbortOnMemory increased",
        "probable_issue: TCPMemoryPressures increased",
        "healthy: neither increased",
    ],
    sources: &[
        "/proc/net/netstat",
        "/proc/net/sockstat",
        "/proc/sys/net/ipv4/tcp_mem",
    ],
    privileges: None,
    needs_window: true,
    references: &["tcp(7) tcp_mem"],
};

impl Rule for SocketMemory {
    fn meta(&self) -> &'static RuleMeta {
        &SOCKMEM
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = SOCKMEM.id;
        if !ctx.windowed() {
            return vec![needs_window(id, Scope::Host, "TCP memory pressure")];
        }
        let obs = ctx.observation;
        let (Some(press), Some(abort)) = (
            obs.delta("netstat.TcpExt.TCPMemoryPressures"),
            obs.delta("netstat.TcpExt.TCPAbortOnMemory"),
        ) else {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "TCP memory counters unavailable",
            )];
        };
        let mut f = Finding::new(
            id,
            Outcome::Healthy,
            Scope::Host,
            "TCP socket memory: no pressure observed",
        )
        .evidence(
            "TCPMemoryPressures",
            format!("+{}", fmt_int(press)),
            "/proc/net/netstat",
        )
        .evidence(
            "TCPAbortOnMemory",
            format!("+{}", fmt_int(abort)),
            "/proc/net/netstat",
        );
        if let Some(g) = obs.gauge("sockstat.TCP.mem") {
            f = f.evidence(
                "TCP pages in use",
                fmt_int(g.max as u64),
                "/proc/net/sockstat",
            );
        }
        if abort > 0 {
            f.outcome = Outcome::ConfirmedIssue;
            f.title = format!(
                "{} TCP connections reset for lack of socket memory",
                fmt_int(abort)
            );
        } else if press > 0 {
            f.outcome = Outcome::ProbableIssue;
            f.title = "TCP entered memory pressure".into();
            f = f.detail("Under pressure the kernel shrinks socket buffers, reducing throughput. Often caused by many slow readers with large buffers.");
        }
        vec![f]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::processes::FdState;
    use crate::rules::testkit::Kit;

    /// The high-concurrency gateway scenario: :7547 owned by uvicorn, queue
    /// full at a 2048 backlog while somaxconn is 65535 -> app backlog cause.
    #[test]
    fn listen_drops_attributed_to_app_backlog() {
        let mut k = Kit::new();
        k.sysctl("net.core.somaxconn", "65535");
        let inode = k.listener(7547, 2049, 2048);
        k.proc(
            812,
            "uvicorn",
            Some("tr069.service"),
            FdState::Denied,
            Some(65536),
        );
        k.table().processes[0].cmdline = vec![
            "/venv/bin/python".into(),
            "/venv/bin/uvicorn".into(),
            "app:app".into(),
        ];
        k.own(inode, 812);
        k.window(
            5,
            &[(OVERFLOWS, 1000, 15_200), (LISTEN_DROPS, 1000, 15_200)],
            &[],
        );
        let f = k.run(&ListenOverflow);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].outcome, Outcome::ConfirmedIssue);
        assert!(matches!(f[0].scope, Scope::Listener { port: 7547, .. }));
        assert!(
            f[0].title.contains("+14,200") && f[0].title.contains("2,840"),
            "{}",
            f[0].title
        );
        assert!(f[0].detail.contains("application's own listen() backlog"));
        let r = f[0].remediation.as_ref().unwrap();
        assert!(
            matches!(&r.actions[0], Action::AppSetting { description } if description.contains("uvicorn --backlog"))
        );
        assert!(
            !r.actions.iter().any(|a| matches!(a, Action::Sysctl { .. })),
            "must not blindly raise sysctls"
        );
    }

    #[test]
    fn listen_drops_attributed_to_somaxconn_cap() {
        let mut k = Kit::new();
        k.sysctl("net.core.somaxconn", "128");
        k.listener(80, 129, 128);
        k.window(1, &[(OVERFLOWS, 0, 10), (LISTEN_DROPS, 0, 10)], &[]);
        let f = k.run(&ListenOverflow);
        assert!(f[0].detail.contains("somaxconn"));
        assert!(
            f[0].remediation
                .as_ref()
                .unwrap()
                .actions
                .iter()
                .any(|a| matches!(a, Action::Sysctl { key, .. } if key == "net.core.somaxconn"))
        );
    }

    #[test]
    fn listen_drops_large_backlog_means_slow_accept() {
        let mut k = Kit::new();
        k.sysctl("net.core.somaxconn", "65535");
        k.listener(80, 8192, 8192);
        k.window(1, &[(OVERFLOWS, 0, 10), (LISTEN_DROPS, 0, 10)], &[]);
        assert!(
            k.run(&ListenOverflow)[0]
                .detail
                .contains("not accepting fast enough")
        );
    }

    #[test]
    fn listen_no_window_and_healthy_and_unattributed() {
        let mut k = Kit::new();
        k.samples(&[(0, &[(OVERFLOWS, 99)], &[])]);
        let f = k.run(&ListenOverflow);
        assert_eq!(f[0].outcome, Outcome::InsufficientData);
        assert!(f[0].evidence.iter().any(|e| e.value == "99"));

        let mut k = Kit::new();
        k.window(3, &[(OVERFLOWS, 5, 5), (LISTEN_DROPS, 5, 5)], &[]);
        assert_eq!(k.run(&ListenOverflow)[0].outcome, Outcome::Healthy);

        let mut k = Kit::new();
        k.listener(80, 3, 4096);
        k.window(3, &[(OVERFLOWS, 5, 6), (LISTEN_DROPS, 5, 6)], &[]);
        let f = k.run(&ListenOverflow);
        assert_eq!(f[0].outcome, Outcome::ConfirmedIssue);
        assert_eq!(f[0].scope, Scope::Host);
    }

    #[test]
    fn backlog_sizing() {
        let mut k = Kit::new();
        k.sysctl("net.core.somaxconn", "4096");
        let i = k.listener(6379, 0, 128);
        k.proc(
            5,
            "redis-server",
            Some("redis.service"),
            FdState::Denied,
            None,
        )
        .own(i, 5);
        k.listener(22, 0, 128); // not a detected workload: no risk
        k.listener(8080, 900, 1000);
        let f = k.run(&BacklogSizing);
        assert_eq!(f[0].outcome, Outcome::StructuralRisk);
        assert_eq!(f[1].outcome, Outcome::Healthy);
        assert_eq!(f[2].outcome, Outcome::ProbableIssue);
    }

    #[test]
    fn conntrack_states() {
        let mut k = Kit::new();
        assert_eq!(k.run(&Conntrack)[0].outcome, Outcome::NotApplicable);
        k.inv.conntrack.loaded = true;
        k.inv.conntrack.max = Some(2_000_000);
        k.inv.conntrack.buckets = Some(65_536);
        k.window(
            2,
            &[
                ("conntrack.stat.insert_failed", 0, 0),
                ("conntrack.stat.drop", 0, 0),
            ],
            &[("conntrack.count", 1_600_000.0)],
        );
        let f = k.run(&Conntrack);
        assert_eq!(f[0].outcome, Outcome::StructuralRisk); // 80%
        assert_eq!(f[1].outcome, Outcome::StructuralRisk); // ratio 30
        assert!(
            f[1].remediation.as_ref().unwrap().actions.iter().any(
                |a| matches!(a, Action::ModprobeOption { option, .. } if option == "hashsize")
            )
        );
        k.window(
            2,
            &[("conntrack.stat.drop", 0, 7)],
            &[("conntrack.count", 10.0)],
        );
        assert_eq!(k.run(&Conntrack)[0].outcome, Outcome::ConfirmedIssue);
        // Ratio exactly 8 is fine.
        k.inv.conntrack.buckets = Some(250_000);
        assert_eq!(k.run(&Conntrack).len(), 1);
    }

    #[test]
    fn ephemeral() {
        let mut k = Kit::new();
        k.sysctl("net.ipv4.ip_local_port_range", "32768\t60999");
        k.inv.connections.as_mut().unwrap().top_destinations =
            vec![("10.0.0.5".into(), 5432, 26_000)];
        assert_eq!(k.run(&EphemeralPorts)[0].outcome, Outcome::ProbableIssue);
        k.inv.connections.as_mut().unwrap().top_destinations = vec![("10.0.0.5".into(), 5432, 100)];
        assert_eq!(k.run(&EphemeralPorts)[0].outcome, Outcome::Healthy);
    }

    #[test]
    fn syn_and_sockmem() {
        let mut k = Kit::new();
        k.sysctl("net.ipv4.tcp_syncookies", "0");
        k.window(
            1,
            &[
                ("netstat.TcpExt.TCPReqQFullDrop", 0, 3),
                ("netstat.TcpExt.TCPReqQFullDoCookies", 0, 0),
            ],
            &[],
        );
        let f = k.run(&SynQueue);
        assert_eq!(
            (f[0].outcome, f[1].outcome),
            (Outcome::StructuralRisk, Outcome::ConfirmedIssue)
        );
        k.window(
            1,
            &[
                ("netstat.TcpExt.TCPMemoryPressures", 0, 1),
                ("netstat.TcpExt.TCPAbortOnMemory", 0, 0),
            ],
            &[],
        );
        assert_eq!(k.run(&SocketMemory)[0].outcome, Outcome::ProbableIssue);
    }
}

//! Memory rules: pressure and swapping, OOM events, co-located memory
//! budget, fork/overcommit risk, THP for databases, and mmap count limits.

use crate::collectors::cgroups::{Controller, key as cg_key};
use crate::engine::registry::{Context, Domain, Rule, RuleMeta};
use crate::model::{Action, Finding, Outcome, Remediation, Scope};
use crate::plugins::workloads::WorkloadKind;
use crate::rules::cpu::{psi_share, psi_unavailable};
use crate::rules::{needs_window, pct, unit_in_focus};
use crate::util::shell_quote;
use crate::util::{fmt_bytes, fmt_int};

pub static RULES: &[&dyn Rule] = &[
    &Pressure,
    &OomEvents,
    &Budget,
    &ForkOvercommit,
    &Thp,
    &MapCount,
];

struct Pressure;

static PRESSURE: RuleMeta = RuleMeta {
    id: "MEM-001",
    domain: Domain::Mem,
    title: "Memory pressure, swapping and reclaim stalls",
    description: "Combines memory PSI (time tasks stalled on reclaim/refault/swap-in), swap-in/out page \
                  rates, major faults and direct-reclaim stalls over the window. Swap usage alone is not \
                  flagged: idle pages in swap are harmless; active swap-in is what hurts latency.",
    criteria: &[
        "confirmed_issue: memory PSI some >= 10%, or swap-in >= 100 pages/s",
        "structural_risk: memory PSI some >= 2%, or any swap-in together with direct reclaim",
        "healthy: otherwise",
    ],
    sources: &[
        "/proc/pressure/memory",
        "/proc/vmstat",
        "/proc/meminfo",
        "/proc/sys/vm/swappiness",
    ],
    privileges: None,
    needs_window: true,
    references: &[
        "https://docs.kernel.org/accounting/psi.html",
        "https://docs.kernel.org/admin-guide/sysctl/vm.html",
    ],
};

impl Rule for Pressure {
    fn meta(&self) -> &'static RuleMeta {
        &PRESSURE
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = PRESSURE.id;
        if !ctx.windowed() {
            return vec![needs_window(id, Scope::Host, "memory pressure")];
        }
        let o = ctx.observation;
        let psi = if psi_unavailable(ctx, "memory").is_some() {
            None
        } else {
            psi_share(ctx, "memory", "some")
        };
        let secs = o.duration_s().max(0.001);
        let swpin = o.delta("vmstat.pswpin");
        let swpout = o.delta("vmstat.pswpout").unwrap_or(0);
        let reclaim = o
            .delta("vmstat.allocstall_normal")
            .unwrap_or(0)
            .saturating_add(o.delta("vmstat.allocstall_movable").unwrap_or(0));
        let majflt = o.delta("vmstat.pgmajfault").unwrap_or(0);
        if psi.is_none() && swpin.is_none() {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "Neither memory PSI nor vmstat available",
            )];
        }
        let swpin = swpin.unwrap_or(0);
        let in_rate = swpin as f64 / secs;
        let mut f = Finding::new(
            id,
            Outcome::Healthy,
            Scope::Host,
            "Memory: no pressure observed",
        )
        .evidence(
            "swap-in",
            format!("+{} pages ({:.1}/s)", fmt_int(swpin), in_rate),
            "/proc/vmstat pswpin",
        )
        .evidence(
            "swap-out",
            format!("+{} pages", fmt_int(swpout)),
            "/proc/vmstat pswpout",
        )
        .evidence(
            "direct reclaim stalls",
            format!("+{}", fmt_int(reclaim)),
            "/proc/vmstat allocstall_*",
        )
        .evidence(
            "major faults",
            format!("+{}", fmt_int(majflt)),
            "/proc/vmstat pgmajfault",
        );
        if let Some(p) = psi {
            f = f.evidence(
                "psi memory some",
                format!("{p:.1}%"),
                "/proc/pressure/memory",
            );
        }
        if let Some(a) = o.gauge("mem.MemAvailable") {
            f = f.evidence(
                "MemAvailable (min)",
                fmt_bytes((a.min as u64).saturating_mul(1024)),
                "/proc/meminfo",
            );
        }
        if let Some(s) = ctx.inventory.sysctl("vm.swappiness") {
            f = f.evidence("vm.swappiness", s.to_string(), "/proc/sys/vm/swappiness");
        }
        let psi_v = psi.unwrap_or(0.0);
        if psi_v >= 10.0 || in_rate >= 100.0 {
            f.outcome = Outcome::ConfirmedIssue;
            f.title = format!(
                "Memory pressure: stalled {psi_v:.1}% of the time, swap-in {in_rate:.0} pages/s"
            );
        } else if psi_v >= 2.0 || (swpin > 0 && reclaim > 0) {
            f.outcome = Outcome::StructuralRisk;
            f.title = format!(
                "Memory pressure building (PSI {psi_v:.1}%, {} direct reclaim stalls)",
                fmt_int(reclaim)
            );
        }
        if f.outcome.is_actionable() {
            f = f.detail("Tasks wait for memory to be reclaimed or swapped back in, which shows up directly as request latency. The fix is a smaller working set or more RAM; see MEM-003 for how memory is budgeted across services.").remediation(Remediation {
                summary: "Relieve memory pressure".into(),
                why: "The working set of the running services does not fit in RAM.".into(),
                side_effects: vec!["Lowering vm.swappiness shifts reclaim toward page cache, which can hurt file I/O; it does not create memory.".into()],
                restart: None,
                actions: vec![
                    Action::AppSetting { description: "Reduce the largest consumers' memory (cache sizes, worker counts, JVM heap) to fit available RAM, or add RAM.".into() },
                    Action::AppSetting { description: "Set memory.high (systemd MemoryHigh=) on batch/background services so they are reclaimed before latency-critical ones.".into() },
                ],
                verify: vec!["cat /proc/pressure/memory".into(), "vmstat 1 10   # si/so columns".into()],
            });
        }
        vec![f]
    }
}

struct OomEvents;

static OOM: RuleMeta = RuleMeta {
    id: "MEM-002",
    domain: Domain::Mem,
    title: "OOM kills and memory limit events",
    description: "Counts OOM kills host-wide (vmstat oom_kill) and per cgroup (memory.events oom_kill, \
                  max, high; on cgroup v1 memory.oom_control oom_kill and memory.failcnt), plus \
                  containers the engine reports as OOM-killed.",
    criteria: &[
        "confirmed_issue: oom_kill increased during the window, a cgroup hit its memory limit (memory.max; memory.failcnt grew on v1), or a container's last exit was an OOM kill",
        "structural_risk: memory.high was exceeded (throttled reclaim) during the window (v2 only)",
        "insufficient_data: no window; since-boot OOM kills are reported as context",
        "healthy: otherwise",
    ],
    sources: &[
        "/proc/vmstat oom_kill",
        "/sys/fs/cgroup/<group>/memory.events",
        "cgroup v1: <memory hierarchy>/<group>/memory.oom_control, memory.failcnt",
        "Docker Engine API (State.OOMKilled)",
    ],
    privileges: Some("access to the Docker socket for container OOM state"),
    needs_window: true,
    references: &[
        "https://docs.kernel.org/admin-guide/cgroup-v2.html#memory-interface-files",
        "https://docs.kernel.org/admin-guide/cgroup-v1/memory.html",
    ],
};

impl Rule for OomEvents {
    fn meta(&self) -> &'static RuleMeta {
        &OOM
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = OOM.id;
        let o = ctx.observation;
        let mut out = Vec::new();
        if let crate::collectors::containers::ContainerEngine::Ok { containers, .. } =
            &ctx.inventory.containers
        {
            for c in containers.iter().filter(|c| c.oom_killed) {
                out.push(
                    Finding::new(
                        id,
                        Outcome::ConfirmedIssue,
                        Scope::Container {
                            name: c.name.clone(),
                            id: c.id.chars().take(12).collect(),
                        },
                        format!("Container {} was OOM-killed", c.name),
                    )
                    .evidence(
                        "memory limit",
                        if c.host_config.memory > 0 {
                            fmt_bytes(c.host_config.memory as u64)
                        } else {
                            "none".into()
                        },
                        "docker inspect HostConfig.Memory",
                    )
                    .evidence(
                        "restart count",
                        c.restart_count.to_string(),
                        "docker inspect RestartCount",
                    ),
                );
            }
        }
        if !ctx.windowed() {
            let mut f = needs_window(id, Scope::Host, "OOM events");
            if let Some(v) = o.last_raw("vmstat.oom_kill").filter(|v| *v > 0) {
                f = f.evidence("OOM kills since boot", fmt_int(v), "/proc/vmstat");
            }
            out.push(f);
            return out;
        }
        let host_kills = o.delta("vmstat.oom_kill");
        let mut cg_hits = false;
        for c in ctx
            .inventory
            .cgroup_list()
            .iter()
            .filter(|c| unit_in_focus(ctx, c.unit.as_deref()))
        {
            let d = |m: &str| {
                o.delta(&cg_key(&c.path, &format!("memory.events.{m}")))
                    .unwrap_or(0)
            };
            let (kills, max, high) = (d("oom_kill"), d("max"), d("high"));
            if kills == 0 && max == 0 && high == 0 {
                continue;
            }
            cg_hits = true;
            let name = c.unit.clone().unwrap_or_else(|| c.path.clone());
            let outcome = if kills > 0 || max > 0 {
                Outcome::ConfirmedIssue
            } else {
                Outcome::StructuralRisk
            };
            let mut f = Finding::new(
                id,
                outcome,
                Scope::Cgroup {
                    path: c.path.clone(),
                    unit: c.unit.clone(),
                },
                if kills > 0 {
                    format!("{name}: {kills} OOM kill(s) at its memory limit")
                } else if max > 0 {
                    format!("{name}: hit {} {max} times", c.memory_limit_file())
                } else {
                    format!("{name}: exceeded memory.high {high} times")
                },
            )
            .evidence(
                if c.is_v1() {
                    "oom_kill / failcnt"
                } else {
                    "memory.events oom_kill/max/high"
                },
                if c.is_v1() {
                    format!("+{kills} / +{max}")
                } else {
                    format!("+{kills} / +{max} / +{high}")
                },
                c.memory_event_files().join(", "),
            );
            if let Some(m) = c.memory_max {
                let file = c.memory_limit_file();
                f = f.evidence(file, fmt_bytes(m), file);
            }
            if let Some(cur) = o.gauge(&cg_key(&c.path, "memory.current")) {
                let file = if c.is_v1() {
                    "memory.usage_in_bytes"
                } else {
                    "memory.current"
                };
                f = f.evidence(format!("{file} (peak)"), fmt_bytes(cur.max as u64), file);
            }
            if let Some(u) = c.unit.as_ref().filter(|u| u.ends_with(".service")) {
                if let Some(m) = c.memory_max {
                    f = f.remediation(Remediation {
                        summary: format!("Give {u} a memory limit that fits its working set"),
                        why: "The service reached its own cgroup limit; the kernel reclaimed and then killed inside the group even if the host has free memory.".into(),
                        side_effects: vec!["A higher limit lets this service take memory from co-located services (see MEM-003).".into()],
                        restart: None,
                        actions: vec![Action::SystemdOverride { unit: u.clone(), section: "Service".into(), directives: vec![("MemoryMax".into(), fmt_systemd_bytes(m.saturating_mul(3) / 2))] }],
                        verify: std::iter::once(format!("systemctl show {} -p MemoryMax", shell_quote(u)))
                            .chain(c.dir(Controller::Memory).map(|d| {
                                let files: Vec<String> = c.memory_event_files().iter().map(|f| shell_quote(&format!("{d}/{f}"))).collect();
                                format!("cat {}", files.join(" "))
                            }))
                            .collect(),
                    });
                }
            }
            out.push(f);
        }
        match host_kills {
            Some(k) if k > 0 && !cg_hits => out.push(
                Finding::new(id, Outcome::ConfirmedIssue, Scope::Host, format!("Kernel OOM killer ran {k} time(s)"))
                    .detail("The host ran out of memory and the kernel killed a process. `journalctl -k | grep -i oom` names the victim.")
                    .evidence("oom_kill", format!("+{k}"), "/proc/vmstat"),
            ),
            Some(_) if !cg_hits => out.push(Finding::new(id, Outcome::Healthy, Scope::Host, "No OOM kills during the window").evidence("oom_kill", "+0", "/proc/vmstat")),
            None if !cg_hits => out.push(Finding::new(id, Outcome::InsufficientData, Scope::Host, "oom_kill counter unavailable")),
            _ => {}
        }
        out
    }
}

fn fmt_systemd_bytes(b: u64) -> String {
    format!("{}M", b.div_ceil(1024 * 1024))
}

struct Budget;

static BUDGET: RuleMeta = RuleMeta {
    id: "MEM-003",
    domain: Domain::Mem,
    title: "Co-located memory budget",
    description: "Sums the memory limits of services and containers (cgroup memory.max, or \
                  memory.limit_in_bytes on cgroup v1) and compares the \
                  total with physical RAM. Limits that add up to more than the machine has cannot all be \
                  honoured: under simultaneous load the host OOM killer, not the limits, decides who dies.",
    criteria: &[
        "structural_risk: sum of finite memory.max over leaf groups > 100% of MemTotal",
        "healthy: limits fit in RAM",
        "not_applicable: no memory limits set",
    ],
    sources: &[
        "/sys/fs/cgroup/<group>/memory.max",
        "cgroup v1: <memory hierarchy>/<group>/memory.limit_in_bytes",
        "/proc/meminfo MemTotal",
    ],
    privileges: None,
    needs_window: false,
    references: &["https://docs.kernel.org/admin-guide/cgroup-v2.html#memory"],
};

impl Rule for Budget {
    fn meta(&self) -> &'static RuleMeta {
        &BUDGET
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = BUDGET.id;
        let Some(total_kb) = ctx.host.mem_total_kb else {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "MemTotal unknown",
            )];
        };
        let total = total_kb.saturating_mul(1024);
        let groups = ctx.inventory.cgroup_list();
        // Only leaf limits: a parent's limit already bounds its children.
        let limited: Vec<_> = groups
            .iter()
            .filter(|c| c.memory_max.is_some_and(|m| m < total))
            .filter(|c| {
                !groups.iter().any(|o| {
                    o.path != c.path
                        && o.memory_max.is_some()
                        && o.path.starts_with(&format!("{}/", c.path))
                })
            })
            .collect();
        if limited.is_empty() {
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "No finite cgroup memory limits",
            )];
        }
        let sum: u64 = limited
            .iter()
            .filter_map(|c| c.memory_max)
            .fold(0, u64::saturating_add);
        let share = pct(sum as f64, total as f64);
        let mut f = Finding::new(
            id,
            Outcome::Healthy,
            Scope::Host,
            format!(
                "Memory limits total {} of {} RAM ({share:.0}%)",
                fmt_bytes(sum),
                fmt_bytes(total)
            ),
        )
        .evidence("MemTotal", fmt_bytes(total), "/proc/meminfo");
        let mut sorted = limited.clone();
        sorted.sort_by_key(|c| std::cmp::Reverse(c.memory_max));
        for c in sorted.iter().take(8) {
            f = f.evidence(
                c.unit.as_deref().unwrap_or(&c.path),
                fmt_bytes(c.memory_max.unwrap_or(0)),
                "memory.max",
            );
        }
        if share > 100.0 {
            f.outcome = Outcome::StructuralRisk;
            f.title = format!(
                "Memory limits overcommit RAM: {} of limits on {} ({share:.0}%)",
                fmt_bytes(sum),
                fmt_bytes(total)
            );
            f = f.detail("Each limit is individually plausible, but together they promise more memory than exists. When several services peak at once (cache warm-up, batch jobs, traffic spikes) the host runs out before any group reaches its limit.").remediation(Remediation {
                summary: "Make memory limits add up to less than RAM".into(),
                why: "Limits are a ceiling, not a reservation; only a budget that fits in RAM (minus kernel, page cache and headroom) is enforceable.".into(),
                side_effects: vec!["Lower limits mean earlier reclaim/OOM inside a service; size them from observed peaks (memory.peak; memory.max_usage_in_bytes on cgroup v1).".into()],
                restart: None,
                actions: vec![Action::AppSetting { description: "Re-budget limits (systemd MemoryMax=, docker --memory, database cache sizes) so their sum stays below ~85% of RAM.".into() }],
                verify: vec!["systemd-cgtop -m".into()],
            });
        }
        vec![f]
    }
}

struct ForkOvercommit;

static FORK: RuleMeta = RuleMeta {
    id: "MEM-004",
    domain: Domain::Mem,
    title: "Fork-based snapshots and memory overcommit",
    description: "Redis (BGSAVE/AOF rewrite) forks a copy-on-write child of its whole dataset. With \
                  vm.overcommit_memory = 0 the heuristic may refuse that fork when free memory is below \
                  the parent's size, failing persistence; with 2 (strict) it is refused unless the commit \
                  limit allows a second full copy.",
    criteria: &[
        "structural_risk: a fork-snapshot workload runs and vm.overcommit_memory != 1",
        "healthy: overcommit_memory = 1",
        "not_applicable: no such workload detected",
    ],
    sources: &[
        "/proc/sys/vm/overcommit_memory",
        "/proc/<pid>/status VmRSS",
        "/proc/meminfo",
    ],
    privileges: None,
    needs_window: false,
    references: &[
        "https://redis.io/docs/latest/operate/oss_and_stack/management/admin/",
        "https://docs.kernel.org/mm/overcommit-accounting.html",
    ],
};

impl Rule for ForkOvercommit {
    fn meta(&self) -> &'static RuleMeta {
        &FORK
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = FORK.id;
        let forkers: Vec<_> = ctx
            .workloads
            .iter()
            .filter(|w| w.kind.fork_snapshots() && unit_in_focus(ctx, w.unit.as_deref()))
            .collect();
        if forkers.is_empty() {
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                format!(
                    "No fork-snapshot workload (Redis) detected{}",
                    ctx.in_focus_suffix()
                ),
            )];
        }
        let Some(mode) = ctx
            .inventory
            .sysctl("vm.overcommit_memory")
            .map(str::to_string)
        else {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "vm.overcommit_memory unreadable",
            )];
        };
        let rss: u64 = forkers
            .iter()
            .filter_map(|w| ctx.inventory.process_table()?.get(w.pid).map(|p| p.rss_kb))
            .fold(0, u64::saturating_add);
        let scope = Scope::Process {
            pid: forkers[0].pid,
            comm: forkers[0].comm.clone(),
            unit: forkers[0].unit.clone(),
        };
        let mut f = Finding::new(
            id,
            Outcome::Healthy,
            scope,
            format!(
                "vm.overcommit_memory = {mode} with {}",
                forkers[0].kind.name()
            ),
        )
        .evidence(
            "vm.overcommit_memory",
            mode.clone(),
            "/proc/sys/vm/overcommit_memory",
        )
        .evidence(
            "dataset RSS",
            fmt_bytes(rss.saturating_mul(1024)),
            "/proc/<pid>/status",
        );
        if mode != "1" {
            f.outcome = Outcome::StructuralRisk;
            f.title = format!(
                "{} background saves can fail: vm.overcommit_memory = {mode}",
                forkers[0].kind.name()
            );
            f = f.detail("When memory is tight the fork for BGSAVE/AOF rewrite is refused (\"Can't save in background: fork: Cannot allocate memory\"), persistence stops and, with stop-writes-on-bgsave-error, writes are rejected.").remediation(Remediation {
                summary: "Allow copy-on-write forks for snapshotting".into(),
                why: "A fork only duplicates page tables; pages are copied when written. overcommit_memory=1 lets the kernel grant the fork and rely on CoW, which is what Redis documents.".into(),
                side_effects: vec![
                    "Applies to the whole host: allocations are no longer refused up front, so an actual memory exhaustion ends in the OOM killer instead of a malloc failure.".into(),
                    format!("Keep enough free RAM for pages rewritten during a save (worst case another {}).", fmt_bytes(rss.saturating_mul(1024))),
                ],
                restart: None,
                actions: vec![Action::Sysctl { key: "vm.overcommit_memory".into(), value: "1".into(), current: Some(mode) }],
                verify: vec!["redis-cli INFO persistence | grep -E 'rdb_last_bgsave_status|aof_last_bgrewrite_status'".into()],
            });
        }
        vec![f]
    }
}

struct Thp;

static THP: RuleMeta = RuleMeta {
    id: "MEM-005",
    domain: Domain::Mem,
    title: "Transparent Huge Pages for latency-sensitive databases",
    description: "THP `enabled=always` lets the kernel back any anonymous memory with 2 MiB pages and \
                  compact memory to create them. Redis, MongoDB (before 8.0) and several other databases \
                  document latency spikes and memory bloat (fork CoW of whole huge pages) with it. \
                  PostgreSQL and the JVM prefer explicit huge pages instead. Only flagged when such a \
                  workload is detected.",
    criteria: &[
        "structural_risk: THP enabled=always (or defrag=always) and Redis/MongoDB detected",
        "healthy: madvise/never with those workloads",
        "not_applicable: no THP-sensitive workload, or THP unsupported",
    ],
    sources: &[
        "/sys/kernel/mm/transparent_hugepage/enabled",
        "/sys/kernel/mm/transparent_hugepage/defrag",
    ],
    privileges: None,
    needs_window: false,
    references: &[
        "https://docs.kernel.org/admin-guide/mm/transhuge.html",
        "https://redis.io/docs/latest/operate/oss_and_stack/management/admin/",
        "MongoDB production notes (THP)",
    ],
};

impl Rule for Thp {
    fn meta(&self) -> &'static RuleMeta {
        &THP
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = THP.id;
        let sensitive: Vec<_> = ctx
            .workloads
            .iter()
            .filter(|w| {
                matches!(w.kind, WorkloadKind::Redis | WorkloadKind::MongoDb)
                    && unit_in_focus(ctx, w.unit.as_deref())
            })
            .collect();
        let thp = &ctx.inventory.thp;
        let Some(enabled) = thp.enabled.as_deref() else {
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "THP not supported by this kernel",
            )];
        };
        if sensitive.is_empty() {
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                format!(
                    "THP enabled={enabled}; no THP-sensitive database detected{}",
                    ctx.in_focus_suffix()
                ),
            )];
        }
        let names = sensitive
            .iter()
            .map(|w| w.kind.name())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        let defrag = thp.defrag.as_deref().unwrap_or("?");
        let mut f = Finding::new(
            id,
            Outcome::Healthy,
            Scope::Host,
            format!("THP enabled={enabled} with {names}"),
        )
        .evidence(
            "transparent_hugepage/enabled",
            enabled,
            "/sys/kernel/mm/transparent_hugepage/enabled",
        )
        .evidence(
            "transparent_hugepage/defrag",
            defrag,
            "/sys/kernel/mm/transparent_hugepage/defrag",
        );
        if enabled == "always" || defrag == "always" {
            f.outcome = Outcome::StructuralRisk;
            f.title = format!(
                "THP {} with {names}",
                if enabled == "always" {
                    "enabled=always"
                } else {
                    "defrag=always"
                }
            );
            f = f.detail("With THP always-on, page faults may trigger synchronous compaction (latency spikes), and a fork-based save copies 2 MiB per touched huge page instead of 4 KiB. Check the database version's own guidance: some recent releases (e.g. MongoDB 8.0 with its TCMalloc) recommend enabling THP instead.").remediation(Remediation {
                summary: "Restrict THP to applications that opt in".into(),
                why: "`madvise` keeps huge pages available to programs that request them while stopping the kernel from imposing them on every process.".into(),
                side_effects: vec!["Workloads that benefited from implicit huge pages (some JVMs, analytics) may lose a few percent of throughput unless they madvise.".into(), "The runtime change affects new allocations; restart the database to release existing huge pages.".into()],
                restart: Some("the database, to drop existing huge pages".into()),
                actions: vec![Action::AppSetting { description: "Runtime: `echo madvise > /sys/kernel/mm/transparent_hugepage/enabled; echo madvise > /sys/kernel/mm/transparent_hugepage/defrag`. Persist with the kernel parameter `transparent_hugepage=madvise` (GRUB_CMDLINE_LINUX) or a systemd oneshot unit.".into() }],
                verify: vec!["cat /sys/kernel/mm/transparent_hugepage/enabled".into(), "grep AnonHugePages /proc/meminfo".into()],
            });
        }
        vec![f]
    }
}

struct MapCount;

static MAPCOUNT: RuleMeta = RuleMeta {
    id: "MEM-006",
    domain: Domain::Mem,
    title: "vm.max_map_count for mmap-heavy engines",
    description: "MongoDB (WiredTiger) and Elasticsearch/OpenSearch map many file regions; each mapping \
                  counts against vm.max_map_count (default 65530). Exhaustion fails mmap() and typically \
                  crashes the process.",
    criteria: &[
        "structural_risk: an mmap-heavy engine runs and vm.max_map_count < 262144",
        "healthy: >= 262144",
        "not_applicable: no such engine detected",
    ],
    sources: &["/proc/sys/vm/max_map_count"],
    privileges: None,
    needs_window: false,
    references: &[
        "https://docs.kernel.org/admin-guide/sysctl/vm.html#max-map-count",
        "Elasticsearch: virtual memory (vm.max_map_count)",
        "MongoDB production notes",
    ],
};

impl Rule for MapCount {
    fn meta(&self) -> &'static RuleMeta {
        &MAPCOUNT
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = MAPCOUNT.id;
        let Some(w) = ctx
            .workloads
            .iter()
            .find(|w| w.kind.map_heavy() && unit_in_focus(ctx, w.unit.as_deref()))
        else {
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                format!("No mmap-heavy engine detected{}", ctx.in_focus_suffix()),
            )];
        };
        let Some(v) = ctx.inventory.sysctl_u64("vm.max_map_count") else {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "vm.max_map_count unreadable",
            )];
        };
        let scope = Scope::Process {
            pid: w.pid,
            comm: w.comm.clone(),
            unit: w.unit.clone(),
        };
        let mut f = Finding::new(
            id,
            Outcome::Healthy,
            scope,
            format!("vm.max_map_count = {} for {}", fmt_int(v), w.kind.name()),
        )
        .evidence("vm.max_map_count", fmt_int(v), "/proc/sys/vm/max_map_count");
        if v < 262_144 {
            f.outcome = Outcome::StructuralRisk;
            f.title = format!(
                "vm.max_map_count {} is below what {} requires",
                fmt_int(v),
                w.kind.name()
            );
            f = f.remediation(Remediation {
                summary: "Raise vm.max_map_count".into(),
                why: "Each memory-mapped region consumes one map entry; large data sets exceed the default and mmap() fails.".into(),
                side_effects: vec!["Each mapping in use costs a few hundred bytes of kernel memory; raising the limit itself allocates nothing.".into()],
                restart: None,
                actions: vec![Action::Sysctl { key: "vm.max_map_count".into(), value: "262144".into(), current: Some(v.to_string()) }],
                verify: vec!["sysctl vm.max_map_count".into(), format!("wc -l /proc/{}/maps", w.pid)],
            });
        }
        vec![f]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::cgroups::CgroupInfo;
    use crate::collectors::processes::FdState;
    use crate::rules::testkit::Kit;

    fn cg(path: &str, unit: Option<&str>, max: Option<u64>) -> CgroupInfo {
        CgroupInfo {
            path: path.into(),
            unit: unit.map(Into::into),
            cpu_quota_us: None,
            cpu_period_us: None,
            memory_max: max,
            memory_high: None,
            pids_max: None,
            memory_current: None,
            version: Default::default(),
        }
    }

    #[test]
    fn pressure() {
        let mut k = Kit::new();
        k.window(
            10,
            &[("psi.memory.some.total", 0, 0), ("vmstat.pswpin", 0, 0)],
            &[],
        );
        assert_eq!(k.run(&Pressure)[0].outcome, Outcome::Healthy);
        k.window(
            10,
            &[("psi.memory.some.total", 0, 0), ("vmstat.pswpin", 0, 1000)],
            &[],
        );
        assert_eq!(k.run(&Pressure)[0].outcome, Outcome::ConfirmedIssue);
        k.window(
            10,
            &[
                ("psi.memory.some.total", 0, 300_000),
                ("vmstat.pswpin", 0, 0),
            ],
            &[],
        );
        assert_eq!(k.run(&Pressure)[0].outcome, Outcome::StructuralRisk);
    }

    #[test]
    fn oom() {
        let mut k = Kit::new();
        k.cgroup(cg(
            "/system.slice/w.service",
            Some("w.service"),
            Some(512 << 20),
        ));
        k.window(
            5,
            &[
                ("vmstat.oom_kill", 3, 4),
                ("cg./system.slice/w.service.memory.events.oom_kill", 0, 1),
            ],
            &[],
        );
        let f = k.run(&OomEvents);
        assert_eq!(
            f.len(),
            1,
            "cgroup kill must not be double-reported as host kill"
        );
        assert_eq!(f[0].outcome, Outcome::ConfirmedIssue);
        assert!(
            matches!(&f[0].remediation.as_ref().unwrap().actions[0], Action::SystemdOverride { directives, .. } if directives[0].1 == "768M")
        );
        k.window(5, &[("vmstat.oom_kill", 3, 3)], &[]);
        assert_eq!(k.run(&OomEvents)[0].outcome, Outcome::Healthy);
    }

    #[test]
    fn oom_on_cgroup_v1_names_v1_files() {
        use crate::collectors::cgroups::{CgroupVersion, V1Mounts};
        let mut k = Kit::new();
        let mut g = cg(
            "/system.slice/w.service",
            Some("w.service"),
            Some(512 << 20),
        );
        g.version = CgroupVersion::V1(V1Mounts {
            memory: Some("/sys/fs/cgroup/memory".into()),
            ..Default::default()
        });
        k.cgroup(g);
        // failcnt (normalised to memory.events.max) grew, no kill.
        k.window(
            5,
            &[("cg./system.slice/w.service.memory.events.max", 10, 25)],
            &[("cg./system.slice/w.service.memory.current", 510.0)],
        );
        let f = k.run(&OomEvents);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].outcome, Outcome::ConfirmedIssue);
        assert_eq!(f[0].title, "w.service: hit memory.limit_in_bytes 15 times");
        let ev: Vec<(&str, &str, &str)> = f[0]
            .evidence
            .iter()
            .map(|e| (e.label.as_str(), e.value.as_str(), e.source.as_str()))
            .collect();
        assert_eq!(
            ev[0],
            (
                "oom_kill / failcnt",
                "+0 / +15",
                "memory.failcnt, memory.oom_control"
            )
        );
        assert_eq!(ev[1].0, "memory.limit_in_bytes");
        assert_eq!(ev[2].0, "memory.usage_in_bytes (peak)");
        assert!(
            ev.iter()
                .all(|e| !e.0.contains("memory.events") && !e.2.contains("memory.events"))
        );
        let r = f[0].remediation.as_ref().unwrap();
        assert_eq!(
            r.verify[1],
            "cat '/sys/fs/cgroup/memory/system.slice/w.service/memory.failcnt' '/sys/fs/cgroup/memory/system.slice/w.service/memory.oom_control'"
        );
    }

    #[test]
    fn budget_counts_leaves_only() {
        let mut k = Kit::new(); // 16 GiB
        k.cgroup(cg("/system.slice", None, Some(12 << 30)));
        k.cgroup(cg(
            "/system.slice/a.service",
            Some("a.service"),
            Some(10 << 30),
        ));
        k.cgroup(cg(
            "/system.slice/b.service",
            Some("b.service"),
            Some(8 << 30),
        ));
        let f = k.run(&Budget);
        assert_eq!(f[0].outcome, Outcome::StructuralRisk, "{}", f[0].title); // 18 GiB of leaves
        k.inv.cgroups.as_mut().unwrap().0.pop();
        assert_eq!(k.run(&Budget)[0].outcome, Outcome::Healthy);
    }

    #[test]
    fn workload_rules() {
        let mut k = Kit::new();
        assert_eq!(k.run(&ForkOvercommit)[0].outcome, Outcome::NotApplicable);
        assert_eq!(k.run(&Thp)[0].outcome, Outcome::NotApplicable);
        k.proc(
            7,
            "redis-server",
            Some("redis-server.service"),
            FdState::Denied,
            None,
        );
        k.proc(8, "mongod", Some("mongod.service"), FdState::Denied, None);
        k.sysctl("vm.overcommit_memory", "0")
            .sysctl("vm.max_map_count", "65530");
        k.inv.thp.enabled = Some("always".into());
        k.inv.thp.defrag = Some("madvise".into());
        assert_eq!(k.run(&ForkOvercommit)[0].outcome, Outcome::StructuralRisk);
        assert_eq!(k.run(&Thp)[0].outcome, Outcome::StructuralRisk);
        assert_eq!(k.run(&MapCount)[0].outcome, Outcome::StructuralRisk);
        k.sysctl("vm.overcommit_memory", "1")
            .sysctl("vm.max_map_count", "262144");
        k.inv.thp.enabled = Some("madvise".into());
        assert_eq!(k.run(&ForkOvercommit)[0].outcome, Outcome::Healthy);
        assert_eq!(k.run(&Thp)[0].outcome, Outcome::Healthy);
        assert_eq!(k.run(&MapCount)[0].outcome, Outcome::Healthy);
    }
}

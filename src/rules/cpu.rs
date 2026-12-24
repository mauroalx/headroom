//! CPU rules: cgroup quota throttling, CPU pressure, host saturation and
//! frequency governor.

use crate::collectors::cgroups::{Controller, key as cg_key};
use crate::engine::registry::{Context, Domain, Rule, RuleMeta};
use crate::model::{Action, Finding, Outcome, Remediation, Scope, VirtKind};
use crate::rules::{needs_window, pct, unit_in_focus};
use crate::util::shell_quote;
use crate::util::{fmt_duration_ms, fmt_int};

pub static RULES: &[&dyn Rule] = &[&Throttling, &CpuPressure, &Saturation, &Governor];

/// Share of busy CPU over the window, from the aggregate /proc/stat line.
pub fn host_busy_pct(ctx: &Context) -> Option<f64> {
    let o = ctx.observation;
    let total = o.delta("cpu.all.total")?;
    let idle = o
        .delta("cpu.all.idle")?
        .saturating_add(o.delta("cpu.all.iowait").unwrap_or(0));
    (total > 0).then(|| 100.0 - pct(idle as f64, total as f64))
}

struct Throttling;

static THROTTLE: RuleMeta = RuleMeta {
    id: "CPU-001",
    domain: Domain::Cpu,
    title: "CPU quota throttling (cgroup CPU quota / CPUQuota= / container --cpus)",
    description: "For every cgroup with a CPU quota, compares the number of enforcement periods in which \
                  the group was throttled with the periods it ran, and the total time it was held back. \
                  Correlates with host idle time: throttling on an idle host is a quota problem, not a \
                  capacity problem.",
    criteria: &[
        "confirmed_issue: throttled in >= 5% of periods during the window (and >= 5 periods)",
        "structural_risk: throttled in >= 1% of periods (and >= 5 periods)",
        "healthy: below 1%, or fewer than 5 throttled periods (sporadic bursts in a short window)",
        "not_applicable: no cgroup has a CPU quota",
    ],
    sources: &[
        "/sys/fs/cgroup/<group>/cpu.max",
        "/sys/fs/cgroup/<group>/cpu.stat",
        "cgroup v1: <cpu hierarchy>/<group>/cpu.cfs_quota_us, cpu.cfs_period_us, cpu.stat",
        "/proc/stat",
    ],
    privileges: None,
    needs_window: true,
    references: &[
        "https://docs.kernel.org/admin-guide/cgroup-v2.html#cpu-interface-files",
        "https://docs.kernel.org/scheduler/sched-bwc.html (also covers the cgroup v1 files)",
        "systemd.resource-control(5) CPUQuota=",
    ],
};

impl Rule for Throttling {
    fn meta(&self) -> &'static RuleMeta {
        &THROTTLE
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = THROTTLE.id;
        let quota_groups: Vec<_> = ctx
            .inventory
            .cgroup_list()
            .iter()
            .filter(|c| c.cpu_quota_us.is_some())
            .filter(|c| unit_in_focus(ctx, c.unit.as_deref()))
            .collect();
        if quota_groups.is_empty() {
            if let Err(e) = &ctx.inventory.cgroups {
                return vec![crate::rules::unreadable(
                    id,
                    Scope::Host,
                    "cgroup hierarchy",
                    e,
                )];
            }
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                format!("No cgroup{} has a CPU quota", ctx.in_focus_suffix()),
            )];
        }
        if !ctx.windowed() {
            return vec![needs_window(id, Scope::Host, "CPU throttling")];
        }
        let obs = ctx.observation;
        let busy = host_busy_pct(ctx);
        let mut out = Vec::new();
        for c in quota_groups {
            let scope = Scope::Cgroup {
                path: c.path.clone(),
                unit: c.unit.clone(),
            };
            let (Some(periods), Some(throttled)) = (
                obs.delta(&cg_key(&c.path, "cpu.nr_periods")),
                obs.delta(&cg_key(&c.path, "cpu.nr_throttled")),
            ) else {
                out.push(Finding::new(
                    id,
                    Outcome::InsufficientData,
                    scope,
                    format!(
                        "{}: cpu.stat unavailable",
                        c.unit.as_deref().unwrap_or(&c.path)
                    ),
                ));
                continue;
            };
            let throttled_us = obs
                .delta(&cg_key(&c.path, "cpu.throttled_usec"))
                .unwrap_or(0);
            let cpus = c.cpu_limit_cores().unwrap_or(0.0);
            let ratio = pct(throttled as f64, periods as f64);
            let name = c.unit.clone().unwrap_or_else(|| c.path.clone());
            let mut f = Finding::new(
                id,
                Outcome::Healthy,
                scope,
                format!("{name}: throttled in {ratio:.1}% of periods"),
            )
            .evidence(
                "cpu.max",
                format!(
                    "{} {} (= {cpus:.2} CPUs)",
                    c.cpu_quota_us.unwrap_or(0),
                    c.cpu_period_us.unwrap_or(0)
                ),
                "cpu.max",
            )
            .evidence(
                "nr_throttled / nr_periods",
                format!("+{} / +{}", fmt_int(throttled), fmt_int(periods)),
                "cpu.stat",
            )
            .evidence(
                "throttled time",
                fmt_duration_ms(throttled_us / 1000),
                "cpu.stat",
            );
            if let Some(b) = busy {
                f = f.evidence("host CPU busy", format!("{b:.0}%"), "/proc/stat");
            }
            let outcome = throttling_outcome(throttled, ratio);
            f.outcome = outcome;
            if outcome.is_actionable() {
                let idle_host = busy.is_some_and(|b| b < 50.0);
                f.title = format!(
                    "{name} CPU-throttled in {ratio:.0}% of periods (quota {cpus:.2} CPUs)"
                );
                f = f.detail(if idle_host {
                    "The service is held back by its own quota while the host has idle CPU. Bursty runtimes (many threads waking at once: Go, JVM GC, Node worker pools, Python workers) exhaust a quota within a few milliseconds and then stall for the rest of the period, inflating tail latency."
                } else {
                    "The service is held back by its quota and the host itself is busy; raising the quota only helps if there is spare capacity."
                });
                let target = format!("{}%", ((cpus * 2.0).ceil() as u64).max(1) * 100);
                let action = if let Some(u) = c.unit.as_ref().filter(|u| u.ends_with(".service")) {
                    Action::SystemdOverride {
                        unit: u.clone(),
                        section: "Service".into(),
                        directives: vec![("CPUQuota".into(), target)],
                    }
                } else if c.path.contains("docker")
                    || c.path.contains("libpod")
                    || c.path.contains("containerd")
                {
                    Action::AppSetting {
                        description: format!(
                            "Recreate the container with a higher `--cpus` (now {cpus:.2}); `docker update --cpus <n> <container>` applies it live."
                        ),
                    }
                } else {
                    Action::AppSetting {
                        description: format!(
                            "Raise the CPU quota of cgroup {} ({}), or remove it.",
                            c.path,
                            if c.is_v1() {
                                "cpu.cfs_quota_us"
                            } else {
                                "cpu.max"
                            }
                        ),
                    }
                };
                f = f.remediation(Remediation {
                    summary: format!("Stop CPU quota throttling of {name}"),
                    why: "A CPU quota (cpu.max; cpu.cfs_quota_us on cgroup v1) lets the group run `quota` microseconds per `period`; once spent, all its threads wait for the next period even if CPUs are idle.".into(),
                    side_effects: vec![
                        "A higher quota lets this service take more CPU from co-located workloads.".into(),
                        "Alternatively match worker/thread counts (GOMAXPROCS, -XX:ActiveProcessorCount, worker processes) to the quota so the runtime does not burst past it.".into(),
                    ],
                    restart: None,
                    actions: vec![action],
                    verify: c
                        .dir(Controller::Cpu)
                        .map(|d| format!("cat {}   # nr_throttled should stop growing", shell_quote(&format!("{d}/cpu.stat"))))
                        .into_iter()
                        .collect(),
                });
            }
            out.push(f);
        }
        out
    }
}

struct CpuPressure;

static PSI_CPU: RuleMeta = RuleMeta {
    id: "CPU-002",
    domain: Domain::Cpu,
    title: "CPU pressure stall information (PSI)",
    description: "Share of wall time in which at least one runnable task was waiting for a CPU, from \
                  /proc/pressure/cpu over the window.",
    criteria: &[
        "confirmed_issue: some-stall >= 25% of the window",
        "structural_risk: some-stall >= 10%",
        "healthy: below 10%",
        "not_applicable: kernel without PSI",
    ],
    sources: &["/proc/pressure/cpu"],
    privileges: None,
    needs_window: true,
    references: &["https://docs.kernel.org/accounting/psi.html"],
};

/// Stall share for a PSI resource/kind over the window (percent).
pub fn psi_share(ctx: &Context, res: &str, kind: &str) -> Option<f64> {
    let o = ctx.observation;
    let d = o.delta(&format!("psi.{res}.{kind}.total"))?;
    (o.duration_ms > 0).then_some((d as f64 / 1000.0) * 100.0 / o.duration_ms as f64)
}

pub fn psi_unavailable(ctx: &Context, res: &str) -> Option<Finding> {
    let path = format!("/proc/pressure/{res}");
    ctx.observation.unavailable.get(&path).map(|e| {
        Finding::new("", Outcome::NotApplicable, Scope::Host, format!("PSI not available ({path}: {e})")).note("Enable with the psi=1 kernel parameter on kernels built with CONFIG_PSI_DEFAULT_DISABLED.")
    })
}

impl Rule for CpuPressure {
    fn meta(&self) -> &'static RuleMeta {
        &PSI_CPU
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = PSI_CPU.id;
        if let Some(f) = psi_unavailable(ctx, "cpu") {
            return vec![f];
        }
        if !ctx.windowed() {
            return vec![needs_window(id, Scope::Host, "CPU pressure")];
        }
        let Some(share) = psi_share(ctx, "cpu", "some") else {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "CPU PSI counters missing",
            )];
        };
        let outcome = if share >= 25.0 {
            Outcome::ConfirmedIssue
        } else if share >= 10.0 {
            Outcome::StructuralRisk
        } else {
            Outcome::Healthy
        };
        let mut f = Finding::new(
            id,
            outcome,
            Scope::Host,
            format!("CPU pressure: tasks waited for CPU {share:.1}% of the time"),
        )
        .evidence(
            "psi cpu some",
            format!(
                "{share:.1}% of {}",
                fmt_duration_ms(ctx.observation.duration_ms)
            ),
            "/proc/pressure/cpu",
        );
        if let Some(b) = host_busy_pct(ctx) {
            f = f.evidence("host CPU busy", format!("{b:.0}%"), "/proc/stat");
        }
        if outcome.is_actionable() {
            f = f.detail("Runnable work is queueing for CPU. Check CPU-001 (quota throttling, which also shows as pressure inside the group), VIRT-001 (steal) and CPU-003 (host saturation) to locate the constraint.");
        }
        vec![f]
    }
}

struct Saturation;

static SATURATION: RuleMeta = RuleMeta {
    id: "CPU-003",
    domain: Domain::Cpu,
    title: "Host CPU saturation",
    description: "Busy share of all CPUs over the window (everything except idle and iowait), with the \
                  softirq share that indicates packet-processing load.",
    criteria: &[
        "confirmed_issue: >= 95% busy",
        "structural_risk: >= 85% busy",
        "healthy: below 85%",
    ],
    sources: &["/proc/stat", "/proc/loadavg"],
    privileges: None,
    needs_window: true,
    references: &["proc_stat(5)"],
};

impl Rule for Saturation {
    fn meta(&self) -> &'static RuleMeta {
        &SATURATION
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = SATURATION.id;
        if !ctx.windowed() {
            return vec![needs_window(id, Scope::Host, "CPU utilization")];
        }
        let Some(busy) = host_busy_pct(ctx) else {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "/proc/stat unavailable",
            )];
        };
        let o = ctx.observation;
        let softirq = match (o.delta("cpu.all.softirq"), o.delta("cpu.all.total")) {
            (Some(s), Some(t)) => pct(s as f64, t as f64),
            _ => 0.0,
        };
        let outcome = if busy >= 95.0 {
            Outcome::ConfirmedIssue
        } else if busy >= 85.0 {
            Outcome::StructuralRisk
        } else {
            Outcome::Healthy
        };
        let mut f = Finding::new(
            id,
            outcome,
            Scope::Host,
            format!(
                "Host CPU {busy:.0}% busy over {}",
                fmt_duration_ms(o.duration_ms)
            ),
        )
        .evidence(
            "busy",
            format!("{busy:.1}% of {} CPUs", ctx.host.cpu.online),
            "/proc/stat",
        )
        .evidence("softirq share", format!("{softirq:.1}%"), "/proc/stat");
        if let Some(l) = o.gauge("stat.procs_running") {
            f = f.evidence(
                "runnable tasks (peak)",
                fmt_int(l.max as u64),
                "/proc/stat procs_running",
            );
        }
        if outcome.is_actionable() {
            f = f.detail("The host has little or no spare CPU. Tuning kernel parameters will not create capacity: reduce work, add CPUs, or move workloads.");
        }
        vec![f]
    }
}

struct Governor;

static GOVERNOR: RuleMeta = RuleMeta {
    id: "CPU-004",
    domain: Domain::Cpu,
    title: "CPU frequency governor and energy preference",
    description: "Reports cpufreq scaling governors and, for intel_pstate/amd-pstate, the energy-performance \
                  preference. With acpi-cpufreq/cppc the `powersave` governor pins the lowest frequency. With \
                  intel_pstate in active mode `powersave` is the normal dynamic governor and is not flagged; \
                  an EPP of `power` is.",
    criteria: &[
        "structural_risk: `powersave` governor on a non-pstate driver, or EPP `power`",
        "healthy: performance/schedutil/ondemand, or pstate with a balanced EPP",
        "not_applicable: frequency is not exposed (typical in VMs: controlled by the hypervisor)",
    ],
    sources: &[
        "/sys/devices/system/cpu/cpufreq/policy*/scaling_governor",
        "scaling_driver",
        "energy_performance_preference",
    ],
    privileges: None,
    needs_window: false,
    references: &[
        "https://docs.kernel.org/admin-guide/pm/cpufreq.html",
        "https://docs.kernel.org/admin-guide/pm/intel_pstate.html",
    ],
};

impl Rule for Governor {
    fn meta(&self) -> &'static RuleMeta {
        &GOVERNOR
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = GOVERNOR.id;
        let Some(info) = ctx
            .inventory
            .cpufreq
            .as_ref()
            .filter(|i| !i.governors.is_empty())
        else {
            let mut f = Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "CPU frequency scaling not exposed to this OS",
            );
            if ctx.host.virtualization.kind == VirtKind::VirtualMachine {
                f = f.note("In a VM, CPU frequency and power policy are controlled by the hypervisor host (check its BIOS power profile and host governor).");
            }
            return vec![f];
        };
        let join = |m: &std::collections::BTreeMap<String, u32>| {
            m.iter()
                .map(|(k, v)| format!("{k} x{v}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let pstate = info.drivers.keys().any(|d| d.contains("pstate"));
        let mut f = Finding::new(
            id,
            Outcome::Healthy,
            Scope::Host,
            format!(
                "CPU governor: {}",
                info.governors
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
        .evidence(
            "scaling_governor",
            join(&info.governors),
            "/sys/devices/system/cpu/cpufreq",
        )
        .evidence(
            "scaling_driver",
            join(&info.drivers),
            "/sys/devices/system/cpu/cpufreq",
        );
        if !info.epp.is_empty() {
            f = f.evidence(
                "energy_performance_preference",
                join(&info.epp),
                "/sys/devices/system/cpu/cpufreq",
            );
        }
        let low_gov = !pstate && info.governors.contains_key("powersave");
        let low_epp = info.epp.contains_key("power");
        if low_gov || low_epp {
            f.outcome = Outcome::StructuralRisk;
            f.title = if low_gov {
                "CPUs pinned to the lowest frequency (powersave governor)".into()
            } else {
                "CPU energy preference set to `power`".into()
            };
            let action = if low_gov {
                Action::AppSetting { description: "Switch the governor: `cpupower frequency-set -g performance` (or `schedutil`); persist via your distribution's cpupower/tuned profile (e.g. `tuned-adm profile throughput-performance`).".into() }
            } else {
                Action::AppSetting { description: "Set EPP to balance_performance or performance: `echo balance_performance | tee /sys/devices/system/cpu/cpufreq/policy*/energy_performance_preference`; persist with a tuned profile.".into() }
            };
            f = f.detail("Request latency and single-thread throughput suffer when cores run at reduced clocks; the effect is largest for bursty, latency-sensitive services.").remediation(Remediation {
                summary: "Use a performance-oriented CPU frequency policy".into(),
                why: "The current policy favours power saving over latency.".into(),
                side_effects: vec!["Higher power draw and temperature; on battery or thermally constrained hardware this is a deliberate trade-off.".into()],
                restart: None,
                actions: vec![action],
                verify: vec!["grep . /sys/devices/system/cpu/cpufreq/policy*/scaling_governor".into()],
            });
        }
        vec![f]
    }
}

/// Fewer throttled periods than this in a window are sporadic bursts (a
/// single 100 ms period in a 5 s window is 2%), not evidence of a quota
/// that is too small.
const MIN_THROTTLED_PERIODS: u64 = 5;

fn throttling_outcome(throttled: u64, ratio: f64) -> Outcome {
    if throttled < MIN_THROTTLED_PERIODS {
        Outcome::Healthy
    } else if ratio >= 5.0 {
        Outcome::ConfirmedIssue
    } else if ratio >= 1.0 {
        Outcome::StructuralRisk
    } else {
        Outcome::Healthy
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn throttling_needs_a_minimum_count() {
        use Outcome::*;
        assert_eq!(
            throttling_outcome(1, pct(1.0, 45.0)),
            Healthy,
            "1 of 45 periods is a burst"
        );
        assert_eq!(throttling_outcome(4, 100.0), Healthy);
        assert_eq!(throttling_outcome(5, 5.0), ConfirmedIssue);
        assert_eq!(throttling_outcome(5, 4.99), StructuralRisk);
        assert_eq!(throttling_outcome(10, 1.0), StructuralRisk);
        assert_eq!(throttling_outcome(10, 0.99), Healthy);
    }

    use super::*;
    use crate::collectors::cgroups::CgroupInfo;
    use crate::collectors::cpu::CpuFreqInfo;
    use crate::rules::testkit::Kit;

    fn quota_group(k: &mut Kit) {
        k.cgroup(CgroupInfo {
            path: "/system.slice/api.service".into(),
            unit: Some("api.service".into()),
            cpu_quota_us: Some(50_000),
            cpu_period_us: Some(100_000),
            memory_max: None,
            memory_high: None,
            pids_max: None,
            memory_current: None,
            version: Default::default(),
        });
    }

    #[test]
    fn throttling_boundaries() {
        let mut k = Kit::new();
        assert_eq!(k.run(&Throttling)[0].outcome, Outcome::NotApplicable);
        quota_group(&mut k);
        assert_eq!(k.run(&Throttling)[0].outcome, Outcome::InsufficientData);
        let p = "cg./system.slice/api.service.cpu.nr_periods";
        let t = "cg./system.slice/api.service.cpu.nr_throttled";
        for (thr, exp) in [
            (0, Outcome::Healthy),
            (9, Outcome::Healthy),
            (10, Outcome::StructuralRisk),
            (50, Outcome::ConfirmedIssue),
        ] {
            k.window(
                10,
                &[
                    (p, 0, 1000),
                    (t, 0, thr),
                    ("cpu.all.total", 0, 1000),
                    ("cpu.all.idle", 0, 900),
                ],
                &[],
            );
            let f = k.run(&Throttling);
            assert_eq!(f[0].outcome, exp, "{thr}");
            if exp == Outcome::ConfirmedIssue {
                assert!(f[0].detail.contains("idle CPU"));
                assert!(
                    matches!(&f[0].remediation.as_ref().unwrap().actions[0], Action::SystemdOverride { directives, .. } if directives[0].1 == "100%")
                );
            }
        }
    }

    #[test]
    fn throttling_names_the_v1_files_of_a_v1_group() {
        use crate::collectors::cgroups::{CgroupVersion, V1Mounts};
        let mut k = Kit::new();
        let mut verify = Vec::new();
        for v1 in [false, true] {
            k.inv.cgroups.as_mut().unwrap().0.clear();
            quota_group(&mut k);
            if v1 {
                k.inv.cgroups.as_mut().unwrap().0[0].version = CgroupVersion::V1(V1Mounts {
                    cpu: Some("/sys/fs/cgroup/cpu,cpuacct".into()),
                    ..Default::default()
                });
            }
            k.window(
                10,
                &[
                    ("cg./system.slice/api.service.cpu.nr_periods", 0, 1000),
                    ("cg./system.slice/api.service.cpu.nr_throttled", 0, 50),
                ],
                &[],
            );
            let f = k.run(&Throttling);
            assert_eq!(f[0].outcome, Outcome::ConfirmedIssue);
            let r = f[0].remediation.as_ref().unwrap();
            assert!(r.why.contains("cfs_quota_us"));
            verify.push(r.verify.clone());
        }
        assert_eq!(
            verify,
            vec![
                vec!["cat '/sys/fs/cgroup/system.slice/api.service/cpu.stat'   # nr_throttled should stop growing".to_string()],
                vec!["cat '/sys/fs/cgroup/cpu,cpuacct/system.slice/api.service/cpu.stat'   # nr_throttled should stop growing".to_string()],
            ]
        );
    }

    #[test]
    fn psi_and_saturation() {
        let mut k = Kit::new();
        // 3s of stall over 10s = 30%
        k.window(
            10,
            &[
                ("psi.cpu.some.total", 0, 3_000_000),
                ("cpu.all.total", 0, 1000),
                ("cpu.all.idle", 0, 40),
            ],
            &[],
        );
        assert_eq!(k.run(&CpuPressure)[0].outcome, Outcome::ConfirmedIssue);
        assert_eq!(k.run(&Saturation)[0].outcome, Outcome::ConfirmedIssue);
        k.obs
            .unavailable
            .insert("/proc/pressure/cpu".into(), "not supported".into());
        assert_eq!(k.run(&CpuPressure)[0].outcome, Outcome::NotApplicable);
    }

    #[test]
    fn governor() {
        let mut k = Kit::new();
        assert_eq!(k.run(&Governor)[0].outcome, Outcome::NotApplicable);
        let mut i = CpuFreqInfo::default();
        i.governors.insert("powersave".into(), 8);
        i.drivers.insert("intel_pstate".into(), 8);
        i.epp.insert("balance_performance".into(), 8);
        k.inv.cpufreq = Some(i.clone());
        assert_eq!(
            k.run(&Governor)[0].outcome,
            Outcome::Healthy,
            "pstate powersave is dynamic"
        );
        i.drivers = [("acpi-cpufreq".to_string(), 8)].into();
        i.epp.clear();
        k.inv.cpufreq = Some(i);
        assert_eq!(k.run(&Governor)[0].outcome, Outcome::StructuralRisk);
    }
}

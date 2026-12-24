//! Virtualization boundary rules: hypervisor steal time, clocksource, and
//! an explicit list of checks that cannot be made from inside a guest.

use crate::engine::registry::{Context, Domain, Rule, RuleMeta};
use crate::model::{Action, Finding, Outcome, Remediation, Scope, VirtKind};
use crate::rules::{needs_window, pct};

pub static RULES: &[&dyn Rule] = &[&Steal, &Clocksource, &Boundary];

struct Steal;

static STEAL: RuleMeta = RuleMeta {
    id: "VIRT-001",
    domain: Domain::Virt,
    title: "Hypervisor CPU steal time",
    description: "Share of time a runnable vCPU waited for the hypervisor to schedule it on a physical \
                  CPU. Not tunable from inside the guest: it reflects host contention, CPU credits \
                  (burstable cloud instances) or vCPU overcommit.",
    criteria: &[
        "confirmed_issue: steal >= 10% of CPU time",
        "structural_risk: steal >= 3%",
        "healthy: below 3%",
        "not_applicable: bare metal",
    ],
    sources: &["/proc/stat steal"],
    privileges: None,
    needs_window: true,
    references: &["proc_stat(5) steal"],
};

impl Rule for Steal {
    fn meta(&self) -> &'static RuleMeta {
        &STEAL
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = STEAL.id;
        if ctx.host.virtualization.kind != VirtKind::VirtualMachine {
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "Not a virtual machine guest",
            )];
        }
        if !ctx.windowed() {
            return vec![needs_window(id, Scope::Host, "steal time")];
        }
        let o = ctx.observation;
        let (Some(steal), Some(total)) = (o.delta("cpu.all.steal"), o.delta("cpu.all.total"))
        else {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "/proc/stat unavailable",
            )];
        };
        let share = pct(steal as f64, total as f64);
        let mut f = Finding::new(
            id,
            Outcome::Healthy,
            Scope::Host,
            format!("Hypervisor steal {share:.1}%"),
        )
        .evidence("steal", format!("{share:.1}% of CPU time"), "/proc/stat");
        if share >= 3.0 {
            f.outcome = if share >= 10.0 {
                Outcome::ConfirmedIssue
            } else {
                Outcome::StructuralRisk
            };
            f.title = format!("Hypervisor steal: vCPUs waited {share:.1}% of the time");
            f = f.detail("The guest is ready to run but the hypervisor is running something else. Latency rises with no visible cause inside the VM; guest tuning cannot fix it.").remediation(Remediation {
                summary: "Resolve CPU contention on the hypervisor".into(),
                why: "Steal is time taken by the host, not by this guest's workloads.".into(),
                side_effects: vec![],
                restart: None,
                actions: vec![Action::External { description: "Check host CPU overcommit / CPU-ready time (VMware), noisy neighbours, or burst-credit exhaustion (cloud burstable instances); move to dedicated or larger instances if persistent.".into() }],
                verify: vec!["vmstat 1 10   # st column".into()],
            });
        }
        vec![f]
    }
}

struct Clocksource;

static CLOCK: RuleMeta = RuleMeta {
    id: "VIRT-002",
    domain: Domain::Virt,
    title: "Kernel clocksource",
    description: "Every gettimeofday/clock_gettime is served through the clocksource. `tsc`, \
                  `kvm-clock` and `hyperv_clocksource_tsc_page` are read in user space via the vDSO; \
                  `hpet` and `acpi_pm` require a slow device access (or a VM exit under virtualization) \
                  per call, which hurts timestamp-heavy servers. The kernel falls back to them when it \
                  considers the TSC unstable.",
    criteria: &[
        "structural_risk: hpet or acpi_pm",
        "healthy: any other (vDSO-capable) clocksource",
    ],
    sources: &["/sys/devices/system/clocksource/clocksource0/current_clocksource"],
    privileges: None,
    needs_window: false,
    references: &[
        "https://docs.kernel.org/timers/timekeeping.html",
        "https://docs.kernel.org/virt/kvm/x86/timekeeping.html",
    ],
};

impl Rule for Clocksource {
    fn meta(&self) -> &'static RuleMeta {
        &CLOCK
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = CLOCK.id;
        let Some(cs) = ctx.inventory.clocksource.as_deref() else {
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "Clocksource not exposed",
            )];
        };
        let mut f = Finding::new(
            id,
            Outcome::Healthy,
            Scope::Host,
            format!("Clocksource {cs}"),
        )
        .evidence(
            "current_clocksource",
            cs,
            "/sys/devices/system/clocksource/clocksource0/current_clocksource",
        );
        if matches!(cs, "hpet" | "acpi_pm") {
            f.outcome = Outcome::StructuralRisk;
            f.title = format!("Slow clocksource in use: {cs}");
            f = f.detail("Time reads cannot use the vDSO fast path. Check `dmesg | grep -i clocksource` for why the TSC was rejected (\"clocksource tsc unstable\").").remediation(Remediation {
                summary: "Use a fast, stable clocksource".into(),
                why: "Each time read costs a device access instead of a few nanoseconds.".into(),
                side_effects: vec!["Forcing tsc on hardware where it really is unstable causes time drift; only switch if the kernel log shows a spurious rejection.".into()],
                restart: None,
                actions: vec![Action::AppSetting { description: "List options in /sys/devices/system/clocksource/clocksource0/available_clocksource; switch at runtime by writing to current_clocksource. In VMs prefer kvm-clock / the hypervisor's paravirtual clock.".into() }],
                verify: vec!["cat /sys/devices/system/clocksource/clocksource0/current_clocksource".into()],
            });
        }
        vec![f]
    }
}

struct Boundary;

static BOUNDARY: RuleMeta = RuleMeta {
    id: "VIRT-003",
    domain: Domain::Virt,
    title: "Checks outside this guest's visibility",
    description: "Lists what headroom cannot observe from inside a VM or container so that a clean report \
                  is not mistaken for a clean bill of health: hypervisor CPU/memory overcommit, ballooning, \
                  physical NIC errors and bandwidth caps, storage IOPS limits, and host power policy.",
    criteria: &[
        "insufficient_data: always inside a VM or container (informational), or when the platform could not be identified",
        "not_applicable: bare metal",
    ],
    sources: &[
        "DMI / CPUID hypervisor detection",
        "/proc/1/cgroup",
        "/.dockerenv",
        "/run/.containerenv",
    ],
    privileges: None,
    needs_window: false,
    references: &["systemd-detect-virt(1)"],
};

impl Rule for Boundary {
    fn meta(&self) -> &'static RuleMeta {
        &BOUNDARY
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = BOUNDARY.id;
        let v = &ctx.host.virtualization;
        let who = v
            .hypervisor
            .clone()
            .unwrap_or_else(|| "unknown hypervisor".into());
        let mut f = match v.kind {
            VirtKind::VirtualMachine => Finding::new(id, Outcome::InsufficientData, Scope::Host, format!("Virtual machine ({who}): some limits live on the hypervisor"))
                .note("vCPU overcommit / CPU-ready time and CPU limits or reservations")
                .note("Memory ballooning, host swapping and memory limits")
                .note("Physical NIC errors, link speed and provider bandwidth/packet-rate caps")
                .note("Datastore / volume IOPS and throughput caps")
                .note("Host BIOS power profile and CPU frequency policy"),
            VirtKind::Container => Finding::new(id, Outcome::InsufficientData, Scope::Host, format!("Running inside a container ({}): host-level settings are not visible", v.container.as_deref().unwrap_or("unknown runtime")))
                .note("Host sysctls outside this network namespace, host conntrack and NIC state")
                .note("Limits imposed by the orchestrator (Kubernetes requests/limits, cgroup parents)")
                .note("Run headroom on the host for a complete review"),
            VirtKind::BareMetal => return vec![Finding::new(id, Outcome::NotApplicable, Scope::Host, "Bare metal (no hypervisor detected)")],
            VirtKind::Unknown => Finding::new(id, Outcome::InsufficientData, Scope::Host, "Could not determine whether this is a VM, container or bare metal")
                .note("If this is a VM, hypervisor-side limits (CPU overcommit, ballooning, NIC and storage caps) are not visible here")
                .unlock("re-run with sudo to read DMI product/vendor data"),
        };
        if !v.evidence.is_empty() {
            f = f.evidence("detected via", v.evidence.join("; "), "DMI/CPUID/cgroup");
        }
        vec![f]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::testkit::Kit;

    #[test]
    fn steal_and_boundary() {
        let mut k = Kit::new();
        assert_eq!(k.run(&Steal)[0].outcome, Outcome::NotApplicable);
        assert_eq!(
            k.run(&Boundary)[0].outcome,
            Outcome::InsufficientData,
            "unknown platform is not bare metal"
        );
        k.host.virtualization.kind = VirtKind::BareMetal;
        assert_eq!(k.run(&Boundary)[0].outcome, Outcome::NotApplicable);
        k.host.virtualization.kind = VirtKind::VirtualMachine;
        k.window(
            1,
            &[("cpu.all.steal", 0, 12), ("cpu.all.total", 0, 100)],
            &[],
        );
        assert_eq!(k.run(&Steal)[0].outcome, Outcome::ConfirmedIssue);
        k.window(
            1,
            &[("cpu.all.steal", 0, 2), ("cpu.all.total", 0, 100)],
            &[],
        );
        assert_eq!(k.run(&Steal)[0].outcome, Outcome::Healthy);
        assert!(k.run(&Boundary)[0].notes.len() >= 4);
    }

    #[test]
    fn clocksource() {
        let mut k = Kit::new();
        k.inv.clocksource = Some("hpet".into());
        assert_eq!(k.run(&Clocksource)[0].outcome, Outcome::StructuralRisk);
        k.inv.clocksource = Some("kvm-clock".into());
        assert_eq!(k.run(&Clocksource)[0].outcome, Outcome::Healthy);
    }
}

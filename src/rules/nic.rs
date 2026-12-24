//! Packet receive path rules: softnet backlog, IRQ/softirq distribution,
//! interface counters, and NIC driver class in virtual machines.

use crate::engine::registry::{Context, Domain, Rule, RuleMeta};
use crate::model::{Action, Finding, Outcome, Remediation, Scope, VirtKind};
use crate::rules::{needs_window, pct};
use crate::util::shell_quote;
use crate::util::{fmt_int, fmt_rate};

pub static RULES: &[&dyn Rule] = &[&Softnet, &IrqSkew, &InterfaceDrops, &EmulatedNic];

struct Softnet;

static SOFTNET: RuleMeta = RuleMeta {
    id: "NIC-001",
    domain: Domain::Nic,
    title: "Softnet backlog drops and NAPI budget squeezes",
    description: "Per-CPU /proc/net/softnet_stat: `dropped` counts packets discarded because the per-CPU \
                  input backlog (net.core.netdev_max_backlog) was full; `time_squeeze` counts NET_RX \
                  rounds that ran out of budget (net.core.netdev_budget / netdev_budget_usecs) with work left.",
    criteria: &[
        "confirmed_issue: any CPU's dropped counter increased",
        "structural_risk: time_squeeze increased at >= 1% of processed packets and >= 10/s",
        "healthy: otherwise",
    ],
    sources: &[
        "/proc/net/softnet_stat",
        "/proc/sys/net/core/netdev_max_backlog",
        "/proc/sys/net/core/netdev_budget",
    ],
    privileges: None,
    needs_window: true,
    references: &[
        "https://www.kernel.org/doc/html/latest/networking/scaling.html",
        "https://www.kernel.org/doc/html/latest/admin-guide/sysctl/net.html",
    ],
};

impl Rule for Softnet {
    fn meta(&self) -> &'static RuleMeta {
        &SOFTNET
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = SOFTNET.id;
        if !ctx.windowed() {
            return vec![needs_window(id, Scope::Host, "softnet drops")];
        }
        let obs = ctx.observation;
        let (Some(dropped), Some(squeeze), Some(processed)) = (
            obs.sum_delta("softnet.", ".dropped"),
            obs.sum_delta("softnet.", ".time_squeeze"),
            obs.sum_delta("softnet.", ".processed"),
        ) else {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "softnet_stat unavailable",
            )];
        };
        let inv = ctx.inventory;
        let backlog = inv.sysctl_u64("net.core.netdev_max_backlog");
        let budget = inv.sysctl_u64("net.core.netdev_budget");
        let mut f = Finding::new(
            id,
            Outcome::Healthy,
            Scope::Host,
            "Softnet: no backlog drops",
        )
        .evidence(
            "dropped",
            format!("+{}", fmt_int(dropped)),
            "/proc/net/softnet_stat",
        )
        .evidence(
            "time_squeeze",
            format!("+{}", fmt_int(squeeze)),
            "/proc/net/softnet_stat",
        )
        .evidence(
            "packets processed",
            format!(
                "+{} ({})",
                fmt_int(processed),
                fmt_rate(processed as f64 / obs.duration_s().max(0.001))
            ),
            "/proc/net/softnet_stat",
        );
        if let Some(b) = backlog {
            f = f.evidence(
                "net.core.netdev_max_backlog",
                fmt_int(b),
                "/proc/sys/net/core/netdev_max_backlog",
            );
        }
        if dropped > 0 {
            let worst = obs
                .matching("softnet.", ".dropped")
                .max_by_key(|(_, c)| c.delta)
                .map(|(k, _)| {
                    k.trim_start_matches("softnet.")
                        .trim_end_matches(".dropped")
                        .to_string()
                });
            f.outcome = Outcome::ConfirmedIssue;
            f.title = format!(
                "Softnet backlog drops: +{} packets{}",
                fmt_int(dropped),
                worst
                    .map(|w| format!(" (worst on {w})"))
                    .unwrap_or_default()
            );
            f = f.detail("Packets reached the CPU but were discarded before the TCP/IP stack because the per-CPU backlog was full. Drops concentrated on one CPU usually mean receive processing is not spread across CPUs (see NIC-002).").remediation(Remediation {
                summary: "Absorb receive bursts and spread packet processing".into(),
                why: "netdev_max_backlog bounds the per-CPU queue between the driver and the protocol stack. When one CPU handles all receive work, its queue overflows while others idle.".into(),
                side_effects: vec!["A longer backlog adds queueing latency under overload; spreading the work (RSS/RPS) is the structural fix.".into()],
                restart: None,
                actions: vec![
                    Action::Sysctl { key: "net.core.netdev_max_backlog".into(), value: backlog.map(|b| (b * 2).max(4096)).unwrap_or(4096).to_string(), current: backlog.map(|b| b.to_string()) },
                    Action::AppSetting { description: "If drops concentrate on one CPU, enable multiple NIC queues (RSS) or RPS: `echo <cpumask> > /sys/class/net/<if>/queues/rx-*/rps_cpus`.".into() },
                ],
                verify: vec!["awk '{print $2}' /proc/net/softnet_stat   # dropped column (hex) per CPU".into()],
            });
        } else if processed > 0
            && pct(squeeze as f64, processed as f64) >= 1.0
            && squeeze as f64 / obs.duration_s().max(0.001) >= 10.0
        {
            f.outcome = Outcome::StructuralRisk;
            f.title = format!(
                "NET_RX budget exhausted {} times ({})",
                fmt_int(squeeze),
                fmt_rate(squeeze as f64 / obs.duration_s().max(0.001))
            );
            f = f.detail("Receive processing regularly runs out of its per-round budget and is deferred to ksoftirqd, adding latency. Drops follow if the rate grows.").remediation(Remediation {
                summary: "Give NET_RX more budget per round".into(),
                why: "netdev_budget (packets) and netdev_budget_usecs (time) bound each softirq round.".into(),
                side_effects: vec!["Longer rounds delay other work on that CPU; prefer spreading receive work across CPUs first.".into()],
                restart: None,
                actions: vec![Action::Sysctl { key: "net.core.netdev_budget".into(), value: budget.map(|b| (b * 2).max(600)).unwrap_or(600).to_string(), current: budget.map(|b| b.to_string()) }],
                verify: vec!["awk '{print $3}' /proc/net/softnet_stat   # time_squeeze column (hex)".into()],
            });
        }
        vec![f]
    }
}

struct IrqSkew;

static IRQ: RuleMeta = RuleMeta {
    id: "NIC-002",
    domain: Domain::Nic,
    title: "NIC interrupt and NET_RX softirq concentration",
    description: "Sums NIC queue interrupts and NET_RX softirqs per CPU over the window. When one CPU \
                  handles most receive work on a multi-CPU host, that CPU saturates first and caps \
                  throughput regardless of idle capacity elsewhere.",
    criteria: &[
        "structural_risk: one CPU handles >= 80% of NET_RX softirqs (>= 1000/s) on a host with >= 4 CPUs",
        "healthy: receive work is spread or the rate is low",
    ],
    sources: &[
        "/proc/interrupts",
        "/proc/softirqs",
        "/sys/class/net/*/queues",
    ],
    privileges: None,
    needs_window: true,
    references: &[
        "https://www.kernel.org/doc/html/latest/networking/scaling.html",
        "https://www.kernel.org/doc/html/latest/core-api/irq/irq-affinity.html",
    ],
};

impl Rule for IrqSkew {
    fn meta(&self) -> &'static RuleMeta {
        &IRQ
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = IRQ.id;
        if !ctx.windowed() {
            return vec![needs_window(id, Scope::Host, "NET_RX distribution")];
        }
        let obs = ctx.observation;
        let per_cpu: Vec<(&str, u64)> = obs
            .matching("softirq.NET_RX.", "")
            .map(|(k, c)| (k, c.delta))
            .collect();
        let total: u64 = per_cpu.iter().map(|(_, d)| *d).fold(0, u64::saturating_add);
        if per_cpu.is_empty() {
            return vec![Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "/proc/softirqs unavailable",
            )];
        }
        let rate = total as f64 / obs.duration_s().max(0.001);
        let (top_cpu, top) = per_cpu
            .iter()
            .max_by_key(|(_, d)| *d)
            .map(|(k, d)| (k.trim_start_matches("softirq.NET_RX."), *d))
            .unwrap_or(("?", 0));
        let share = pct(top as f64, total as f64);
        let cpus = ctx.host.cpu.online.max(per_cpu.len() as u32);
        let mut f = Finding::new(
            id,
            Outcome::Healthy,
            Scope::Host,
            format!(
                "NET_RX spread: busiest CPU handles {share:.0}% ({})",
                fmt_rate(rate)
            ),
        )
        .evidence(
            "NET_RX softirqs",
            format!("+{} ({})", fmt_int(total), fmt_rate(rate)),
            "/proc/softirqs",
        )
        .evidence(
            "busiest CPU",
            format!("{top_cpu}: {share:.0}%"),
            "/proc/softirqs",
        );
        for nic in ctx.inventory.interfaces.iter().filter(|i| !i.is_virtual) {
            f = f.evidence(
                format!("{} queues", nic.name),
                format!(
                    "rx {} / tx {} ({})",
                    nic.rx_queues,
                    nic.tx_queues,
                    nic.driver.clone().unwrap_or_else(|| "?".into())
                ),
                "/sys/class/net",
            );
        }
        if cpus >= 4 && share >= 80.0 && rate >= 1000.0 {
            let single_queue = ctx
                .inventory
                .interfaces
                .iter()
                .any(|i| !i.is_virtual && i.rx_queues <= 1);
            f.outcome = Outcome::StructuralRisk;
            f.title =
                format!("Receive processing concentrated on {top_cpu} ({share:.0}% of NET_RX)");
            f = f.detail(if single_queue {
                "The NIC exposes a single receive queue, so one CPU handles all packet processing. In a VM, multi-queue must be enabled on the hypervisor side (e.g. virtio-net `queues=N`, vmxnet3 RSS); RPS can spread work in software meanwhile."
            } else {
                "Interrupt affinity or RSS steers most receive work to one CPU. Check irqbalance and the NIC's RSS indirection table."
            }).remediation(Remediation {
                summary: "Spread receive processing across CPUs".into(),
                why: "A single CPU running all NET_RX work becomes the throughput ceiling and the source of softnet drops.".into(),
                side_effects: vec!["RPS adds inter-processor interrupts; prefer hardware RSS when available.".into()],
                restart: None,
                actions: vec![
                    Action::AppSetting { description: "Enable RPS on each rx queue: `echo <hex cpumask> > /sys/class/net/<if>/queues/rx-0/rps_cpus` (persist via a udev rule or systemd unit).".into() },
                    Action::External { description: "In a VM, enable multi-queue on the virtual NIC and match the queue count to vCPUs (requires guest reboot / NIC re-plug).".into() },
                ],
                verify: vec!["watch -d -n1 'grep NET_RX /proc/softirqs'".into()],
            });
        }
        vec![f]
    }
}

struct InterfaceDrops;

static IFDROPS: RuleMeta = RuleMeta {
    id: "NIC-003",
    domain: Domain::Nic,
    title: "Interface receive/transmit drops and errors",
    description: "Per-interface counters from /proc/net/dev over the window. Errors and FIFO overruns are \
                  hardware/driver evidence; rx_drop also counts frames the stack discarded (e.g. unknown \
                  protocol), so it is reported as probable rather than confirmed.",
    criteria: &[
        "confirmed_issue: rx_errs, rx_fifo, tx_errs or tx_drop increased",
        "probable_issue: rx_drop increased by >= 50 and >= 0.01% of received packets",
        "healthy: no increase, or a trickle of rx_drop consistent with stack-discarded frames",
    ],
    sources: &["/proc/net/dev"],
    privileges: None,
    needs_window: true,
    references: &["https://www.kernel.org/doc/html/latest/networking/statistics.html"],
};

impl Rule for InterfaceDrops {
    fn meta(&self) -> &'static RuleMeta {
        &IFDROPS
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = IFDROPS.id;
        if !ctx.windowed() {
            return vec![needs_window(id, Scope::Host, "interface drop counters")];
        }
        let obs = ctx.observation;
        let mut out = Vec::new();
        for nic in &ctx.inventory.interfaces {
            if nic.name == "lo" || nic.operstate.as_deref() == Some("down") {
                continue;
            }
            let d = |f: &str| obs.delta(&format!("netdev.{}.{f}", nic.name));
            let Some(rx_packets) = d("rx_packets") else {
                continue;
            };
            let hard: Vec<(&str, u64)> = ["rx_errs", "rx_fifo", "tx_errs", "tx_drop"]
                .into_iter()
                .filter_map(|k| d(k).filter(|v| *v > 0).map(|v| (k, v)))
                .collect();
            let rx_drop = d("rx_drop").unwrap_or(0);
            let scope = Scope::Interface {
                name: nic.name.clone(),
            };
            let mut f = Finding::new(
                id,
                Outcome::Healthy,
                scope,
                format!("{}: no drops or errors", nic.name),
            )
            .evidence(
                "rx_packets",
                format!("+{}", fmt_int(rx_packets)),
                "/proc/net/dev",
            );
            for (k, v) in &hard {
                f = f.evidence(*k, format!("+{}", fmt_int(*v)), "/proc/net/dev");
            }
            if rx_drop > 0 {
                f = f.evidence("rx_drop", format!("+{}", fmt_int(rx_drop)), "/proc/net/dev");
            }
            if !hard.is_empty() {
                f.outcome = Outcome::ConfirmedIssue;
                f.title = format!("{}: interface errors/drops increasing", nic.name);
                f = f.detail("Errors and FIFO overruns indicate the NIC or driver could not keep up or saw corrupted frames. Check `ethtool -S` for the specific counter and the ring size (`ethtool -g`).");
            } else if rx_drop_significant(rx_drop, rx_packets) {
                f.outcome = Outcome::ProbableIssue;
                f.title = format!("{}: +{} rx_drop", nic.name, fmt_int(rx_drop));
                f = f.detail("rx_drop includes ring overruns but also frames dropped by the stack (unknown protocol, VLAN not configured). Compare with `ethtool -S` and softnet drops (NIC-001) before tuning.");
            } else if rx_drop > 0 {
                f.title = format!(
                    "{}: no errors; +{} rx_drop (negligible)",
                    nic.name,
                    fmt_int(rx_drop)
                );
                f = f.note("A trickle of rx_drop is normal: the stack counts frames for protocols it does not handle (LLDP, STP, unconfigured VLANs) there.");
            }
            if ctx.host.virtualization.kind == VirtKind::VirtualMachine {
                f = f.note("Physical-layer counters (CRC, FEC, link flaps) of the host NIC are not visible from this guest; check them on the hypervisor.");
            }
            out.push(f);
        }
        if out.is_empty() {
            out.push(Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                "No interface counters in the window",
            ));
        }
        out
    }
}

/// Below this many drops in a window, or below 0.01% of received packets,
/// rx_drop is indistinguishable from frames the stack discards by design.
const RX_DROP_MIN: u64 = 50;

fn rx_drop_significant(rx_drop: u64, rx_packets: u64) -> bool {
    rx_drop >= RX_DROP_MIN && (rx_drop as f64) * 10_000.0 >= rx_packets as f64
}

struct EmulatedNic;

static EMULATED: RuleMeta = RuleMeta {
    id: "NIC-004",
    domain: Domain::Nic,
    title: "Fully emulated NIC in a virtual machine",
    description: "Emulated NIC models (e1000, e1000e, rtl8139) make the hypervisor emulate hardware \
                  register by register, costing far more CPU per packet than paravirtual drivers \
                  (virtio_net, vmxnet3, ena, gve, hv_netvsc) and usually offering a single queue.",
    criteria: &[
        "structural_risk: an active interface uses an emulated driver inside a VM",
        "healthy: paravirtual drivers",
        "not_applicable: bare metal or no physical-backed interfaces",
    ],
    sources: &[
        "/sys/class/net/*/device/driver",
        "DMI / CPUID hypervisor detection",
    ],
    privileges: None,
    needs_window: false,
    references: &[
        "https://www.linux-kvm.org/page/Virtio",
        "VMware KB: choosing a network adapter (VMXNET3)",
    ],
};

const EMULATED_DRIVERS: [&str; 4] = ["e1000", "e1000e", "8139cp", "8139too"];

impl Rule for EmulatedNic {
    fn meta(&self) -> &'static RuleMeta {
        &EMULATED
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = EMULATED.id;
        if ctx.host.virtualization.kind != VirtKind::VirtualMachine {
            return vec![Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "Not a virtual machine guest",
            )];
        }
        let mut out = Vec::new();
        for nic in ctx
            .inventory
            .interfaces
            .iter()
            .filter(|i| !i.is_virtual && i.operstate.as_deref() != Some("down"))
        {
            let Some(drv) = nic.driver.as_deref() else {
                continue;
            };
            let scope = Scope::Interface {
                name: nic.name.clone(),
            };
            if EMULATED_DRIVERS.contains(&drv) {
                let paravirt = match ctx.host.virtualization.hypervisor.as_deref() {
                    Some("vmware") => "vmxnet3",
                    Some("microsoft") => "hv_netvsc (synthetic adapter)",
                    _ => "virtio-net",
                };
                out.push(
                    Finding::new(id, Outcome::StructuralRisk, scope, format!("{} uses the emulated {drv} driver", nic.name))
                        .detail("Every packet traps into the hypervisor's device emulation. Under load this shows as high softirq/steal time and caps packet rate well below a paravirtual NIC.")
                        .evidence("driver", drv, "/sys/class/net/<if>/device/driver")
                        .evidence("rx queues", nic.rx_queues.to_string(), "/sys/class/net/<if>/queues")
                        .remediation(Remediation {
                            summary: format!("Switch {} to a paravirtual adapter ({paravirt})", nic.name),
                            why: "Paravirtual NICs exchange packets with the hypervisor through shared rings instead of emulated registers.".into(),
                            side_effects: vec!["The interface name, MAC or PCI path may change; update network configuration (netplan, NetworkManager, firewall rules) accordingly.".into()],
                            restart: Some("the VM must be powered off to change the adapter type".into()),
                            actions: vec![Action::External { description: format!("Change the VM's network adapter model to {paravirt} in the hypervisor / cloud console.") }],
                            verify: vec![format!("readlink {}", shell_quote(&format!("/sys/class/net/{}/device/driver", nic.name)))],
                        }),
                );
            } else {
                out.push(
                    Finding::new(
                        id,
                        Outcome::Healthy,
                        scope,
                        format!("{} uses {drv}", nic.name),
                    )
                    .evidence(
                        "driver",
                        drv,
                        "/sys/class/net/<if>/device/driver",
                    ),
                );
            }
        }
        if out.is_empty() {
            out.push(Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "No device-backed interfaces found",
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rx_drop_noise_floor() {
        assert!(
            !super::rx_drop_significant(1, 122),
            "single drop on a quiet link is noise"
        );
        assert!(!super::rx_drop_significant(49, 49));
        assert!(super::rx_drop_significant(50, 50));
        assert!(super::rx_drop_significant(100, 1_000_000), "exactly 0.01%");
        assert!(!super::rx_drop_significant(99, 1_000_000));
        assert!(!super::rx_drop_significant(0, 0));
        assert!(super::rx_drop_significant(u64::MAX, u64::MAX));
    }

    use super::*;
    use crate::collectors::network::NetInterface;
    use crate::rules::testkit::Kit;

    #[test]
    fn softnet() {
        let mut k = Kit::new();
        assert_eq!(k.run(&Softnet)[0].outcome, Outcome::InsufficientData);
        k.window(
            1,
            &[
                ("softnet.cpu0.dropped", 0, 0),
                ("softnet.cpu0.time_squeeze", 0, 0),
                ("softnet.cpu0.processed", 0, 1000),
            ],
            &[],
        );
        assert_eq!(k.run(&Softnet)[0].outcome, Outcome::Healthy);
        k.window(
            1,
            &[
                ("softnet.cpu0.dropped", 0, 0),
                ("softnet.cpu1.dropped", 5, 9),
                ("softnet.cpu0.time_squeeze", 0, 0),
                ("softnet.cpu0.processed", 0, 1000),
            ],
            &[],
        );
        let f = k.run(&Softnet);
        assert_eq!(f[0].outcome, Outcome::ConfirmedIssue);
        assert!(f[0].title.contains("cpu1"));
        // squeeze: 10/s and 1% exactly -> risk; 9/s -> healthy
        k.window(
            1,
            &[
                ("softnet.cpu0.dropped", 0, 0),
                ("softnet.cpu0.time_squeeze", 0, 10),
                ("softnet.cpu0.processed", 0, 1000),
            ],
            &[],
        );
        assert_eq!(k.run(&Softnet)[0].outcome, Outcome::StructuralRisk);
        k.window(
            1,
            &[
                ("softnet.cpu0.dropped", 0, 0),
                ("softnet.cpu0.time_squeeze", 0, 9),
                ("softnet.cpu0.processed", 0, 900),
            ],
            &[],
        );
        assert_eq!(k.run(&Softnet)[0].outcome, Outcome::Healthy);
    }

    #[test]
    fn irq_skew() {
        let mut k = Kit::new();
        k.host.cpu.online = 4;
        k.window(
            1,
            &[
                ("softirq.NET_RX.cpu0", 0, 9000),
                ("softirq.NET_RX.cpu1", 0, 100),
                ("softirq.NET_RX.cpu2", 0, 100),
                ("softirq.NET_RX.cpu3", 0, 100),
            ],
            &[],
        );
        assert_eq!(k.run(&IrqSkew)[0].outcome, Outcome::StructuralRisk);
        k.host.cpu.online = 2;
        k.window(
            1,
            &[
                ("softirq.NET_RX.cpu0", 0, 9000),
                ("softirq.NET_RX.cpu1", 0, 100),
            ],
            &[],
        );
        assert_eq!(k.run(&IrqSkew)[0].outcome, Outcome::Healthy);
    }

    fn nic(name: &str, driver: &str) -> NetInterface {
        NetInterface {
            name: name.into(),
            driver: Some(driver.into()),
            operstate: Some("up".into()),
            rx_queues: 1,
            tx_queues: 1,
            ..Default::default()
        }
    }

    #[test]
    fn interface_drops() {
        let mut k = Kit::new();
        k.inv.interfaces = vec![nic("eth0", "virtio_net")];
        k.window(
            1,
            &[
                ("netdev.eth0.rx_packets", 0, 10),
                ("netdev.eth0.rx_drop", 0, 2),
            ],
            &[],
        );
        let f = k.run(&InterfaceDrops);
        assert_eq!(
            f[0].outcome,
            Outcome::Healthy,
            "2 drops are below the noise floor"
        );
        assert!(f[0].title.contains("negligible"));
        k.window(
            1,
            &[
                ("netdev.eth0.rx_packets", 0, 100_000),
                ("netdev.eth0.rx_drop", 0, 500),
            ],
            &[],
        );
        assert_eq!(k.run(&InterfaceDrops)[0].outcome, Outcome::ProbableIssue);
        k.window(
            1,
            &[
                ("netdev.eth0.rx_packets", 0, 10),
                ("netdev.eth0.rx_errs", 0, 2),
            ],
            &[],
        );
        assert_eq!(k.run(&InterfaceDrops)[0].outcome, Outcome::ConfirmedIssue);
    }

    #[test]
    fn emulated_nic() {
        let mut k = Kit::new();
        assert_eq!(k.run(&EmulatedNic)[0].outcome, Outcome::NotApplicable);
        k.host.virtualization.kind = VirtKind::VirtualMachine;
        k.host.virtualization.hypervisor = Some("vmware".into());
        k.inv.interfaces = vec![nic("ens192", "e1000"), nic("ens224", "vmxnet3")];
        let f = k.run(&EmulatedNic);
        assert_eq!(
            (f[0].outcome, f[1].outcome),
            (Outcome::StructuralRisk, Outcome::Healthy)
        );
        assert!(
            f[0].remediation
                .as_ref()
                .unwrap()
                .summary
                .contains("vmxnet3")
        );
    }
}

//! Zero-fork collectors. Two kinds of reads:
//!
//! * [`Inventory`]: structural facts gathered once per review (listeners,
//!   processes, limits, unit lineage, sysctls, devices, containers).
//! * [`sample`]: the cheap, repeated counter/gauge reads used to compute
//!   deltas over an observation window. Sampling never spawns processes.

pub mod block;
pub mod cgroups;
pub mod containers;
pub mod cpu;
pub mod logs;
pub mod memory;
pub mod netlink_diag;
pub mod network;
pub mod processes;
pub mod psi;
pub mod systemd;

use std::collections::{BTreeMap, BTreeSet};

use crate::model::Sample;
use crate::sysroot::{ReadError, Sysroot};

/// Structural facts about the host's configuration and running workloads.
#[derive(Debug, Clone)]
pub struct Inventory {
    pub sysctls: BTreeMap<String, Result<String, ReadError>>,
    pub listeners: Result<Vec<netlink_diag::Listener>, ReadError>,
    pub connections: Result<netlink_diag::ConnectionSummary, ReadError>,
    pub processes: Result<processes::ProcessTable, ReadError>,
    pub cgroups: Result<(Vec<cgroups::CgroupInfo>, bool), ReadError>,
    pub units: BTreeMap<String, systemd::UnitLineage>,
    pub manager: systemd::ManagerDefaults,
    pub pam_nofile: Vec<systemd::PamLimit>,
    pub containers: containers::ContainerEngine,
    pub interfaces: Vec<network::NetInterface>,
    /// IRQ number -> interface name, for NIC queue interrupts.
    pub nic_irqs: BTreeMap<String, String>,
    pub conntrack: network::ConntrackInfo,
    pub devices: Vec<block::BlockDevice>,
    pub mounts: Result<Vec<block::Mount>, ReadError>,
    pub thp: memory::ThpSettings,
    pub cpufreq: Option<cpu::CpuFreqInfo>,
    /// Current kernel clocksource (`tsc`, `kvm-clock`, `hpet`, ...).
    pub clocksource: Option<String>,
    /// Log files, rotation mechanisms and journal settings (RFC 0003).
    pub logs: logs::LogInventory,
}

impl Inventory {
    pub fn sysctl(&self, name: &str) -> Option<&str> {
        self.sysctls
            .get(name)
            .and_then(|r| r.as_ref().ok())
            .map(String::as_str)
    }

    pub fn sysctl_u64(&self, name: &str) -> Option<u64> {
        self.sysctl(name).and_then(|v| v.parse().ok())
    }

    /// `net.ipv4.ip_local_port_range` as `(low, high)`.
    pub fn ephemeral_range(&self) -> Option<(u16, u16)> {
        parse_port_range(self.sysctl("net.ipv4.ip_local_port_range")?)
    }

    pub fn process_table(&self) -> Option<&processes::ProcessTable> {
        self.processes.as_ref().ok()
    }

    pub fn cgroup_list(&self) -> &[cgroups::CgroupInfo] {
        self.cgroups
            .as_ref()
            .map(|(v, _)| v.as_slice())
            .unwrap_or(&[])
    }

    /// Owning processes of a listener socket, if attributable.
    pub fn listener_owners(&self, inode: u64) -> Vec<&processes::ProcessInfo> {
        let Some(t) = self.process_table() else {
            return Vec::new();
        };
        t.inode_owners
            .get(&inode)
            .map(|pids| pids.iter().filter_map(|p| t.get(*p)).collect())
            .unwrap_or_default()
    }

    /// Everything the per-sample reader needs to know.
    pub fn sample_plan(&self) -> SamplePlan {
        SamplePlan {
            cgroups: self.cgroup_list().to_vec(),
            logs: self
                .logs
                .tracked
                .iter()
                .map(|l| l.stat_path.clone())
                .collect(),
            filesystems: self.logs.filesystems.clone(),
            nic_irqs: self.nic_irqs.keys().cloned().collect(),
            disks: self.devices.iter().map(|d| d.name.clone()).collect(),
        }
    }
}

pub fn parse_port_range(v: &str) -> Option<(u16, u16)> {
    let mut it = v.split_whitespace().map(|t| t.parse::<u16>().ok());
    let (lo, hi) = (it.next()??, it.next()??);
    (lo <= hi).then_some((lo, hi))
}

/// What to read on every sample beyond host-wide counters.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SamplePlan {
    pub cgroups: Vec<cgroups::CgroupInfo>,
    /// Paths whose size and inode are sampled.
    pub logs: Vec<String>,
    /// Mount points whose free space is sampled.
    pub filesystems: Vec<String>,
    pub nic_irqs: Vec<String>,
    pub disks: Vec<String>,
}

/// Options narrowing inventory collection.
#[derive(Debug, Clone)]
pub struct InventoryOptions {
    /// Upper bound on `/proc/<pid>/fd` entries visited across all processes.
    pub fd_budget: u64,
    /// Extra cgroup paths to track even without limits.
    pub extra_cgroups: Vec<String>,
}

impl Default for InventoryOptions {
    fn default() -> Self {
        InventoryOptions {
            fd_budget: processes::DEFAULT_FD_BUDGET,
            extra_cgroups: Vec::new(),
        }
    }
}

pub fn inventory(root: &Sysroot, opts: &InventoryOptions) -> Inventory {
    let sysctls: BTreeMap<String, Result<String, ReadError>> = network::SYSCTLS
        .iter()
        .map(|k| (k.to_string(), network::sysctl(root, k)))
        .collect();
    let listeners = netlink_diag::listeners(root);
    let listener_inodes: BTreeSet<u64> = listeners
        .as_ref()
        .map(|l| l.iter().map(|x| x.inode).filter(|i| *i != 0).collect())
        .unwrap_or_default();
    let processes = processes::scan(root, &listener_inodes, opts.fd_budget);

    // Units worth resolving: those owning listeners or carrying limits.
    let mut unit_names: BTreeSet<String> = BTreeSet::new();
    if let Ok(t) = &processes {
        for owners in t.inode_owners.values() {
            for pid in owners {
                if let Some(u) = t.get(*pid).and_then(|p| p.unit.clone()) {
                    unit_names.insert(u);
                }
            }
        }
    }
    let cgroups = cgroups::discover(root, &opts.extra_cgroups);
    if let Ok((cgs, _)) = &cgroups {
        unit_names.extend(
            cgs.iter()
                .filter_map(|c| c.unit.clone())
                .filter(|u| u.ends_with(".service")),
        );
    }
    let units = unit_names
        .into_iter()
        .filter(|u| u.ends_with(".service"))
        .take(256)
        .map(|u| (u.clone(), systemd::unit_lineage(root, &u)))
        .collect();

    let interfaces = network::interfaces(root);
    let irq_lines = root
        .read("/proc/interrupts")
        .map(|t| cpu::parse_interrupts(&t))
        .unwrap_or_default();
    let nic_irqs = network::nic_irqs(&irq_lines, &interfaces);
    let ephemeral = sysctls
        .get("net.ipv4.ip_local_port_range")
        .and_then(|r: &Result<String, ReadError>| r.as_ref().ok())
        .and_then(|v| parse_port_range(v));
    let connections = netlink_diag::connections(root, ephemeral);

    let containers = containers::inspect(root);
    let mounts = block::mounts(root);
    let logs = logs::inventory(root, &mounts, &processes, &containers);
    Inventory {
        sysctls,
        listeners,
        connections,
        processes,
        cgroups,
        units,
        manager: systemd::manager_defaults(root),
        pam_nofile: systemd::pam_nofile_limits(root),
        containers,
        interfaces,
        nic_irqs,
        conntrack: network::conntrack(root),
        devices: block::devices(root),
        mounts,
        logs,
        thp: memory::thp(root),
        cpufreq: cpu::cpufreq(root),
        clocksource: root
            .read_trimmed("/sys/devices/system/clocksource/clocksource0/current_clocksource")
            .ok(),
    }
}

/// Reads one sample. Never forks; unreadable sources are recorded in
/// `Sample::unavailable` rather than treated as zero.
pub fn sample(root: &Sysroot, plan: &SamplePlan, seq: u64) -> Sample {
    let mut s = Sample {
        seq,
        mono_ns: root.mono_ns(),
        wall_unix_ms: root.wall_unix_ms(),
        boot_id: root.read_trimmed("/proc/sys/kernel/random/boot_id").ok(),
        ..Default::default()
    };
    cpu::sample_stat(root, &mut s);
    cpu::sample_softirqs(root, &mut s);
    cpu::sample_interrupts(root, &plan.nic_irqs, &mut s);
    memory::sample(root, &mut s);
    psi::sample(root, &mut s);
    network::sample(root, &mut s);
    block::sample(root, &plan.disks, &mut s);
    cgroups::sample(root, &plan.cgroups, &mut s);
    logs::sample(root, &plan.logs, &plan.filesystems, &mut s);
    // fs.file-nr is a gauge triple: allocated, unused, max.
    if let Ok(v) = network::sysctl(root, "fs.file-nr") {
        if let Some(a) = v
            .split_whitespace()
            .next()
            .and_then(|t| t.parse::<f64>().ok())
        {
            s.gauges.insert("fs.file_allocated".into(), a);
        }
    }
    // Listener queue depth is a gauge worth tracking per sample.
    if let Ok(ls) = netlink_diag::listeners(root) {
        for l in ls {
            let key = format!("listen.{}:{}", l.addr, l.port);
            let entry = s.gauges.entry(format!("{key}.queue")).or_insert(0.0);
            *entry = entry.max(l.ack_backlog as f64);
        }
    }
    s
}

//! CPU counters: `/proc/stat`, `/proc/loadavg`, `/proc/softirqs`,
//! `/proc/interrupts`, and cpufreq policy inventory.

use std::collections::BTreeMap;

use crate::model::Sample;
use crate::sysroot::Sysroot;

/// Field order of the `cpu` lines in `/proc/stat` that headroom records.
pub const STAT_FIELDS: [&str; 8] = [
    "user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal",
];

/// Parsed `/proc/stat` CPU line: label (`all` or the CPU index) and up to
/// eight tick counters.
#[derive(Debug, Clone, PartialEq)]
pub struct CpuLine {
    pub label: String,
    pub ticks: [u64; 8],
}

impl CpuLine {
    /// Sum of all recorded fields (guest time is already included in user/nice).
    pub fn total(&self) -> u64 {
        self.ticks.iter().fold(0u64, |a, b| a.saturating_add(*b))
    }
}

pub fn parse_stat(text: &str) -> (Vec<CpuLine>, BTreeMap<String, u64>) {
    let mut cpus = Vec::new();
    let mut other = BTreeMap::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(name) = it.next() else { continue };
        if let Some(idx) = name.strip_prefix("cpu") {
            let label = if idx.is_empty() {
                "all".to_string()
            } else if idx.bytes().all(|b| b.is_ascii_digit()) {
                idx.to_string()
            } else {
                continue;
            };
            let mut ticks = [0u64; 8];
            let mut ok = true;
            for slot in ticks.iter_mut() {
                match it.next() {
                    Some(t) => match t.parse() {
                        Ok(v) => *slot = v,
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    },
                    // Very old kernels lack trailing fields; they stay zero.
                    None => break,
                }
            }
            if ok {
                cpus.push(CpuLine { label, ticks });
            }
        } else if matches!(
            name,
            "ctxt" | "processes" | "procs_running" | "procs_blocked"
        ) {
            if let Some(v) = it.next().and_then(|t| t.parse().ok()) {
                other.insert(name.to_string(), v);
            }
        }
    }
    (cpus, other)
}

pub fn sample_stat(root: &Sysroot, s: &mut Sample) {
    match root.read("/proc/stat") {
        Ok(text) => {
            let (cpus, other) = parse_stat(&text);
            for c in &cpus {
                for (i, f) in STAT_FIELDS.iter().enumerate() {
                    // Per-CPU lines keep only what per-CPU analysis uses.
                    if c.label == "all" || matches!(*f, "idle" | "iowait" | "softirq" | "steal") {
                        s.counters
                            .insert(format!("cpu.{}.{f}", c.label), c.ticks[i]);
                    }
                }
                s.counters
                    .insert(format!("cpu.{}.total", c.label), c.total());
            }
            if let Some(v) = other.get("ctxt") {
                s.counters.insert("stat.ctxt".into(), *v);
            }
            if let Some(v) = other.get("processes") {
                s.counters.insert("stat.forks".into(), *v);
            }
            for g in ["procs_running", "procs_blocked"] {
                if let Some(v) = other.get(g) {
                    s.gauges.insert(format!("stat.{g}"), *v as f64);
                }
            }
        }
        Err(e) => {
            s.unavailable.insert("/proc/stat".into(), e);
        }
    }
    match root.read("/proc/loadavg") {
        Ok(text) => {
            let mut it = text.split_whitespace();
            for k in ["load.1", "load.5", "load.15"] {
                if let Some(v) = it.next().and_then(|t| t.parse::<f64>().ok()) {
                    s.gauges.insert(k.into(), v);
                }
            }
        }
        Err(e) => {
            s.unavailable.insert("/proc/loadavg".into(), e);
        }
    }
}

/// Parses one row of `/proc/softirqs` (e.g. `NET_RX`) into per-CPU counts.
pub fn parse_softirq_row(text: &str, row: &str) -> Option<Vec<u64>> {
    text.lines().find_map(|l| {
        let (name, rest) = l.split_once(':')?;
        (name.trim() == row).then(|| {
            rest.split_whitespace()
                .map_while(|t| t.parse::<u64>().ok())
                .collect()
        })
    })
}

pub fn sample_softirqs(root: &Sysroot, s: &mut Sample) {
    match root.read("/proc/softirqs") {
        Ok(text) => {
            if let Some(row) = parse_softirq_row(&text, "NET_RX") {
                for (cpu, v) in row.iter().enumerate() {
                    s.counters.insert(format!("softirq.NET_RX.cpu{cpu}"), *v);
                }
            }
        }
        Err(e) => {
            s.unavailable.insert("/proc/softirqs".into(), e);
        }
    }
}

/// One `/proc/interrupts` line.
#[derive(Debug, Clone, PartialEq)]
pub struct IrqLine {
    pub irq: String,
    pub per_cpu: Vec<u64>,
    pub description: String,
}

pub fn parse_interrupts(text: &str) -> Vec<IrqLine> {
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let ncpu = header
        .split_whitespace()
        .filter(|t| t.starts_with("CPU"))
        .count();
    let mut out = Vec::new();
    for line in lines {
        let Some((irq, rest)) = line.split_once(':') else {
            continue;
        };
        let irq = irq.trim();
        if !irq.bytes().all(|b| b.is_ascii_digit()) || irq.is_empty() {
            continue; // NMI, LOC, ... are per-CPU system interrupts.
        }
        let mut toks = rest.split_whitespace();
        let mut per_cpu = Vec::with_capacity(ncpu);
        for _ in 0..ncpu {
            match toks.next().and_then(|t| t.parse::<u64>().ok()) {
                Some(v) => per_cpu.push(v),
                None => break,
            }
        }
        if per_cpu.len() != ncpu {
            continue;
        }
        let description = toks.collect::<Vec<_>>().join(" ");
        out.push(IrqLine {
            irq: irq.to_string(),
            per_cpu,
            description,
        });
    }
    out
}

/// Records per-CPU counts for the given IRQ numbers.
pub fn sample_interrupts(root: &Sysroot, irqs: &[String], s: &mut Sample) {
    if irqs.is_empty() {
        return;
    }
    match root.read("/proc/interrupts") {
        Ok(text) => {
            for l in parse_interrupts(&text) {
                if irqs.contains(&l.irq) {
                    for (cpu, v) in l.per_cpu.iter().enumerate() {
                        s.counters.insert(format!("irq.{}.cpu{cpu}", l.irq), *v);
                    }
                }
            }
        }
        Err(e) => {
            s.unavailable.insert("/proc/interrupts".into(), e);
        }
    }
}

/// Frequency scaling configuration, summarised across cpufreq policies.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CpuFreqInfo {
    /// Governor -> number of policies using it.
    pub governors: BTreeMap<String, u32>,
    pub drivers: BTreeMap<String, u32>,
    /// Energy-performance preference (intel_pstate/amd-pstate) -> count.
    pub epp: BTreeMap<String, u32>,
}

pub fn cpufreq(root: &Sysroot) -> Option<CpuFreqInfo> {
    let base = "/sys/devices/system/cpu/cpufreq";
    let policies = root.read_dir_names(base, 16_384).ok()?;
    let mut info = CpuFreqInfo::default();
    for p in policies.iter().filter(|p| p.starts_with("policy")) {
        if let Ok(g) = root.read_trimmed(&format!("{base}/{p}/scaling_governor")) {
            *info.governors.entry(g).or_default() += 1;
        }
        if let Ok(d) = root.read_trimmed(&format!("{base}/{p}/scaling_driver")) {
            *info.drivers.entry(d).or_default() += 1;
        }
        if let Ok(e) = root.read_trimmed(&format!("{base}/{p}/energy_performance_preference")) {
            *info.epp.entry(e).or_default() += 1;
        }
    }
    (!info.governors.is_empty()).then_some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_parsing() {
        let t = "cpu  10 0 5 100 1 0 2 3 0 0\ncpu0 5 0 2 50 1 0 1 2 0 0\ncpu1 5 0 3 50\nintr 1 2\nctxt 99\nprocesses 7\nprocs_running 2\n";
        let (cpus, other) = parse_stat(t);
        assert_eq!(cpus.len(), 3);
        assert_eq!(cpus[0].label, "all");
        assert_eq!(cpus[0].ticks[7], 3);
        assert_eq!(cpus[0].total(), 121);
        // Short legacy line: trailing fields zero.
        assert_eq!(cpus[2].ticks, [5, 0, 3, 50, 0, 0, 0, 0]);
        assert_eq!(other["ctxt"], 99);
    }

    #[test]
    fn stat_rejects_garbage_line() {
        let (cpus, _) = parse_stat("cpu0 1 x 3\ncpufreq 1 2\n");
        assert!(cpus.is_empty());
    }

    #[test]
    fn interrupts_parsing() {
        let t = "           CPU0       CPU1\n  0:         44          0   IO-APIC   2-edge      timer\n 24:     100   900   PCI-MSI 49153-edge      virtio0-input.0\nNMI:          0          0   Non-maskable interrupts\n 25:   5\n";
        let l = parse_interrupts(t);
        assert_eq!(l.len(), 2);
        assert_eq!(l[1].irq, "24");
        assert_eq!(l[1].per_cpu, vec![100, 900]);
        assert!(l[1].description.ends_with("virtio0-input.0"));
    }

    #[test]
    fn softirq_row() {
        let t = "                    CPU0       CPU1\n          HI:          0          1\n      NET_RX:        10         20\n";
        assert_eq!(parse_softirq_row(t, "NET_RX"), Some(vec![10, 20]));
        assert_eq!(parse_softirq_row(t, "BLOCK"), None);
    }
}

//! Network counters and inventory: `/proc/net/{snmp,netstat,softnet_stat,
//! sockstat,dev}`, conntrack, interface attributes and sysctls.

use std::collections::BTreeMap;

use crate::model::Sample;
use crate::sysroot::{ReadError, Sysroot};

/// SNMP fields that are instantaneous values rather than counters.
const SNMP_GAUGES: [&str; 7] = [
    "Tcp.RtoAlgorithm",
    "Tcp.RtoMin",
    "Tcp.RtoMax",
    "Tcp.MaxConn",
    "Tcp.CurrEstab",
    "Ip.Forwarding",
    "Ip.DefaultTTL",
];

/// Parses the header/value line pairs of `/proc/net/snmp` and
/// `/proc/net/netstat` into `(Group.Field, raw value)`.
pub fn parse_snmp_pairs(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i + 1 < lines.len() {
        let (Some((g1, h)), Some((g2, v))) =
            (lines[i].split_once(':'), lines[i + 1].split_once(':'))
        else {
            i += 1;
            continue;
        };
        if g1 != g2 {
            i += 1;
            continue;
        }
        let names: Vec<&str> = h.split_whitespace().collect();
        let values: Vec<&str> = v.split_whitespace().collect();
        if names.len() == values.len() && names.iter().all(|n| n.parse::<i64>().is_err()) {
            for (n, val) in names.iter().zip(values) {
                out.push((format!("{g1}.{n}"), val.to_string()));
            }
        }
        i += 2;
    }
    out
}

fn sample_snmp_file(root: &Sysroot, path: &str, prefix: &str, s: &mut Sample) {
    match root.read(path) {
        Ok(text) => {
            for (k, v) in parse_snmp_pairs(&text) {
                if SNMP_GAUGES.contains(&k.as_str()) {
                    if let Ok(g) = v.parse::<i64>() {
                        s.gauges.insert(format!("{prefix}.{k}"), g as f64);
                    }
                } else if let Ok(c) = v.parse::<u64>() {
                    s.counters.insert(format!("{prefix}.{k}"), c);
                }
            }
        }
        Err(e) => {
            s.unavailable.insert(path.into(), e);
        }
    }
}

/// Per-CPU `/proc/net/softnet_stat` row.
#[derive(Debug, Clone, PartialEq)]
pub struct SoftnetRow {
    pub cpu: u32,
    pub processed: u64,
    pub dropped: u64,
    pub time_squeeze: u64,
}

/// Rows are hexadecimal. Kernels >= 5.10 append the CPU id as the 13th
/// column; older kernels omit offline CPUs, so row order is only a fallback.
pub fn parse_softnet(text: &str) -> Vec<SoftnetRow> {
    let mut out = Vec::new();
    for (row, line) in text.lines().enumerate() {
        let cols: Vec<u64> = match line
            .split_whitespace()
            .map(|t| u64::from_str_radix(t, 16))
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(c) => c,
            Err(_) => continue,
        };
        if cols.len() < 3 {
            continue;
        }
        let cpu = if cols.len() >= 13 {
            cols[12] as u32
        } else {
            row as u32
        };
        out.push(SoftnetRow {
            cpu,
            processed: cols[0],
            dropped: cols[1],
            time_squeeze: cols[2],
        });
    }
    out
}

/// Parses `/proc/net/sockstat` lines like `TCP: inuse 5 orphan 0 tw 3 alloc 7 mem 1`.
pub fn parse_sockstat(text: &str) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some((proto, rest)) = line.split_once(':') else {
            continue;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        for pair in toks.chunks(2) {
            if let [k, v] = pair {
                if let Ok(v) = v.parse() {
                    out.insert(format!("{}.{k}", proto.trim()), v);
                }
            }
        }
    }
    out
}

/// One `/proc/net/dev` interface row.
#[derive(Debug, Clone, PartialEq)]
pub struct NetDevRow {
    pub iface: String,
    pub values: [u64; 16],
}

pub const NETDEV_FIELDS: [&str; 16] = [
    "rx_bytes",
    "rx_packets",
    "rx_errs",
    "rx_drop",
    "rx_fifo",
    "rx_frame",
    "rx_compressed",
    "rx_multicast",
    "tx_bytes",
    "tx_packets",
    "tx_errs",
    "tx_drop",
    "tx_fifo",
    "tx_colls",
    "tx_carrier",
    "tx_compressed",
];

pub fn parse_netdev(text: &str) -> Vec<NetDevRow> {
    let mut out = Vec::new();
    for line in text.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let vals: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|t| t.parse().ok())
            .collect();
        if vals.len() < 16 {
            continue;
        }
        let mut values = [0u64; 16];
        values.copy_from_slice(&vals[..16]);
        out.push(NetDevRow {
            iface: name.trim().to_string(),
            values,
        });
    }
    out
}

/// Sums the per-CPU hexadecimal rows of `/proc/net/stat/nf_conntrack`.
pub fn parse_conntrack_stat(text: &str) -> BTreeMap<String, u64> {
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return BTreeMap::new();
    };
    let names: Vec<&str> = header.split_whitespace().collect();
    let mut sums: BTreeMap<String, u64> = BTreeMap::new();
    for line in lines {
        let vals: Vec<&str> = line.split_whitespace().collect();
        if vals.len() != names.len() {
            continue;
        }
        for (n, v) in names.iter().zip(vals) {
            if *n == "entries" {
                continue; // a gauge, duplicated per CPU
            }
            if let Ok(v) = u64::from_str_radix(v, 16) {
                let e = sums.entry(n.to_string()).or_default();
                *e = e.saturating_add(v);
            }
        }
    }
    sums
}

pub fn sample(root: &Sysroot, s: &mut Sample) {
    sample_snmp_file(root, "/proc/net/snmp", "snmp", s);
    sample_snmp_file(root, "/proc/net/netstat", "netstat", s);

    match root.read("/proc/net/softnet_stat") {
        Ok(text) => {
            for r in parse_softnet(&text) {
                s.counters
                    .insert(format!("softnet.cpu{}.processed", r.cpu), r.processed);
                s.counters
                    .insert(format!("softnet.cpu{}.dropped", r.cpu), r.dropped);
                s.counters
                    .insert(format!("softnet.cpu{}.time_squeeze", r.cpu), r.time_squeeze);
            }
        }
        Err(e) => {
            s.unavailable.insert("/proc/net/softnet_stat".into(), e);
        }
    }

    match root.read("/proc/net/sockstat") {
        Ok(text) => {
            for (k, v) in parse_sockstat(&text) {
                s.gauges.insert(format!("sockstat.{k}"), v as f64);
            }
        }
        Err(e) => {
            s.unavailable.insert("/proc/net/sockstat".into(), e);
        }
    }

    match root.read("/proc/net/dev") {
        Ok(text) => {
            for row in parse_netdev(&text) {
                if row.iface == "lo" {
                    continue;
                }
                for (i, f) in NETDEV_FIELDS.iter().enumerate() {
                    if matches!(
                        *f,
                        "rx_compressed"
                            | "tx_compressed"
                            | "rx_multicast"
                            | "tx_colls"
                            | "tx_carrier"
                    ) {
                        continue;
                    }
                    s.counters
                        .insert(format!("netdev.{}.{f}", row.iface), row.values[i]);
                }
            }
        }
        Err(e) => {
            s.unavailable.insert("/proc/net/dev".into(), e);
        }
    }

    match root.read_u64("/proc/sys/net/netfilter/nf_conntrack_count") {
        Ok(v) => {
            s.gauges.insert("conntrack.count".into(), v as f64);
            match root.read("/proc/net/stat/nf_conntrack") {
                Ok(text) => {
                    for (k, v) in parse_conntrack_stat(&text) {
                        s.counters.insert(format!("conntrack.stat.{k}"), v);
                    }
                }
                Err(e) => {
                    s.unavailable
                        .insert("/proc/net/stat/nf_conntrack".into(), e);
                }
            }
        }
        Err(e) => {
            s.unavailable
                .insert("/proc/sys/net/netfilter/nf_conntrack_count".into(), e);
        }
    }
}

/// Reads a sysctl by its dotted name.
pub fn sysctl(root: &Sysroot, name: &str) -> Result<String, ReadError> {
    root.read_trimmed(&format!("/proc/sys/{}", name.replace('.', "/")))
        .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Sysctls that rules correlate against.
pub const SYSCTLS: [&str; 27] = [
    "net.core.somaxconn",
    "net.ipv4.tcp_max_syn_backlog",
    "net.ipv4.tcp_syncookies",
    "net.core.netdev_max_backlog",
    "net.core.netdev_budget",
    "net.core.netdev_budget_usecs",
    "net.core.rps_sock_flow_entries",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.tcp_tw_reuse",
    "net.ipv4.tcp_fin_timeout",
    "net.netfilter.nf_conntrack_max",
    "net.netfilter.nf_conntrack_buckets",
    "net.netfilter.nf_conntrack_tcp_timeout_established",
    "fs.file-max",
    "fs.nr_open",
    "fs.file-nr",
    "vm.swappiness",
    "vm.overcommit_memory",
    "vm.overcommit_ratio",
    "vm.max_map_count",
    "vm.dirty_ratio",
    "vm.dirty_background_ratio",
    "vm.min_free_kbytes",
    "kernel.pid_max",
    "kernel.threads-max",
    "net.core.rmem_max",
    "net.core.wmem_max",
];

/// A network interface's relevant attributes.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NetInterface {
    pub name: String,
    /// Kernel driver bound to the device (`virtio_net`, `e1000`, `mlx5_core`).
    pub driver: Option<String>,
    /// Bus device name (`virtio0`, `0000:00:03.0`), used to match IRQ names.
    pub device: Option<String>,
    pub operstate: Option<String>,
    pub mtu: Option<u64>,
    /// Mb/s; absent for virtual links or when the driver does not report it.
    pub speed_mbps: Option<u64>,
    pub rx_queues: u32,
    pub tx_queues: u32,
    /// No backing device: veth, bridge, bond, tun, ...
    pub is_virtual: bool,
}

pub fn interfaces(root: &Sysroot) -> Vec<NetInterface> {
    let Ok(names) = root.read_dir_names("/sys/class/net", 65_536) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for name in names {
        if name == "lo" || name.contains('/') {
            continue;
        }
        let base = format!("/sys/class/net/{name}");
        let device_link = root.read_link(&format!("{base}/device")).ok();
        let mut nic = NetInterface {
            name: name.clone(),
            driver: root
                .read_link(&format!("{base}/device/driver"))
                .ok()
                .and_then(|t| t.rsplit('/').next().map(str::to_string)),
            device: device_link
                .as_ref()
                .and_then(|t| t.rsplit('/').next().map(str::to_string)),
            operstate: root.read_trimmed(&format!("{base}/operstate")).ok(),
            mtu: root.read_u64(&format!("{base}/mtu")).ok(),
            speed_mbps: root
                .read_trimmed(&format!("{base}/speed"))
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
                .filter(|v| *v > 0)
                .map(|v| v as u64),
            is_virtual: device_link.is_none(),
            ..Default::default()
        };
        if let Ok(q) = root.read_dir_names(&format!("{base}/queues"), 4096) {
            nic.rx_queues = q.iter().filter(|n| n.starts_with("rx-")).count() as u32;
            nic.tx_queues = q.iter().filter(|n| n.starts_with("tx-")).count() as u32;
        }
        out.push(nic);
    }
    out
}

/// IRQ numbers whose description names one of the physical interfaces or
/// their bus devices, mapped to the interface name.
pub fn nic_irqs(
    irq_lines: &[super::cpu::IrqLine],
    nics: &[NetInterface],
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for l in irq_lines {
        for n in nics.iter().filter(|n| !n.is_virtual) {
            let by_name = l
                .description
                .split_whitespace()
                .any(|t| t == n.name || t.starts_with(&format!("{}-", n.name)));
            let by_dev = n.device.as_ref().is_some_and(|d| {
                l.description
                    .split_whitespace()
                    .any(|t| t.starts_with(&format!("{d}-")) || t.contains(&format!("@pci:{d}")))
            });
            if by_name || by_dev {
                out.insert(l.irq.clone(), n.name.clone());
                break;
            }
        }
    }
    out
}

/// Conntrack sizing, read once per review.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ConntrackInfo {
    pub loaded: bool,
    pub max: Option<u64>,
    pub buckets: Option<u64>,
    /// Kernel slab object size for `nf_conntrack` when `/proc/slabinfo` is readable.
    pub slab_object_size: Option<u64>,
    pub slabinfo_error: Option<ReadError>,
}

pub fn conntrack(root: &Sysroot) -> ConntrackInfo {
    let loaded = root.exists("/proc/sys/net/netfilter/nf_conntrack_count");
    let mut info = ConntrackInfo {
        loaded,
        max: root
            .read_u64("/proc/sys/net/netfilter/nf_conntrack_max")
            .ok(),
        buckets: root
            .read_u64("/proc/sys/net/netfilter/nf_conntrack_buckets")
            .ok(),
        ..Default::default()
    };
    if loaded {
        match root.read("/proc/slabinfo") {
            Ok(text) => {
                info.slab_object_size = text.lines().find_map(|l| {
                    let mut it = l.split_whitespace();
                    (it.next()? == "nf_conntrack").then(|| it.nth(2)?.parse().ok())?
                });
            }
            Err(e) => info.slabinfo_error = Some(e),
        }
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snmp_pairs() {
        let t = "Tcp: RtoAlgorithm MaxConn ActiveOpens\nTcp: 1 -1 42\nUdp: InDatagrams\nUdp: 5\n";
        let p = parse_snmp_pairs(t);
        assert_eq!(p[1], ("Tcp.MaxConn".to_string(), "-1".to_string()));
        assert_eq!(p[3], ("Udp.InDatagrams".to_string(), "5".to_string()));
    }

    #[test]
    fn snmp_mismatched_columns_are_skipped() {
        let t = "TcpExt: A B\nTcpExt: 1\nIpExt: X\nIpExt: 9\n";
        assert_eq!(
            parse_snmp_pairs(t),
            vec![("IpExt.X".to_string(), "9".to_string())]
        );
    }

    #[test]
    fn softnet_with_cpu_column_and_legacy() {
        let modern = "0000aaaa 00000002 00000003 0 0 0 0 0 0 0 0 0 00000005\n";
        let r = parse_softnet(modern);
        assert_eq!(r[0].cpu, 5);
        assert_eq!(r[0].processed, 0xaaaa);
        assert_eq!(r[0].dropped, 2);
        let legacy = "00000001 00000000 00000000\n00000002 00000001 00000000\n";
        let r = parse_softnet(legacy);
        assert_eq!(r[1].cpu, 1);
        assert_eq!(r[1].dropped, 1);
        assert!(parse_softnet("zz 1 2\n").is_empty());
    }

    #[test]
    fn sockstat() {
        let m = parse_sockstat("sockets: used 300\nTCP: inuse 5 orphan 0 tw 3 alloc 7 mem 1\n");
        assert_eq!(m["TCP.tw"], 3);
        assert_eq!(m["sockets.used"], 300);
    }

    #[test]
    fn conntrack_stat_sums_cpus_and_skips_entries() {
        let t = "entries  searched found new invalid ignore delete delete_list insert insert_failed drop\n\
                 00000010 0 0 0 0 0 0 0 0 00000001 00000002\n\
                 00000010 0 0 0 0 0 0 0 0 00000003 0000000a\n";
        let m = parse_conntrack_stat(t);
        assert_eq!(m["drop"], 12);
        assert_eq!(m["insert_failed"], 4);
        assert!(!m.contains_key("entries"));
    }

    #[test]
    fn netdev() {
        let t =
            "Inter-|...\n face |...\n  eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n    lo: 1 2\n";
        let r = parse_netdev(t);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].values[3], 4);
    }
}

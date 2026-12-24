//! Host discovery: OS, kernel, CPU/NUMA topology, memory size,
//! virtualization boundary, cgroup mode, init system and container engines.

use std::collections::BTreeSet;

use crate::collectors::cgroups::{self, Layout};
use crate::model::{CgroupMode, CpuTopology, HostContext, VirtKind, Virtualization};
use crate::sysroot::Sysroot;
use crate::util::{cpulist_count, parse_colon_numbers};

const MAX_CPU_DIRS: usize = 16_384;

pub fn discover(root: &Sysroot) -> HostContext {
    let meminfo = root
        .read("/proc/meminfo")
        .map(|s| parse_colon_numbers(&s))
        .ok();
    HostContext {
        hostname: root
            .read_trimmed("/proc/sys/kernel/hostname")
            .unwrap_or_else(|_| "unknown".into()),
        os_pretty_name: os_pretty_name(root),
        kernel_release: root.read_trimmed("/proc/sys/kernel/osrelease").ok(),
        arch: std::env::consts::ARCH.to_string(),
        boot_id: root.read_trimmed("/proc/sys/kernel/random/boot_id").ok(),
        uptime_s: root.read("/proc/uptime").ok().and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|t| t.parse::<f64>().ok())
                .map(|v| v as u64)
        }),
        cpu: cpu_topology(root),
        mem_total_kb: meminfo.as_ref().and_then(|m| m.get("MemTotal").copied()),
        swap_total_kb: meminfo.as_ref().and_then(|m| m.get("SwapTotal").copied()),
        virtualization: virtualization(root),
        cgroup_mode: cgroup_mode(root),
        systemd: root.is_dir("/run/systemd/system"),
        container_sockets: container_sockets(root),
    }
}

fn os_pretty_name(root: &Sysroot) -> Option<String> {
    let text = root
        .read("/etc/os-release")
        .or_else(|_| root.read("/usr/lib/os-release"))
        .ok()?;
    text.lines().find_map(|l| {
        l.strip_prefix("PRETTY_NAME=")
            .map(|v| v.trim().trim_matches('"').trim_matches('\'').to_string())
    })
}

pub fn cpu_topology(root: &Sysroot) -> CpuTopology {
    let mut topo = CpuTopology {
        model: root.read("/proc/cpuinfo").ok().and_then(|s| {
            s.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                matches!(k.trim(), "model name" | "Model" | "cpu model")
                    .then(|| v.trim().to_string())
            })
        }),
        ..Default::default()
    };
    topo.online = root
        .read_trimmed("/sys/devices/system/cpu/online")
        .ok()
        .and_then(|s| cpulist_count(&s))
        .unwrap_or(0);

    if let Ok(entries) = root.read_dir_names("/sys/devices/system/cpu", MAX_CPU_DIRS) {
        let mut packages = BTreeSet::new();
        let mut cores = BTreeSet::new();
        for name in entries {
            let Some(idx) = name.strip_prefix("cpu") else {
                continue;
            };
            if idx.is_empty() || !idx.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let base = format!("/sys/devices/system/cpu/{name}/topology");
            let (Ok(pkg), Ok(core)) = (
                root.read_trimmed(&format!("{base}/physical_package_id")),
                root.read_trimmed(&format!("{base}/core_id")),
            ) else {
                continue;
            };
            packages.insert(pkg.clone());
            cores.insert((pkg, core));
        }
        if !packages.is_empty() {
            topo.sockets = Some(packages.len() as u32);
            topo.cores = Some(cores.len() as u32);
            if topo.online > 0 && !cores.is_empty() {
                topo.threads_per_core = Some((topo.online / cores.len() as u32).max(1));
            }
        }
    }
    topo.numa_nodes = root
        .read_dir_names("/sys/devices/system/node", 4096)
        .ok()
        .map(|names| {
            names
                .iter()
                .filter(|n| {
                    n.strip_prefix("node")
                        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
                })
                .count() as u32
        })
        .filter(|n| *n > 0);
    if topo.online == 0 {
        // Fall back to /proc/stat per-CPU lines when sysfs is unavailable.
        if let Ok(stat) = root.read("/proc/stat") {
            topo.online = stat
                .lines()
                .filter(|l| {
                    l.starts_with("cpu") && l.as_bytes().get(3).is_some_and(u8::is_ascii_digit)
                })
                .count() as u32;
        }
    }
    topo
}

/// Same detection the cgroup collector uses, so the reported mode always
/// matches what was analysed.
fn cgroup_mode(root: &Sysroot) -> CgroupMode {
    match cgroups::layout(root) {
        Ok(Layout::Unified) => CgroupMode::V2,
        Ok(Layout::Legacy { hybrid: true, .. }) => CgroupMode::Hybrid,
        Ok(Layout::Legacy { hybrid: false, .. }) => CgroupMode::V1,
        Err(_) => CgroupMode::Unknown,
    }
}

fn container_sockets(root: &Sysroot) -> Vec<String> {
    let mut found = Vec::new();
    for (primary, alt) in [
        ("/run/docker.sock", "/var/run/docker.sock"),
        ("/run/podman/podman.sock", "/var/run/podman/podman.sock"),
        (
            "/run/containerd/containerd.sock",
            "/var/run/containerd/containerd.sock",
        ),
    ] {
        if root.exists(primary) {
            found.push(primary.to_string());
        } else if root.exists(alt) {
            found.push(alt.to_string());
        }
    }
    found
}

/// Classifies DMI vendor/product strings into a hypervisor name.
pub fn hypervisor_from_dmi(sys_vendor: &str, product: &str) -> Option<&'static str> {
    let v = sys_vendor.to_ascii_lowercase();
    let p = product.to_ascii_lowercase();
    if v.contains("vmware") || p.contains("vmware") {
        Some("vmware")
    } else if v.contains("innotek") || p.contains("virtualbox") {
        Some("virtualbox")
    } else if v.contains("microsoft") && p.contains("virtual machine") {
        Some("hyperv")
    } else if v.contains("xen") || p.contains("hvm domu") {
        Some("xen")
    } else if v.contains("amazon ec2") || p.starts_with("amazon ec2") {
        Some("aws-nitro")
    } else if v.contains("google") && p.contains("compute engine") {
        Some("gce")
    } else if v.contains("qemu")
        || p.contains("kvm")
        || v.contains("openstack")
        || p.contains("openstack")
        || v.contains("digitalocean")
        || v.contains("hetzner")
        || p.contains("bochs")
    {
        Some("kvm")
    } else if v.contains("parallels") {
        Some("parallels")
    } else {
        None
    }
}

fn hypervisor_from_cpuid_signature(sig: &[u8; 12]) -> Option<&'static str> {
    match sig {
        b"KVMKVMKVM\0\0\0" => Some("kvm"),
        b"Microsoft Hv" => Some("hyperv"),
        b"VMwareVMware" => Some("vmware"),
        b"XenVMMXenVMM" => Some("xen"),
        b"TCGTCGTCGTCG" => Some("qemu-tcg"),
        b"VBoxVBoxVBox" => Some("virtualbox"),
        b"ACRNACRNACRN" => Some("acrn"),
        b"bhyve bhyve " => Some("bhyve"),
        _ => None,
    }
}

/// Hypervisor signature from CPUID leaf 0x40000000 (live x86_64 host only).
#[cfg(target_arch = "x86_64")]
fn cpuid_hypervisor() -> Option<(bool, Option<&'static str>)> {
    use std::arch::x86_64::__cpuid;
    #[allow(unused_unsafe)]
    // SAFETY: CPUID is available on every x86_64 CPU and has no side effects.
    let leaf1 = unsafe { __cpuid(1) };
    let present = leaf1.ecx & (1 << 31) != 0;
    if !present {
        return Some((false, None));
    }
    #[allow(unused_unsafe)]
    // SAFETY: as above; leaf 0x40000000 is reserved for hypervisor use.
    let r = unsafe { __cpuid(0x4000_0000) };
    let mut sig = [0u8; 12];
    sig[0..4].copy_from_slice(&r.ebx.to_le_bytes());
    sig[4..8].copy_from_slice(&r.ecx.to_le_bytes());
    sig[8..12].copy_from_slice(&r.edx.to_le_bytes());
    Some((true, hypervisor_from_cpuid_signature(&sig)))
}

#[cfg(not(target_arch = "x86_64"))]
fn cpuid_hypervisor() -> Option<(bool, Option<&'static str>)> {
    None
}

pub fn virtualization(root: &Sysroot) -> Virtualization {
    let mut v = Virtualization::default();

    // Container boundary (headroom itself running inside a container).
    if root.exists("/.dockerenv") {
        v.container = Some("docker".into());
        v.evidence.push("/.dockerenv present".into());
    } else if root.exists("/run/.containerenv") {
        v.container = Some("podman".into());
        v.evidence.push("/run/.containerenv present".into());
    } else if let Ok(cg) = root.read("/proc/1/cgroup") {
        if cg.contains("/kubepods") {
            v.container = Some("kubernetes".into());
            v.evidence.push("/proc/1/cgroup references kubepods".into());
        } else if cg.contains("/docker/") || cg.contains("docker-") {
            v.container = Some("docker".into());
            v.evidence.push("/proc/1/cgroup references docker".into());
        } else if cg.contains("/lxc/") || cg.contains("lxc.payload") {
            v.container = Some("lxc".into());
            v.evidence.push("/proc/1/cgroup references lxc".into());
        }
    }

    // Hypervisor boundary.
    let vendor = root
        .read_trimmed("/sys/class/dmi/id/sys_vendor")
        .unwrap_or_default();
    let product = root
        .read_trimmed("/sys/class/dmi/id/product_name")
        .unwrap_or_default();
    if let Some(h) = hypervisor_from_dmi(&vendor, &product) {
        v.hypervisor = Some(h.into());
        v.evidence.push(format!("DMI: {vendor} / {product}"));
    } else if let Ok(t) = root.read_trimmed("/sys/hypervisor/type") {
        if !t.is_empty() {
            v.hypervisor = Some(t.clone());
            v.evidence.push(format!("/sys/hypervisor/type = {t}"));
        }
    }
    let cpuinfo_flag = root.read("/proc/cpuinfo").ok().map(|s| {
        s.lines()
            .find(|l| l.starts_with("flags"))
            .is_some_and(|l| l.split_whitespace().any(|f| f == "hypervisor"))
    });
    let cpuid = if root.is_host() {
        cpuid_hypervisor()
    } else {
        None
    };
    if v.hypervisor.is_none() {
        if let Some((true, sig)) = cpuid {
            v.hypervisor = Some(sig.unwrap_or("unknown").into());
            v.evidence.push("CPUID hypervisor-present bit set".into());
        } else if cpuinfo_flag == Some(true) {
            v.hypervisor = Some("unknown".into());
            v.evidence
                .push("/proc/cpuinfo has the 'hypervisor' flag".into());
        }
    }

    v.kind = if v.container.is_some() {
        VirtKind::Container
    } else if v.hypervisor.is_some() {
        VirtKind::VirtualMachine
    } else if matches!(cpuid, Some((false, _)))
        || cpuinfo_flag == Some(false) && cfg!(target_arch = "x86_64")
    {
        v.evidence
            .push("no hypervisor signal in CPUID, cpuinfo or DMI".into());
        VirtKind::BareMetal
    } else {
        VirtKind::Unknown
    };
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FixtureDir;

    #[test]
    fn dmi_classification() {
        assert_eq!(
            hypervisor_from_dmi("QEMU", "Standard PC (Q35 + ICH9, 2009)"),
            Some("kvm")
        );
        assert_eq!(
            hypervisor_from_dmi("VMware, Inc.", "VMware Virtual Platform"),
            Some("vmware")
        );
        assert_eq!(
            hypervisor_from_dmi("Microsoft Corporation", "Virtual Machine"),
            Some("hyperv")
        );
        assert_eq!(
            hypervisor_from_dmi("Microsoft Corporation", "Surface Laptop"),
            None
        );
        assert_eq!(hypervisor_from_dmi("Dell Inc.", "PowerEdge R650"), None);
        assert_eq!(hypervisor_from_dmi("", ""), None);
    }

    #[test]
    fn cpuid_signatures() {
        assert_eq!(
            hypervisor_from_cpuid_signature(b"KVMKVMKVM\0\0\0"),
            Some("kvm")
        );
        assert_eq!(hypervisor_from_cpuid_signature(b"GenuineIntel"), None);
    }

    #[test]
    fn topology_and_vm_from_fixture() {
        let fx = FixtureDir::new("disc");
        fx.write("sys/devices/system/cpu/online", "0-3\n")
            .write(
                "proc/cpuinfo",
                "processor\t: 0\nmodel name\t: Test CPU\nflags\t\t: fpu hypervisor\n",
            )
            .write("sys/class/dmi/id/sys_vendor", "QEMU\n")
            .write("sys/class/dmi/id/product_name", "KVM\n")
            .write("sys/fs/cgroup/cgroup.controllers", "cpu memory\n")
            .write("proc/sys/kernel/hostname", "gw-01\n")
            .write(
                "etc/os-release",
                "NAME=X\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
            )
            .mkdir("sys/devices/system/node/node0")
            .mkdir("sys/devices/system/node/power");
        for (cpu, core) in [(0, 0), (1, 0), (2, 1), (3, 1)] {
            fx.write(
                &format!("sys/devices/system/cpu/cpu{cpu}/topology/physical_package_id"),
                "0\n",
            );
            fx.write(
                &format!("sys/devices/system/cpu/cpu{cpu}/topology/core_id"),
                &format!("{core}\n"),
            );
        }
        let h = discover(&fx.root());
        assert_eq!(h.hostname, "gw-01");
        assert_eq!(h.os_pretty_name.as_deref(), Some("Ubuntu 24.04 LTS"));
        assert_eq!(h.cpu.online, 4);
        assert_eq!(h.cpu.sockets, Some(1));
        assert_eq!(h.cpu.cores, Some(2));
        assert_eq!(h.cpu.threads_per_core, Some(2));
        assert_eq!(h.cpu.numa_nodes, Some(1));
        assert_eq!(h.cpu.model.as_deref(), Some("Test CPU"));
        assert_eq!(h.virtualization.kind, VirtKind::VirtualMachine);
        assert_eq!(h.virtualization.hypervisor.as_deref(), Some("kvm"));
        assert_eq!(h.cgroup_mode, CgroupMode::V2);
    }

    #[test]
    fn container_detection_wins_over_vm() {
        let fx = FixtureDir::new("disc-ctr");
        fx.write(".dockerenv", "")
            .write("proc/cpuinfo", "flags\t: hypervisor\n");
        let v = virtualization(&fx.root());
        assert_eq!(v.kind, VirtKind::Container);
        assert_eq!(v.container.as_deref(), Some("docker"));
    }

    #[test]
    fn no_signals_is_not_claimed_bare_metal_without_evidence() {
        let fx = FixtureDir::new("disc-empty");
        let v = virtualization(&fx.root());
        assert_eq!(v.kind, VirtKind::Unknown);
    }
}

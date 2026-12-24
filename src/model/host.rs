use serde::{Deserialize, Serialize};

/// Static facts about the host, gathered once per review by discovery.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct HostContext {
    pub hostname: String,
    pub os_pretty_name: Option<String>,
    pub kernel_release: Option<String>,
    pub arch: String,
    pub boot_id: Option<String>,
    pub uptime_s: Option<u64>,
    pub cpu: CpuTopology,
    pub mem_total_kb: Option<u64>,
    pub swap_total_kb: Option<u64>,
    pub virtualization: Virtualization,
    pub cgroup_mode: CgroupMode,
    /// True when systemd is PID 1 (`/run/systemd/system` exists).
    pub systemd: bool,
    /// Container engine API sockets present on the host.
    pub container_sockets: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CpuTopology {
    pub model: Option<String>,
    pub online: u32,
    pub sockets: Option<u32>,
    pub cores: Option<u32>,
    pub threads_per_core: Option<u32>,
    pub numa_nodes: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Virtualization {
    pub kind: VirtKind,
    /// Hypervisor name when running as a VM guest (`kvm`, `vmware`, ...).
    pub hypervisor: Option<String>,
    /// Container runtime when headroom itself runs inside a container.
    pub container: Option<String>,
    /// The signals that led to the classification.
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VirtKind {
    #[default]
    Unknown,
    BareMetal,
    VirtualMachine,
    Container,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CgroupMode {
    #[default]
    Unknown,
    V2,
    V1,
    Hybrid,
}

/// Effective privileges of the headroom process.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PrivilegeState {
    pub uid: Option<u32>,
    pub euid: Option<u32>,
    /// Effective capability mask (`CapEff`).
    pub cap_eff: Option<u64>,
    /// Names of the capabilities relevant to headroom that are effective.
    pub relevant_caps: Vec<String>,
}

impl PrivilegeState {
    pub fn is_root(&self) -> bool {
        self.euid == Some(0)
    }

    pub fn has_cap(&self, bit: u32) -> bool {
        self.cap_eff
            .is_some_and(|m| bit < 64 && m & (1u64 << bit) != 0)
    }

    /// Whether other users' `/proc/<pid>/fd` directories are readable
    /// (ptrace read access mode, i.e. `CAP_SYS_PTRACE`).
    pub fn can_inspect_foreign_fds(&self) -> bool {
        self.has_cap(CAP_SYS_PTRACE)
    }
}

pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_SYS_PTRACE: u32 = 19;
pub const CAP_SYS_ADMIN: u32 = 21;

pub const RELEVANT_CAPS: [(u32, &str); 5] = [
    (CAP_DAC_OVERRIDE, "CAP_DAC_OVERRIDE"),
    (CAP_DAC_READ_SEARCH, "CAP_DAC_READ_SEARCH"),
    (CAP_NET_ADMIN, "CAP_NET_ADMIN"),
    (CAP_SYS_PTRACE, "CAP_SYS_PTRACE"),
    (CAP_SYS_ADMIN, "CAP_SYS_ADMIN"),
];

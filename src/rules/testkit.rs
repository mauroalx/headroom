//! In-memory context builder for rule unit tests.

use std::collections::BTreeMap;

use crate::collectors::cgroups::CgroupInfo;
use crate::collectors::containers::ContainerEngine;
use crate::collectors::netlink_diag::{ConnectionSummary, Listener};
use crate::collectors::processes::{FdState, ProcLimits, ProcessInfo, ProcessTable, Rlimit};
use crate::collectors::systemd::{ManagerDefaults, PamLimit, Sourced, UnitLineage};
use crate::collectors::{Inventory, memory, network};
use crate::engine::analysis::{Aggregator, Observation};
use crate::engine::registry::{Context, Rule};
use crate::model::{CgroupMode, Finding, Focus, HostContext, PrivilegeState, Sample};
use crate::plugins::workloads::{self, Workload};

pub fn empty_inventory() -> Inventory {
    Inventory {
        sysctls: BTreeMap::new(),
        listeners: Ok(Vec::new()),
        connections: Ok(ConnectionSummary::default()),
        processes: Ok(ProcessTable::default()),
        cgroups: Ok((Vec::new(), false)),
        units: BTreeMap::new(),
        manager: ManagerDefaults::default(),
        pam_nofile: Vec::new(),
        containers: ContainerEngine::Absent,
        interfaces: Vec::new(),
        nic_irqs: BTreeMap::new(),
        conntrack: network::ConntrackInfo::default(),
        devices: Vec::new(),
        mounts: Ok(Vec::new()),
        thp: memory::ThpSettings::default(),
        cpufreq: None,
        clocksource: None,
        logs: Default::default(),
    }
}

/// `(t_seconds, counters, gauges)` for one synthetic sample.
pub type TimedSample<'a> = (u64, &'a [(&'a str, u64)], &'a [(&'a str, f64)]);

pub struct Kit {
    pub host: HostContext,
    pub privileges: PrivilegeState,
    pub inv: Inventory,
    pub obs: Observation,
    pub workloads: Option<Vec<Workload>>,
    pub focus: Focus,
    next_inode: u64,
}

impl Kit {
    pub fn new() -> Self {
        Kit {
            host: HostContext {
                hostname: "test".into(),
                systemd: true,
                cgroup_mode: CgroupMode::V2,
                mem_total_kb: Some(16 * 1024 * 1024),
                ..Default::default()
            },
            privileges: PrivilegeState::default(),
            inv: empty_inventory(),
            obs: Observation::default(),
            workloads: None,
            focus: Focus::default(),
            next_inode: 1000,
        }
    }

    pub fn sysctl(&mut self, k: &str, v: &str) -> &mut Self {
        self.inv.sysctls.insert(k.into(), Ok(v.into()));
        self
    }

    pub fn table(&mut self) -> &mut ProcessTable {
        self.inv.processes.as_mut().expect("process table")
    }

    pub fn proc(
        &mut self,
        pid: u32,
        comm: &str,
        unit: Option<&str>,
        fds: FdState,
        nofile_soft: Option<u64>,
    ) -> &mut Self {
        let p = ProcessInfo {
            pid,
            ppid: 1,
            comm: comm.into(),
            uid: Some(0),
            starttime: 1,
            threads: 1,
            rss_kb: 0,
            cmdline: vec![comm.into()],
            cgroup: unit.map(|u| format!("/system.slice/{u}")),
            unit: unit.map(str::to_string),
            container_id: None,
            limits: Ok(ProcLimits {
                nofile: nofile_soft.map(|s| Rlimit {
                    soft: Some(s),
                    hard: Some(s.max(524_288)),
                }),
                nproc: None,
            }),
            fds,
        };
        let t = self.table();
        t.processes.push(p);
        t.processes.sort_unstable_by_key(|p| p.pid);
        self
    }

    pub fn listener(&mut self, port: u16, queue: u32, max: u32) -> u64 {
        self.next_inode += 1;
        let inode = self.next_inode;
        self.inv.listeners.as_mut().unwrap().push(Listener {
            family: libc::AF_INET as u8,
            addr: "0.0.0.0".into(),
            port,
            ack_backlog: queue,
            max_ack_backlog: max,
            inode,
            uid: 0,
        });
        inode
    }

    /// A process owning one listening socket.
    pub fn set_ppid(&mut self, pid: u32, ppid: u32) -> &mut Self {
        let t = self.table();
        let i = t
            .processes
            .iter()
            .position(|p| p.pid == pid)
            .expect("pid in table");
        t.processes[i].ppid = ppid;
        self
    }

    pub fn listener_proc(
        &mut self,
        pid: u32,
        comm: &str,
        unit: Option<&str>,
        port: u16,
        fds: FdState,
        nofile_soft: Option<u64>,
    ) -> &mut Self {
        let inode = self.listener(port, 0, 4096);
        self.proc(pid, comm, unit, fds, nofile_soft);
        self.table()
            .inode_owners
            .entry(inode)
            .or_default()
            .push(pid);
        self
    }

    pub fn own(&mut self, inode: u64, pid: u32) -> &mut Self {
        self.table()
            .inode_owners
            .entry(inode)
            .or_default()
            .push(pid);
        self
    }

    pub fn unit(&mut self, name: &str, directives: &[(&str, &str)]) -> &mut Self {
        let path = format!("/etc/systemd/system/{name}");
        self.inv.units.insert(
            name.into(),
            UnitLineage {
                unit: name.into(),
                fragment: Some(path.clone()),
                directives: directives
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.to_string(),
                            Sourced {
                                value: v.to_string(),
                                source: path.clone(),
                            },
                        )
                    })
                    .collect(),
                ..Default::default()
            },
        );
        self
    }

    pub fn pam(&mut self, domain: &str, kind: &str, value: &str) -> &mut Self {
        self.inv.pam_nofile.push(PamLimit {
            domain: domain.into(),
            kind: kind.into(),
            value: value.into(),
            source: "/etc/security/limits.conf".into(),
        });
        self
    }

    pub fn cgroup(&mut self, c: CgroupInfo) -> &mut Self {
        self.inv.cgroups.as_mut().unwrap().0.push(c);
        self
    }

    /// Builds the observation from `(t_seconds, counters, gauges)` samples.
    pub fn samples(&mut self, samples: &[TimedSample]) -> &mut Self {
        let mut a = Aggregator::new();
        for (i, (t, c, g)) in samples.iter().enumerate() {
            a.push(Sample {
                seq: i as u64,
                mono_ns: t * 1_000_000_000,
                wall_unix_ms: t * 1000,
                boot_id: Some("b".into()),
                counters: c.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
                gauges: g.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
                ..Default::default()
            });
        }
        self.obs = a.finish().0;
        self
    }

    /// Two samples `secs` apart, counters moving from `a` to `b`.
    pub fn window(
        &mut self,
        secs: u64,
        counters: &[(&str, u64, u64)],
        gauges: &[(&str, f64)],
    ) -> &mut Self {
        let first: Vec<(&str, u64)> = counters.iter().map(|(k, a, _)| (*k, *a)).collect();
        let second: Vec<(&str, u64)> = counters.iter().map(|(k, _, b)| (*k, *b)).collect();
        self.samples(&[(0, &first, gauges), (secs, &second, gauges)])
    }

    pub fn run(&mut self, rule: &dyn Rule) -> Vec<Finding> {
        let w = self.workloads.clone().unwrap_or_else(|| {
            self.inv
                .process_table()
                .map(workloads::detect)
                .unwrap_or_default()
        });
        let ctx = Context {
            host: &self.host,
            privileges: &self.privileges,
            inventory: &self.inv,
            observation: &self.obs,
            workloads: &w,
            focus: &self.focus,
        };
        rule.evaluate(&ctx)
            .into_iter()
            .map(|mut f| {
                f.rule_id = rule.meta().id.into();
                f
            })
            .collect()
    }
}

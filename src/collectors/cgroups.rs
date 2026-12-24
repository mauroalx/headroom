//! Cgroup limits and per-sample statistics, for the unified (v2) hierarchy
//! and the legacy (v1) per-controller hierarchies.
//!
//! The unified hierarchy is read at `/sys/fs/cgroup`. On legacy and hybrid
//! hosts each controller has its own hierarchy, located through
//! `/proc/self/mountinfo`; a group with the same path in several hierarchies
//! becomes one [`CgroupInfo`].
//!
//! v1 values are normalised to the v2 vocabulary, so rules evaluate a single
//! model. [`CgroupInfo::version`] tells them which files to name.
//!
//! | v2 field or sample key          | v1 source                                              |
//! |---------------------------------|--------------------------------------------------------|
//! | `cpu.max`                       | `cpu.cfs_quota_us` (`-1` = unlimited), `cpu.cfs_period_us` |
//! | `cpu.stat` `usage_usec`         | `cpuacct.usage` (ns, converted to µs)                  |
//! | `cpu.stat` `nr_periods`, `nr_throttled` | `cpu.stat`, same names                         |
//! | `cpu.stat` `throttled_usec`     | `cpu.stat` `throttled_time` (ns, converted to µs)      |
//! | `memory.max`                    | `memory.limit_in_bytes` (≥ 2^62 means unlimited)       |
//! | `memory.high`                   | none: the v1 soft limit does not throttle              |
//! | `memory.current`                | `memory.usage_in_bytes`                                |
//! | `memory.events` `max`           | `memory.failcnt`                                       |
//! | `memory.events` `oom_kill`      | `memory.oom_control` `oom_kill` (Linux 4.13+)          |
//! | `pids.max`, `pids.current`      | same files in the pids hierarchy                       |

use std::collections::{BTreeMap, VecDeque};

use crate::collectors::block;
use crate::model::Sample;
use crate::sysroot::{ReadError, Sysroot};

const CG_ROOT: &str = "/sys/fs/cgroup";
/// Maximum cgroups visited while discovering limited cgroups, across all
/// hierarchies.
pub const MAX_CGROUPS_VISITED: usize = 8_192;
/// Maximum cgroups tracked per sample.
pub const MAX_CGROUPS_TRACKED: usize = 512;
const MAX_DEPTH: usize = 6;
/// v1 reports "no memory limit" as the largest page-aligned `i64`
/// (`0x7FFFFFFFFFFFF000` with 4 KiB pages); anything this large is unlimited.
const V1_MEMORY_UNLIMITED: u64 = 1 << 62;

/// A resource controller whose files headroom reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Controller {
    Cpu,
    CpuAcct,
    Memory,
    Pids,
}

impl Controller {
    const ALL: [Controller; 4] = [
        Controller::Memory,
        Controller::Cpu,
        Controller::CpuAcct,
        Controller::Pids,
    ];

    fn name(self) -> &'static str {
        match self {
            Controller::Cpu => "cpu",
            Controller::CpuAcct => "cpuacct",
            Controller::Memory => "memory",
            Controller::Pids => "pids",
        }
    }
}

/// Mount points of the v1 controllers headroom reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V1Mounts {
    pub cpu: Option<String>,
    pub cpuacct: Option<String>,
    pub memory: Option<String>,
    pub pids: Option<String>,
}

impl V1Mounts {
    pub fn get(&self, c: Controller) -> Option<&str> {
        match c {
            Controller::Cpu => self.cpu.as_deref(),
            Controller::CpuAcct => self.cpuacct.as_deref(),
            Controller::Memory => self.memory.as_deref(),
            Controller::Pids => self.pids.as_deref(),
        }
    }

    fn slot(&mut self, c: Controller) -> &mut Option<String> {
        match c {
            Controller::Cpu => &mut self.cpu,
            Controller::CpuAcct => &mut self.cpuacct,
            Controller::Memory => &mut self.memory,
            Controller::Pids => &mut self.pids,
        }
    }
}

/// Which hierarchy a group was read from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CgroupVersion {
    #[default]
    V2,
    V1(V1Mounts),
}

/// How cgroups are mounted on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layout {
    /// Unified hierarchy at `/sys/fs/cgroup`.
    Unified,
    /// Per-controller v1 hierarchies. `hybrid` when a v2 hierarchy is also
    /// mounted (systemd's hybrid mode, where it carries no controllers).
    Legacy { mounts: V1Mounts, hybrid: bool },
}

/// Detects the cgroup layout. `Unsupported` when neither a unified hierarchy
/// nor any v1 controller headroom reads is mounted.
pub fn layout(root: &Sysroot) -> Result<Layout, ReadError> {
    if root.exists(&format!("{CG_ROOT}/cgroup.controllers")) {
        return Ok(Layout::Unified);
    }
    let text = match root.read("/proc/self/mountinfo") {
        Ok(t) => t,
        Err(ReadError::NotFound) => return Err(ReadError::Unsupported),
        Err(e) => return Err(e),
    };
    let mut mounts = V1Mounts::default();
    let mut hybrid = false;
    for (mount_point, _, fstype, opts) in block::mountinfo_entries(&text) {
        match fstype.as_str() {
            "cgroup2" => hybrid = true,
            "cgroup" => {
                for c in Controller::ALL {
                    let slot = mounts.slot(c);
                    if slot.is_none() && opts.iter().any(|o| o == c.name()) {
                        *slot = Some(mount_point.clone());
                    }
                }
            }
            _ => {}
        }
    }
    if Controller::ALL.iter().all(|c| mounts.get(*c).is_none()) {
        return Err(ReadError::Unsupported);
    }
    Ok(Layout::Legacy { mounts, hybrid })
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CgroupInfo {
    /// Path relative to the hierarchy root (`/system.slice/nginx.service`).
    pub path: String,
    /// systemd unit name when the last component is a unit.
    pub unit: Option<String>,
    /// CPU quota in microseconds per period; `None` = unlimited.
    pub cpu_quota_us: Option<u64>,
    pub cpu_period_us: Option<u64>,
    pub memory_max: Option<u64>,
    /// Always `None` for v1 groups (no equivalent).
    pub memory_high: Option<u64>,
    pub pids_max: Option<u64>,
    pub memory_current: Option<u64>,
    pub version: CgroupVersion,
}

impl CgroupInfo {
    pub fn has_limits(&self) -> bool {
        self.cpu_quota_us.is_some()
            || self.memory_max.is_some()
            || self.memory_high.is_some()
            || self.pids_max.is_some()
    }

    /// CPU limit expressed in cores.
    pub fn cpu_limit_cores(&self) -> Option<f64> {
        match (self.cpu_quota_us, self.cpu_period_us) {
            (Some(q), Some(p)) if p > 0 => Some(q as f64 / p as f64),
            _ => None,
        }
    }

    /// Directory holding `ctrl`'s files for this group; `None` when that v1
    /// controller is not mounted.
    pub fn dir(&self, ctrl: Controller) -> Option<String> {
        let rel = if self.path == "/" { "" } else { &self.path };
        match &self.version {
            CgroupVersion::V2 => Some(format!("{CG_ROOT}{rel}")),
            CgroupVersion::V1(m) => m.get(ctrl).map(|mp| format!("{mp}{rel}")),
        }
    }

    pub fn is_v1(&self) -> bool {
        matches!(self.version, CgroupVersion::V1(_))
    }

    /// File holding the memory limit.
    pub fn memory_limit_file(&self) -> &'static str {
        if self.is_v1() {
            "memory.limit_in_bytes"
        } else {
            "memory.max"
        }
    }

    /// Files counting limit hits and OOM kills.
    pub fn memory_event_files(&self) -> &'static [&'static str] {
        if self.is_v1() {
            &["memory.failcnt", "memory.oom_control"]
        } else {
            &["memory.events"]
        }
    }
}

/// Parses `cpu.max` (`max 100000` or `50000 100000`).
pub fn parse_cpu_max(s: &str) -> Option<(Option<u64>, u64)> {
    let mut it = s.split_whitespace();
    let q = it.next()?;
    let p: u64 = it.next()?.parse().ok()?;
    let q = if q == "max" {
        None
    } else {
        Some(q.parse().ok()?)
    };
    Some((q, p))
}

/// Parses `max` or a number.
pub fn parse_max(s: &str) -> Result<Option<u64>, ()> {
    let s = s.trim();
    if s == "max" {
        Ok(None)
    } else {
        s.parse().map(Some).map_err(|_| ())
    }
}

/// Parses v1 `cpu.cfs_quota_us`: `-1` (any negative value) is unlimited.
pub fn parse_cfs_quota(s: &str) -> Result<Option<u64>, ()> {
    let q: i64 = s.trim().parse().map_err(|_| ())?;
    Ok(u64::try_from(q).ok())
}

/// Parses v1 `memory.limit_in_bytes`.
pub fn parse_v1_memory_limit(s: &str) -> Result<Option<u64>, ()> {
    let v: u64 = s.trim().parse().map_err(|_| ())?;
    Ok((v < V1_MEMORY_UNLIMITED).then_some(v))
}

pub fn unit_of(path: &str) -> Option<String> {
    let last = path.rsplit('/').next()?;
    (last.ends_with(".service") || last.ends_with(".scope") || last.ends_with(".slice"))
        .then(|| last.to_string())
}

fn is_leafish(rel: &str) -> bool {
    rel.ends_with(".service") || rel.ends_with(".scope")
}

fn new_info(rel: &str) -> CgroupInfo {
    CgroupInfo {
        path: if rel.is_empty() {
            "/".into()
        } else {
            rel.to_string()
        },
        unit: unit_of(rel),
        ..Default::default()
    }
}

fn read_v2_info(root: &Sysroot, rel: &str) -> CgroupInfo {
    let dir = format!("{CG_ROOT}{rel}");
    let mut info = new_info(rel);
    if let Some((q, p)) = root
        .read_trimmed(&format!("{dir}/cpu.max"))
        .ok()
        .and_then(|s| parse_cpu_max(&s))
    {
        info.cpu_quota_us = q;
        info.cpu_period_us = Some(p);
    }
    let rd = |f: &str| {
        root.read_trimmed(&format!("{dir}/{f}"))
            .ok()
            .and_then(|s| parse_max(&s).ok())
            .flatten()
    };
    info.memory_max = rd("memory.max");
    info.memory_high = rd("memory.high");
    info.pids_max = rd("pids.max");
    info.memory_current = rd("memory.current");
    info
}

/// Reads the limits `ctrl` exposes in v1 directory `dir` into `info`.
fn read_v1_limits(root: &Sysroot, dir: &str, ctrl: Controller, info: &mut CgroupInfo) {
    let rd = |f: &str| root.read_trimmed(&format!("{dir}/{f}")).ok();
    match ctrl {
        Controller::Cpu => {
            let period = rd("cpu.cfs_period_us").and_then(|s| s.parse::<u64>().ok());
            let quota = rd("cpu.cfs_quota_us").and_then(|s| parse_cfs_quota(&s).ok());
            if let (Some(p), Some(q)) = (period, quota) {
                info.cpu_period_us = Some(p);
                info.cpu_quota_us = q;
            }
        }
        Controller::Memory => {
            info.memory_max = rd("memory.limit_in_bytes")
                .and_then(|s| parse_v1_memory_limit(&s).ok())
                .flatten();
            info.memory_current = rd("memory.usage_in_bytes").and_then(|s| s.parse().ok());
        }
        Controller::Pids => {
            info.pids_max = rd("pids.max").and_then(|s| parse_max(&s).ok()).flatten();
        }
        Controller::CpuAcct => {}
    }
}

/// Breadth-first walk of the hierarchy mounted at `base`, at most
/// [`MAX_DEPTH`] levels deep. Every node, the root included, is charged to
/// `budget` before it is read; `visit` is called for every node below the
/// root with its path relative to `base`. Returns `false` when the budget
/// ran out before the walk completed.
fn walk(root: &Sysroot, base: &str, budget: &mut usize, mut visit: impl FnMut(&str)) -> bool {
    let mut queue: VecDeque<(String, usize)> = VecDeque::from([(String::new(), 0)]);
    while let Some((rel, depth)) = queue.pop_front() {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        if !rel.is_empty() {
            visit(&rel);
        }
        if depth >= MAX_DEPTH {
            continue;
        }
        let dir = format!("{base}{rel}");
        // Directory listings include each group's control files, hence the
        // headroom above the remaining node budget.
        let Ok(names) = root.read_dir_names(&dir, budget.saturating_add(4096)) else {
            continue;
        };
        for n in names {
            if root.is_dir(&format!("{dir}/{n}")) {
                queue.push_back((format!("{rel}/{n}"), depth + 1));
            }
        }
    }
    true
}

/// Finds the cgroups worth tracking: those carrying limits, populated
/// systemd services and scopes, and the `extra` paths. Returns them with
/// whether discovery was cut short by [`MAX_CGROUPS_VISITED`] or
/// [`MAX_CGROUPS_TRACKED`].
pub fn discover(root: &Sysroot, extra: &[String]) -> Result<(Vec<CgroupInfo>, bool), ReadError> {
    match layout(root)? {
        Layout::Unified => Ok(discover_v2(root, extra, MAX_CGROUPS_VISITED)),
        Layout::Legacy { mounts, .. } => Ok(discover_v1(root, &mounts, extra, MAX_CGROUPS_VISITED)),
    }
}

fn wanted(info: &CgroupInfo, populated: bool, extra: &[String]) -> bool {
    info.has_limits()
        || (populated && is_leafish(&info.path))
        || extra.iter().any(|e| e == &info.path)
}

fn discover_v2(root: &Sysroot, extra: &[String], mut budget: usize) -> (Vec<CgroupInfo>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let complete = walk(root, CG_ROOT, &mut budget, |rel| {
        let info = read_v2_info(root, rel);
        let populated = is_leafish(rel)
            && root
                .read(&format!("{CG_ROOT}{rel}/cgroup.events"))
                .map(|s| s.lines().any(|l| l.trim() == "populated 1"))
                .unwrap_or(false);
        if wanted(&info, populated, extra) {
            if out.len() >= MAX_CGROUPS_TRACKED {
                truncated = true;
            } else {
                out.push(info);
            }
        }
    });
    (out, truncated || !complete)
}

/// `budget` nodes are shared by all hierarchies.
fn discover_v1(
    root: &Sysroot,
    mounts: &V1Mounts,
    extra: &[String],
    mut budget: usize,
) -> (Vec<CgroupInfo>, bool) {
    // Co-mounted controllers (`cpu,cpuacct`) share one hierarchy: walk it once.
    let mut hierarchies: Vec<(&str, Vec<Controller>)> = Vec::new();
    for c in Controller::ALL {
        let Some(mp) = mounts.get(c) else { continue };
        match hierarchies.iter_mut().find(|(m, _)| *m == mp) {
            Some((_, cs)) => cs.push(c),
            None => hierarchies.push((mp, vec![c])),
        }
    }
    let mut groups: BTreeMap<String, (CgroupInfo, bool)> = BTreeMap::new();
    let mut truncated = false;
    for (mp, ctrls) in &hierarchies {
        let complete = walk(root, mp, &mut budget, |rel| {
            let (info, populated) = groups
                .entry(rel.to_string())
                .or_insert_with(|| (new_info(rel), false));
            let dir = format!("{mp}{rel}");
            for c in ctrls {
                read_v1_limits(root, &dir, *c, info);
            }
            // v1 has no `populated` flag; a leaf with member processes is.
            if !*populated && is_leafish(rel) {
                *populated = root
                    .read(&format!("{dir}/cgroup.procs"))
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
            }
        });
        truncated |= !complete;
    }
    let mut out = Vec::new();
    for (_, (mut info, populated)) in groups {
        if !wanted(&info, populated, extra) {
            continue;
        }
        if out.len() >= MAX_CGROUPS_TRACKED {
            truncated = true;
            break;
        }
        info.version = CgroupVersion::V1(mounts.clone());
        out.push(info);
    }
    (out, truncated)
}

/// Key prefix used for a cgroup's metrics in samples.
pub fn key(path: &str, metric: &str) -> String {
    format!("cg.{path}.{metric}")
}

/// `key value` lines of a flat-keyed control file. A missing file (group
/// removed between samples, or a counter this kernel lacks) yields nothing;
/// any other failure is recorded in `s.unavailable`.
fn flat_keyed(root: &Sysroot, file: &str, s: &mut Sample) -> Vec<(String, u64)> {
    match root.read(file) {
        Ok(text) => text
            .lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                let k = it.next()?;
                let v = it.next()?.parse().ok()?;
                Some((k.to_string(), v))
            })
            .collect(),
        Err(ReadError::NotFound) => Vec::new(),
        Err(e) => {
            s.unavailable.insert(file.to_string(), e);
            Vec::new()
        }
    }
}

/// A single-value control file; same error policy as [`flat_keyed`].
fn single(root: &Sysroot, file: &str, s: &mut Sample) -> Option<u64> {
    match root.read_u64(file) {
        Ok(v) => Some(v),
        Err(ReadError::NotFound) => None,
        Err(e) => {
            s.unavailable.insert(file.to_string(), e);
            None
        }
    }
}

pub fn sample(root: &Sysroot, groups: &[CgroupInfo], s: &mut Sample) {
    for g in groups {
        if g.is_v1() {
            sample_v1(root, g, s);
        } else {
            sample_v2(root, g, s);
        }
    }
}

fn sample_v2(root: &Sysroot, g: &CgroupInfo, s: &mut Sample) {
    let p = &g.path;
    let Some(dir) = g.dir(Controller::Cpu) else {
        return;
    };
    for (k, v) in flat_keyed(root, &format!("{dir}/cpu.stat"), s) {
        if matches!(
            k.as_str(),
            "usage_usec" | "nr_periods" | "nr_throttled" | "throttled_usec"
        ) {
            s.counters.insert(key(p, &format!("cpu.{k}")), v);
        }
    }
    for (k, v) in flat_keyed(root, &format!("{dir}/memory.events"), s) {
        if matches!(k.as_str(), "oom" | "oom_kill" | "max" | "high") {
            s.counters.insert(key(p, &format!("memory.events.{k}")), v);
        }
    }
    for f in ["memory.current", "pids.current"] {
        if let Some(v) = single(root, &format!("{dir}/{f}"), s) {
            s.gauges.insert(key(p, f), v as f64);
        }
    }
}

fn sample_v1(root: &Sysroot, g: &CgroupInfo, s: &mut Sample) {
    let p = &g.path;
    if let Some(dir) = g.dir(Controller::Cpu) {
        for (k, v) in flat_keyed(root, &format!("{dir}/cpu.stat"), s) {
            match k.as_str() {
                "nr_periods" | "nr_throttled" => {
                    s.counters.insert(key(p, &format!("cpu.{k}")), v);
                }
                "throttled_time" => {
                    s.counters.insert(key(p, "cpu.throttled_usec"), v / 1000);
                }
                _ => {}
            }
        }
    }
    if let Some(dir) = g.dir(Controller::CpuAcct) {
        if let Some(ns) = single(root, &format!("{dir}/cpuacct.usage"), s) {
            s.counters.insert(key(p, "cpu.usage_usec"), ns / 1000);
        }
    }
    if let Some(dir) = g.dir(Controller::Memory) {
        if let Some(v) = single(root, &format!("{dir}/memory.failcnt"), s) {
            s.counters.insert(key(p, "memory.events.max"), v);
        }
        for (k, v) in flat_keyed(root, &format!("{dir}/memory.oom_control"), s) {
            if k == "oom_kill" {
                s.counters.insert(key(p, "memory.events.oom_kill"), v);
            }
        }
        if let Some(v) = single(root, &format!("{dir}/memory.usage_in_bytes"), s) {
            s.gauges.insert(key(p, "memory.current"), v as f64);
        }
    }
    if let Some(dir) = g.dir(Controller::Pids) {
        if let Some(v) = single(root, &format!("{dir}/pids.current"), s) {
            s.gauges.insert(key(p, "pids.current"), v as f64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FixtureDir;

    #[test]
    fn cpu_max_parsing() {
        assert_eq!(parse_cpu_max("max 100000"), Some((None, 100000)));
        assert_eq!(parse_cpu_max("50000 100000"), Some((Some(50000), 100000)));
        assert_eq!(parse_cpu_max("50000"), None);
        assert_eq!(parse_cpu_max("x 100000"), None);
        assert_eq!(parse_max("max"), Ok(None));
        assert_eq!(parse_max("1024"), Ok(Some(1024)));
        assert!(parse_max("").is_err());
    }

    #[test]
    fn discovery_selects_limited_and_populated_units() {
        let fx = FixtureDir::new("cg");
        fx.write("sys/fs/cgroup/cgroup.controllers", "cpu memory pids\n")
            .write(
                "sys/fs/cgroup/system.slice/api.service/cpu.max",
                "200000 100000\n",
            )
            .write("sys/fs/cgroup/system.slice/api.service/memory.max", "max\n")
            .write(
                "sys/fs/cgroup/system.slice/idle.service/cpu.max",
                "max 100000\n",
            )
            .write(
                "sys/fs/cgroup/system.slice/idle.service/cgroup.events",
                "populated 0\n",
            )
            .write(
                "sys/fs/cgroup/system.slice/web.service/cgroup.events",
                "populated 1\n",
            );
        let (cgs, truncated) = discover(&fx.root(), &[]).unwrap();
        assert!(!truncated);
        let paths: Vec<_> = cgs.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["/system.slice/api.service", "/system.slice/web.service"]
        );
        assert_eq!(cgs[0].cpu_limit_cores(), Some(2.0));
        assert_eq!(cgs[0].unit.as_deref(), Some("api.service"));
    }

    const V1_MOUNTINFO: &str = "\
25 30 0:22 / /sys/fs/cgroup ro,nosuid,nodev,noexec shared:9 - tmpfs tmpfs ro,mode=755
26 25 0:23 / /sys/fs/cgroup/unified rw,nosuid,nodev,noexec,relatime shared:10 - cgroup2 cgroup2 rw,nsdelegate
27 25 0:24 / /sys/fs/cgroup/systemd rw,nosuid,nodev,noexec,relatime shared:11 - cgroup cgroup rw,xattr,name=systemd
31 25 0:28 / /sys/fs/cgroup/cpu,cpuacct rw,nosuid,nodev,noexec,relatime shared:15 - cgroup cgroup rw,cpu,cpuacct
32 25 0:29 / /sys/fs/cgroup/memory rw,nosuid,nodev,noexec,relatime shared:16 - cgroup cgroup rw,memory
33 25 0:30 / /sys/fs/cgroup/pids rw,nosuid,nodev,noexec,relatime shared:17 - cgroup cgroup rw,pids
34 25 0:31 / /sys/fs/cgroup/cpuset rw,nosuid,nodev,noexec,relatime shared:18 - cgroup cgroup rw,cpuset
";

    fn v1_mounts() -> V1Mounts {
        V1Mounts {
            cpu: Some("/sys/fs/cgroup/cpu,cpuacct".into()),
            cpuacct: Some("/sys/fs/cgroup/cpu,cpuacct".into()),
            memory: Some("/sys/fs/cgroup/memory".into()),
            pids: Some("/sys/fs/cgroup/pids".into()),
        }
    }

    /// A v1 host: `api.service` limited in cpu, memory and pids; `idle.service`
    /// explicitly unlimited and empty; `web.service` unlimited but running.
    fn v1_host(name: &str) -> FixtureDir {
        let fx = FixtureDir::new(name);
        let cpu = "sys/fs/cgroup/cpu,cpuacct/system.slice";
        let mem = "sys/fs/cgroup/memory/system.slice";
        let pids = "sys/fs/cgroup/pids/system.slice";
        fx.write("proc/self/mountinfo", V1_MOUNTINFO)
            .write(&format!("{cpu}/api.service/cpu.cfs_quota_us"), "50000\n")
            .write(&format!("{cpu}/api.service/cpu.cfs_period_us"), "100000\n")
            .write(
                &format!("{cpu}/api.service/cpu.stat"),
                "nr_periods 1000\nnr_throttled 70\nthrottled_time 2500000000\n",
            )
            .write(&format!("{cpu}/api.service/cpuacct.usage"), "7000001999\n")
            .write(
                &format!("{mem}/api.service/memory.limit_in_bytes"),
                "536870912\n",
            )
            .write(
                &format!("{mem}/api.service/memory.usage_in_bytes"),
                "530000000\n",
            )
            .write(&format!("{mem}/api.service/memory.failcnt"), "42\n")
            .write(
                &format!("{mem}/api.service/memory.oom_control"),
                "oom_kill_disable 0\nunder_oom 0\noom_kill 3\n",
            )
            .write(&format!("{pids}/api.service/pids.max"), "512\n")
            .write(&format!("{pids}/api.service/pids.current"), "17\n")
            .write(&format!("{cpu}/idle.service/cpu.cfs_quota_us"), "-1\n")
            .write(&format!("{cpu}/idle.service/cpu.cfs_period_us"), "100000\n")
            .write(
                &format!("{mem}/idle.service/memory.limit_in_bytes"),
                "9223372036854771712\n",
            )
            .write(&format!("{mem}/idle.service/cgroup.procs"), "")
            .write(
                &format!("{mem}/web.service/memory.limit_in_bytes"),
                "9223372036854771712\n",
            )
            .write(&format!("{mem}/web.service/cgroup.procs"), "812\n813\n");
        fx
    }

    #[test]
    fn v1_value_parsing_boundaries() {
        assert_eq!(parse_cfs_quota("-1"), Ok(None));
        assert_eq!(parse_cfs_quota("0"), Ok(Some(0)));
        assert_eq!(parse_cfs_quota("50000\n"), Ok(Some(50000)));
        assert!(parse_cfs_quota("").is_err());
        assert!(parse_cfs_quota("max").is_err());
        assert_eq!(parse_v1_memory_limit("9223372036854771712"), Ok(None)); // 4 KiB pages
        assert_eq!(parse_v1_memory_limit("9223372036854710272"), Ok(None)); // 64 KiB pages
        assert_eq!(parse_v1_memory_limit(&(1u64 << 62).to_string()), Ok(None));
        assert_eq!(
            parse_v1_memory_limit(&((1u64 << 62) - 1).to_string()),
            Ok(Some((1 << 62) - 1))
        );
        assert_eq!(parse_v1_memory_limit("0"), Ok(Some(0)));
        assert!(parse_v1_memory_limit("-1").is_err());
        assert!(parse_v1_memory_limit("").is_err());
    }

    #[test]
    fn layout_detection() {
        let fx = FixtureDir::new("cg-layout-v2");
        fx.write("sys/fs/cgroup/cgroup.controllers", "cpu memory\n")
            .write("proc/self/mountinfo", V1_MOUNTINFO);
        assert_eq!(layout(&fx.root()), Ok(Layout::Unified), "v2 root wins");

        let fx = FixtureDir::new("cg-layout-hybrid");
        fx.write("proc/self/mountinfo", V1_MOUNTINFO);
        assert_eq!(
            layout(&fx.root()),
            Ok(Layout::Legacy {
                mounts: v1_mounts(),
                hybrid: true
            }),
            "cpuset and name=systemd are ignored; cpu,cpuacct is one mount"
        );

        let fx = FixtureDir::new("cg-layout-v1");
        let pure: String = V1_MOUNTINFO
            .lines()
            .filter(|l| !l.contains("cgroup2"))
            .map(|l| format!("{l}\n"))
            .collect();
        fx.write("proc/self/mountinfo", &pure);
        assert!(matches!(
            layout(&fx.root()),
            Ok(Layout::Legacy { hybrid: false, .. })
        ));

        let fx = FixtureDir::new("cg-layout-none");
        let only_named: String = V1_MOUNTINFO
            .lines()
            .filter(|l| l.contains("name=systemd") || l.contains("cpuset"))
            .map(|l| format!("{l}\n"))
            .collect();
        fx.write("proc/self/mountinfo", &only_named);
        assert_eq!(layout(&fx.root()), Err(ReadError::Unsupported));

        let fx = FixtureDir::new("cg-layout-missing");
        fx.mkdir("sys/fs/cgroup/memory");
        assert_eq!(layout(&fx.root()), Err(ReadError::Unsupported));

        let fx = FixtureDir::new("cg-layout-denied");
        fx.write("proc/self/mountinfo", V1_MOUNTINFO)
            .write(".headroom-fixture/denied", "/proc/self/mountinfo\n");
        assert_eq!(layout(&fx.root()), Err(ReadError::PermissionDenied));
    }

    #[test]
    fn v1_discovery_merges_hierarchies_and_selects_like_v2() {
        let fx = v1_host("cg-v1-discover");
        let (cgs, truncated) = discover(&fx.root(), &[]).unwrap();
        assert!(!truncated);
        let paths: Vec<_> = cgs.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["/system.slice/api.service", "/system.slice/web.service"]
        );
        let api = &cgs[0];
        assert_eq!(api.cpu_limit_cores(), Some(0.5));
        assert_eq!(api.memory_max, Some(512 << 20));
        assert_eq!(api.memory_high, None);
        assert_eq!(api.memory_current, Some(530_000_000));
        assert_eq!(api.pids_max, Some(512));
        assert_eq!(api.unit.as_deref(), Some("api.service"));
        assert_eq!(api.version, CgroupVersion::V1(v1_mounts()));
        assert_eq!(
            api.dir(Controller::Cpu).as_deref(),
            Some("/sys/fs/cgroup/cpu,cpuacct/system.slice/api.service")
        );
        assert_eq!(
            api.dir(Controller::Memory).as_deref(),
            Some("/sys/fs/cgroup/memory/system.slice/api.service")
        );
        assert!(
            !cgs[1].has_limits(),
            "web.service is tracked because it runs"
        );
        assert_eq!(cgs[1].memory_max, None, "v1 'unlimited' is not a limit");
    }

    #[test]
    fn v1_samples_are_normalised_to_v2_keys() {
        let fx = v1_host("cg-v1-sample");
        let (cgs, _) = discover(&fx.root(), &[]).unwrap();
        let mut s = Sample::default();
        sample(&fx.root(), &cgs, &mut s);
        let c = |k: &str| {
            s.counters
                .get(&key("/system.slice/api.service", k))
                .copied()
        };
        let g = |k: &str| s.gauges.get(&key("/system.slice/api.service", k)).copied();
        assert_eq!(c("cpu.nr_periods"), Some(1000));
        assert_eq!(c("cpu.nr_throttled"), Some(70));
        assert_eq!(c("cpu.throttled_usec"), Some(2_500_000), "ns -> µs");
        assert_eq!(c("cpu.usage_usec"), Some(7_000_001), "ns -> µs, truncated");
        assert_eq!(c("memory.events.max"), Some(42), "failcnt");
        assert_eq!(c("memory.events.oom_kill"), Some(3));
        assert_eq!(c("memory.events.high"), None, "no v1 equivalent");
        assert_eq!(g("memory.current"), Some(530_000_000.0));
        assert_eq!(g("pids.current"), Some(17.0));
        // web.service has none of these files: nothing invented, nothing
        // reported unreadable.
        assert!(!s.counters.keys().any(|k| k.contains("web.service")));
        assert!(s.unavailable.is_empty(), "{:?}", s.unavailable);

        // A kernel without the oom_kill line (< 4.13) yields no kill counter;
        // an unreadable file is recorded, not treated as zero.
        fx.write(
            "sys/fs/cgroup/memory/system.slice/api.service/memory.oom_control",
            "oom_kill_disable 0\nunder_oom 0\n",
        )
        .write(
            ".headroom-fixture/denied",
            "/sys/fs/cgroup/cpu,cpuacct/system.slice/api.service/cpu.stat\n",
        );
        let mut s = Sample::default();
        sample(&fx.root(), &cgs, &mut s);
        assert_eq!(
            s.counters
                .get(&key("/system.slice/api.service", "memory.events.oom_kill")),
            None
        );
        assert_eq!(
            s.unavailable
                .get("/sys/fs/cgroup/cpu,cpuacct/system.slice/api.service/cpu.stat"),
            Some(&ReadError::PermissionDenied)
        );
        assert!(
            !s.counters
                .contains_key(&key("/system.slice/api.service", "cpu.nr_periods"))
        );
    }

    #[test]
    fn v1_budget_is_shared_across_hierarchies() {
        let fx = v1_host("cg-v1-budget");
        let mounts = v1_mounts();
        // Nodes: cpu,cpuacct root + system.slice + api + idle = 4;
        // memory root + system.slice + api + idle + web = 5; pids root +
        // system.slice + api = 3. Total 12.
        let (all, truncated) = discover_v1(&fx.root(), &mounts, &[], 12);
        assert!(!truncated, "exactly enough budget completes the walk");
        assert_eq!(all.len(), 2);
        let (_, truncated) = discover_v1(&fx.root(), &mounts, &[], 11);
        assert!(truncated, "one node short must be reported");
        // Memory is walked first (5 nodes); the cpu hierarchy is never
        // reached, so api.service is seen without its CPU quota.
        let (some, truncated) = discover_v1(&fx.root(), &mounts, &[], 5);
        assert!(truncated);
        let api = some
            .iter()
            .find(|c| c.path == "/system.slice/api.service")
            .unwrap();
        assert_eq!(api.memory_max, Some(512 << 20));
        assert_eq!(api.cpu_quota_us, None);
        let (none, truncated) = discover_v1(&fx.root(), &mounts, &[], 0);
        assert!(truncated && none.is_empty());
    }

    #[test]
    fn v2_budget_boundary() {
        let fx = FixtureDir::new("cg-v2-budget");
        fx.write("sys/fs/cgroup/cgroup.controllers", "cpu\n")
            .write("sys/fs/cgroup/a.slice/x.service/cpu.max", "100 1000\n");
        // root + a.slice + x.service = 3 nodes.
        assert_eq!(discover_v2(&fx.root(), &[], 3).0.len(), 1);
        assert!(!discover_v2(&fx.root(), &[], 3).1);
        assert!(discover_v2(&fx.root(), &[], 2).1);
    }
}

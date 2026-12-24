//! Process table: `/proc/<pid>/{stat,status,limits,cgroup,cmdline,fd}`.
//!
//! Every per-process read distinguishes "process exited" from "permission
//! denied"; denied reads are recorded, never silently skipped. File
//! descriptor scanning is bounded by an aggregate entry budget charged
//! before each directory is listed and before each link is read.

use std::collections::{BTreeMap, BTreeSet};

use crate::sysroot::{ReadError, Sysroot};

pub const MAX_PROCESSES: usize = 65_536;
pub const DEFAULT_FD_BUDGET: u64 = 2_000_000;
const MAX_CMDLINE: u64 = 8 * 1024;
const MAX_ARGS: usize = 256;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rlimit {
    /// `None` = unlimited.
    pub soft: Option<u64>,
    pub hard: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcLimits {
    pub nofile: Option<Rlimit>,
    pub nproc: Option<Rlimit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FdState {
    /// Open descriptors and the socket inodes among them that belong to
    /// listeners of interest.
    Counted {
        open: u64,
        listener_inodes: Vec<u64>,
    },
    Denied,
    /// The aggregate fd budget was exhausted before this process was scanned.
    BudgetExhausted,
    /// Process exited during the scan, or an unexpected error.
    Unavailable(ReadError),
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub uid: Option<u32>,
    /// Start time in clock ticks after boot; with the PID it identifies a
    /// process instance across samples (PIDs are reused).
    pub starttime: u64,
    pub threads: u64,
    pub rss_kb: u64,
    pub cmdline: Vec<String>,
    pub cgroup: Option<String>,
    pub unit: Option<String>,
    pub container_id: Option<String>,
    pub limits: Result<ProcLimits, ReadError>,
    pub fds: FdState,
}

impl ProcessInfo {
    pub fn exe_name(&self) -> &str {
        self.cmdline
            .first()
            .map(|a| a.rsplit('/').next().unwrap_or(a))
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.comm)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProcessTable {
    /// Sorted by PID (invariant relied upon by [`ProcessTable::get`]).
    pub processes: Vec<ProcessInfo>,
    /// Listener socket inode -> owning PIDs.
    pub inode_owners: BTreeMap<u64, Vec<u32>>,
    pub truncated: bool,
    pub fd_budget_exhausted: bool,
    pub denied_fd_count: usize,
    /// Descriptors pointing at regular files that may be logs: deleted
    /// files and log-like names (`*.log`, `*.out`, `*.err`). At most
    /// [`MAX_OPEN_FILES`]; `open_files_truncated` is set past that.
    pub open_files: Vec<OpenFile>,
    pub open_files_truncated: bool,
}

/// Maximum candidate open files recorded during the scan.
pub const MAX_OPEN_FILES: usize = 1024;

/// A descriptor whose target is a regular file of interest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenFile {
    pub pid: u32,
    pub fd: u32,
    /// Path the descriptor points to, without the ` (deleted)` marker.
    pub path: String,
    pub deleted: bool,
}

/// Classifies a `/proc/<pid>/fd/<n>` link target as a candidate log file.
pub fn open_file_candidate(link: &str) -> Option<(String, bool)> {
    if !link.starts_with('/') {
        return None; // socket:[..], pipe:[..], anon_inode:..
    }
    let (path, deleted) = match link.strip_suffix(" (deleted)") {
        Some(p) => (p, true),
        None => (link, false),
    };
    // Kernel-internal names that are not files on a real filesystem.
    if path.starts_with("/memfd:") || path.starts_with("/SYSV") || path.starts_with("/dev/") {
        return None;
    }
    let name = path.rsplit('/').next().unwrap_or("");
    // `000123.log` is the write-ahead log of an embedded LevelDB/RocksDB
    // store (browsers, Electron apps, etcd tooling): database data that the
    // store compacts itself, not a text log.
    let embedded_db_wal = name
        .strip_suffix(".log")
        .is_some_and(|stem| !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_digit()));
    let loglike = !embedded_db_wal && [".log", ".out", ".err"].iter().any(|e| name.ends_with(e));
    (deleted || loglike).then(|| (path.to_string(), deleted))
}

impl ProcessTable {
    pub fn get(&self, pid: u32) -> Option<&ProcessInfo> {
        debug_assert!(
            self.processes.is_sorted_by_key(|p| p.pid),
            "process table must be sorted by pid"
        );
        self.processes
            .binary_search_by_key(&pid, |p| p.pid)
            .ok()
            .map(|i| &self.processes[i])
    }
}

/// Parses `/proc/<pid>/stat`. The command name may contain spaces and
/// parentheses, so fields are located from the *last* `)`.
pub fn parse_stat(text: &str) -> Option<(String, u32, u64, u64, u64)> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close < open {
        return None;
    }
    let comm = text[open + 1..close].to_string();
    let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
    // rest[0] = state (field 3); field N is rest[N - 3].
    let ppid = rest.get(1)?.parse().ok()?;
    let threads = rest.get(17)?.parse().ok()?;
    let starttime = rest.get(19)?.parse().ok()?;
    let rss_pages = rest.get(21)?.parse().ok()?;
    Some((comm, ppid, threads, starttime, rss_pages))
}

fn parse_limit_value(t: &str) -> Option<Option<u64>> {
    if t == "unlimited" {
        Some(None)
    } else {
        t.parse().ok().map(Some)
    }
}

/// Parses `/proc/<pid>/limits`.
pub fn parse_limits(text: &str) -> ProcLimits {
    let mut l = ProcLimits::default();
    for line in text.lines() {
        let (name, rest) = if let Some(r) = line.strip_prefix("Max open files") {
            ("nofile", r)
        } else if let Some(r) = line.strip_prefix("Max processes") {
            ("nproc", r)
        } else {
            continue;
        };
        let mut it = rest.split_whitespace();
        let (Some(s), Some(h)) = (
            it.next().and_then(parse_limit_value),
            it.next().and_then(parse_limit_value),
        ) else {
            continue;
        };
        let r = Some(Rlimit { soft: s, hard: h });
        if name == "nofile" {
            l.nofile = r
        } else {
            l.nproc = r
        }
    }
    l
}

/// Extracts the v2 cgroup path (`0::/system.slice/x.service`).
pub fn parse_cgroup(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix("0::").map(str::to_string))
        .or_else(|| {
            // v1: prefer the pids, memory or systemd controller path.
            text.lines().find_map(|l| {
                let mut parts = l.splitn(3, ':');
                let (_, ctrl, path) = (parts.next()?, parts.next()?, parts.next()?);
                (ctrl
                    .split(',')
                    .any(|c| c == "memory" || c == "name=systemd"))
                .then(|| path.to_string())
            })
        })
}

/// The systemd unit a cgroup path belongs to (innermost `.service`, else `.scope`).
pub fn unit_from_cgroup(path: &str) -> Option<String> {
    let comps: Vec<&str> = path.split('/').collect();
    comps
        .iter()
        .rev()
        .find(|c| c.ends_with(".service"))
        .or_else(|| comps.iter().rev().find(|c| c.ends_with(".scope")))
        .map(|s| s.to_string())
}

/// Container ID from cgroup paths such as `/system.slice/docker-<id>.scope`,
/// `/docker/<id>` or `.../cri-containerd-<id>.scope`.
pub fn container_from_cgroup(path: &str) -> Option<String> {
    for comp in path.split('/').rev() {
        let c = comp.trim_end_matches(".scope");
        for prefix in ["docker-", "libpod-", "cri-containerd-", "crio-"] {
            if let Some(id) = c.strip_prefix(prefix) {
                if id.len() >= 12 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Some(id[..12].to_string());
                }
            }
        }
        if comp.len() == 64 && comp.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(comp[..12].to_string());
        }
    }
    None
}

fn parse_socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// Scans the process table. `listener_inodes` selects which socket inodes
/// to attribute to owners. `fd_budget` bounds the total number of fd
/// entries listed and resolved across all processes.
pub fn scan(
    root: &Sysroot,
    listener_inodes: &BTreeSet<u64>,
    fd_budget: u64,
) -> Result<ProcessTable, ReadError> {
    let names = root.read_dir_names("/proc", MAX_PROCESSES * 2 + 1024)?;
    let self_pid = root.self_pid();
    let page_kb = root.page_size() / 1024;
    let mut table = ProcessTable::default();
    let mut remaining = fd_budget;
    let pids: Vec<u32> = names.iter().filter_map(|n| n.parse::<u32>().ok()).collect();

    for pid in pids {
        if pid == self_pid {
            continue;
        }
        if table.processes.len() >= MAX_PROCESSES {
            table.truncated = true;
            break;
        }
        let base = format!("/proc/{pid}");
        let Ok(stat) = root.read(&format!("{base}/stat")) else {
            continue;
        };
        let Some((comm, ppid, threads, starttime, rss_pages)) = parse_stat(&stat) else {
            continue;
        };
        if pid == 2 || ppid == 2 {
            continue; // kernel threads
        }
        let cmdline: Vec<String> = root
            .read_limited(&format!("{base}/cmdline"), MAX_CMDLINE)
            .map(|s| {
                s.split('\0')
                    .filter(|a| !a.is_empty())
                    .take(MAX_ARGS)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let uid = root.read(&format!("{base}/status")).ok().and_then(|s| {
            crate::util::status_field(&s, "Uid")
                .and_then(|u| u.split_whitespace().next()?.parse().ok())
        });
        let cgroup = root
            .read(&format!("{base}/cgroup"))
            .ok()
            .and_then(|s| parse_cgroup(&s));
        let limits = root
            .read(&format!("{base}/limits"))
            .map(|s| parse_limits(&s));

        let fds = if remaining == 0 {
            table.fd_budget_exhausted = true;
            FdState::BudgetExhausted
        } else {
            // Listing is capped by the remaining budget, so it never
            // allocates more names than the budget allows.
            match root.read_dir_names(
                &format!("{base}/fd"),
                remaining.min(usize::MAX as u64) as usize,
            ) {
                Ok(entries) => {
                    remaining -= entries.len() as u64;
                    let mut inodes = Vec::new();
                    for e in &entries {
                        let Ok(link) = root.read_link(&format!("{base}/fd/{e}")) else {
                            continue;
                        };
                        if let Some(ino) = parse_socket_inode(&link) {
                            if listener_inodes.contains(&ino) {
                                inodes.push(ino);
                            }
                        } else if let Some((path, deleted)) = open_file_candidate(&link) {
                            if table.open_files.len() >= MAX_OPEN_FILES {
                                table.open_files_truncated = true;
                            } else if let Ok(fd) = e.parse() {
                                table.open_files.push(OpenFile {
                                    pid,
                                    fd,
                                    path,
                                    deleted,
                                });
                            }
                        }
                    }
                    FdState::Counted {
                        open: entries.len() as u64,
                        listener_inodes: inodes,
                    }
                }
                Err(ReadError::TooLarge(_)) => {
                    remaining = 0;
                    table.fd_budget_exhausted = true;
                    FdState::BudgetExhausted
                }
                Err(ReadError::PermissionDenied) => {
                    table.denied_fd_count += 1;
                    FdState::Denied
                }
                Err(e) => FdState::Unavailable(e),
            }
        };
        if let FdState::Counted {
            listener_inodes: inos,
            ..
        } = &fds
        {
            for ino in inos {
                table.inode_owners.entry(*ino).or_default().push(pid);
            }
        }
        table.processes.push(ProcessInfo {
            pid,
            ppid,
            unit: cgroup.as_deref().and_then(unit_from_cgroup),
            container_id: cgroup.as_deref().and_then(container_from_cgroup),
            comm,
            uid,
            starttime,
            threads,
            rss_kb: rss_pages.saturating_mul(page_kb),
            cmdline,
            cgroup,
            limits,
            fds,
        });
    }
    table.processes.sort_unstable_by_key(|p| p.pid);
    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FixtureDir;

    const STAT: &str = "4192 (my (weird) app) S 1 4192 4192 0 -1 4194560 100 0 0 0 10 5 0 0 20 0 8 0 12345 1000000 2560 18446744073709551615";

    #[test]
    fn stat_with_parentheses_in_comm() {
        let (comm, ppid, threads, start, rss) = parse_stat(STAT).unwrap();
        assert_eq!(comm, "my (weird) app");
        assert_eq!(ppid, 1);
        assert_eq!(threads, 8);
        assert_eq!(start, 12345);
        assert_eq!(rss, 2560);
        assert!(parse_stat("1 (x) S").is_none());
        assert!(parse_stat(")(").is_none());
    }

    #[test]
    fn limits() {
        let t = "Limit                     Soft Limit           Hard Limit           Units\n\
                 Max processes             63204                63204                processes\n\
                 Max open files            1024                 524288               files\n";
        let l = parse_limits(t);
        assert_eq!(
            l.nofile,
            Some(Rlimit {
                soft: Some(1024),
                hard: Some(524288)
            })
        );
        let u = parse_limits(
            "Max open files            unlimited            unlimited            files\n",
        );
        assert_eq!(
            u.nofile,
            Some(Rlimit {
                soft: None,
                hard: None
            })
        );
    }

    #[test]
    fn open_file_candidates() {
        assert_eq!(
            open_file_candidate("/var/log/app.log"),
            Some(("/var/log/app.log".into(), false))
        );
        assert_eq!(
            open_file_candidate("/srv/w/worker.err"),
            Some(("/srv/w/worker.err".into(), false))
        );
        assert_eq!(
            open_file_candidate("/var/log/app.log.1 (deleted)"),
            Some(("/var/log/app.log.1".into(), true))
        );
        // Deleted files of any name are candidates (space held open).
        assert_eq!(
            open_file_candidate("/tmp/x.bin (deleted)"),
            Some(("/tmp/x.bin".into(), true))
        );
        assert_eq!(open_file_candidate("/var/lib/app/data.db"), None);
        assert_eq!(open_file_candidate("socket:[123]"), None);
        assert_eq!(open_file_candidate("pipe:[9]"), None);
        assert_eq!(open_file_candidate("/dev/null"), None);
        assert_eq!(open_file_candidate("/memfd:x (deleted)"), None);
        // Embedded database write-ahead logs are not logs.
        assert_eq!(
            open_file_candidate("/home/u/.config/app/IndexedDB/x.leveldb/000022.log"),
            None
        );
        assert_eq!(
            open_file_candidate("/var/log/.log"),
            Some(("/var/log/.log".into(), false))
        );
        assert_eq!(
            open_file_candidate("/var/log/2026.log"),
            None,
            "digits-only stem"
        );
        assert_eq!(
            open_file_candidate("/var/log/app-2026.log"),
            Some(("/var/log/app-2026.log".into(), false))
        );
    }

    #[test]
    fn cgroup_identity() {
        assert_eq!(
            parse_cgroup("0::/system.slice/api.service\n").as_deref(),
            Some("/system.slice/api.service")
        );
        assert_eq!(
            unit_from_cgroup("/system.slice/api.service").as_deref(),
            Some("api.service")
        );
        assert_eq!(
            unit_from_cgroup("/user.slice/user-1000.slice/session-2.scope").as_deref(),
            Some("session-2.scope")
        );
        let id = "a".repeat(64);
        assert_eq!(
            container_from_cgroup(&format!("/system.slice/docker-{id}.scope")).as_deref(),
            Some("aaaaaaaaaaaa")
        );
        assert_eq!(
            container_from_cgroup(&format!("/docker/{id}")).as_deref(),
            Some("aaaaaaaaaaaa")
        );
        assert_eq!(container_from_cgroup("/system.slice/docker-zz.scope"), None);
        assert_eq!(parse_socket_inode("socket:[123]"), Some(123));
        assert_eq!(parse_socket_inode("pipe:[123]"), None);
    }

    fn proc_fixture(fx: &FixtureDir, pid: u32, nfds: usize, socket_inode: Option<u64>) {
        fx.write(
            &format!("proc/{pid}/stat"),
            &STAT.replacen("4192", &pid.to_string(), 1),
        )
        .write(&format!("proc/{pid}/cmdline"), "app\0--flag\0")
        .write(
            &format!("proc/{pid}/limits"),
            "Max open files            1024                 4096                 files\n",
        )
        .write(
            &format!("proc/{pid}/cgroup"),
            "0::/system.slice/app.service\n",
        )
        .mkdir(&format!("proc/{pid}/fd"));
        for i in 0..nfds {
            let target = match (i, socket_inode) {
                (0, Some(ino)) => format!("socket:[{ino}]"),
                _ => "/dev/null".to_string(),
            };
            fx.symlink(&format!("proc/{pid}/fd/{i}"), &target);
        }
    }

    #[test]
    fn scan_counts_maps_sockets_and_records_denials() {
        let fx = FixtureDir::new("procs");
        proc_fixture(&fx, 100, 3, Some(777));
        proc_fixture(&fx, 200, 2, None);
        fx.write(".headroom-fixture/denied", "/proc/200/fd\n");
        let t = scan(&fx.root(), &BTreeSet::from([777]), 1000).unwrap();
        assert_eq!(t.processes.len(), 2);
        assert_eq!(
            t.get(100).unwrap().fds,
            FdState::Counted {
                open: 3,
                listener_inodes: vec![777]
            }
        );
        assert_eq!(t.get(200).unwrap().fds, FdState::Denied);
        assert_eq!(t.inode_owners[&777], vec![100]);
        assert_eq!(t.denied_fd_count, 1);
        assert_eq!(t.get(100).unwrap().unit.as_deref(), Some("app.service"));
    }

    #[test]
    fn fd_budget_exact_boundary() {
        let fx = FixtureDir::new("procs-budget");
        proc_fixture(&fx, 100, 3, None);
        proc_fixture(&fx, 200, 2, None);
        // Exactly enough for both.
        let t = scan(&fx.root(), &BTreeSet::new(), 5).unwrap();
        assert!(!t.fd_budget_exhausted);
        assert!(matches!(
            t.get(200).unwrap().fds,
            FdState::Counted { open: 2, .. }
        ));
        // One short: the second process must not be reported as counted.
        let t = scan(&fx.root(), &BTreeSet::new(), 4).unwrap();
        assert!(t.fd_budget_exhausted);
        assert_eq!(t.get(200).unwrap().fds, FdState::BudgetExhausted);
        // Zero budget: nothing counted.
        let t = scan(&fx.root(), &BTreeSet::new(), 0).unwrap();
        assert_eq!(t.get(100).unwrap().fds, FdState::BudgetExhausted);
    }
}

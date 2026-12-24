//! Block I/O and filesystem rules: I/O pressure and device saturation,
//! queue scheduler, mount options, and space/inode exhaustion.

use crate::engine::registry::{Context, Domain, Rule, RuleMeta};
use crate::model::VirtKind;
use crate::model::{Action, Finding, Outcome, Remediation, Scope};
use crate::rules::cpu::{psi_share, psi_unavailable};
use crate::rules::{needs_window, pct, unreadable};
use crate::util::shell_quote;
use crate::util::{fmt_bytes, fmt_duration_ms, fmt_int};

pub static RULES: &[&dyn Rule] = &[&IoPressure, &Scheduler, &MountOptions, &Capacity, &FillRate];

/// Filesystems that hold no persistent data.
const PSEUDO_FS: [&str; 22] = [
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "tmpfs",
    "cgroup",
    "cgroup2",
    "securityfs",
    "pstore",
    "bpf",
    "debugfs",
    "tracefs",
    "configfs",
    "fusectl",
    "mqueue",
    "hugetlbfs",
    "autofs",
    "binfmt_misc",
    "efivarfs",
    "nsfs",
    "squashfs",
    "overlay",
];

struct IoPressure;

static IOPSI: RuleMeta = RuleMeta {
    id: "IO-001",
    domain: Domain::Io,
    title: "I/O pressure and device saturation",
    description: "Memory-independent I/O stall time from /proc/pressure/io, correlated with per-device \
                  utilization (share of time with I/O in flight) and average wait per completed request \
                  from /proc/diskstats deltas. High utilization alone is not saturation on NVMe/SSD \
                  (parallel queues); latency and stall time are.",
    criteria: &[
        "confirmed_issue: io PSI full >= 10% (all non-idle tasks stalled on I/O)",
        "structural_risk: io PSI some >= 10%, or a device averages >= 50 ms per I/O on SSD / >= 100 ms on rotational media",
        "healthy: otherwise",
    ],
    sources: &[
        "/proc/pressure/io",
        "/proc/diskstats",
        "/sys/block/*/queue/rotational",
    ],
    privileges: None,
    needs_window: true,
    references: &[
        "https://docs.kernel.org/accounting/psi.html",
        "https://docs.kernel.org/admin-guide/iostats.html",
    ],
};

impl Rule for IoPressure {
    fn meta(&self) -> &'static RuleMeta {
        &IOPSI
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = IOPSI.id;
        if !ctx.windowed() {
            return vec![needs_window(id, Scope::Host, "I/O pressure")];
        }
        let o = ctx.observation;
        let mut out = Vec::new();
        let (some, full) = if psi_unavailable(ctx, "io").is_some() {
            (None, None)
        } else {
            (psi_share(ctx, "io", "some"), psi_share(ctx, "io", "full"))
        };
        let ms = o.duration_ms.max(1) as f64;
        let mut slow = Vec::new();
        for d in ctx.inventory.devices.iter().filter(|d| !d.stacked) {
            let k = |f: &str| o.delta(&format!("disk.{}.{f}", d.name));
            let (Some(io_ms), Some(r), Some(w)) = (k("io_ms"), k("reads"), k("writes")) else {
                continue;
            };
            let ios = r.saturating_add(w);
            let util = pct(io_ms as f64, ms).min(100.0);
            let wait = if ios > 0 {
                k("read_ms")
                    .unwrap_or(0)
                    .saturating_add(k("write_ms").unwrap_or(0)) as f64
                    / ios as f64
            } else {
                0.0
            };
            let limit = if d.rotational == Some(true) {
                100.0
            } else {
                50.0
            };
            let mut f = Finding::new(
                id,
                Outcome::Healthy,
                Scope::Device {
                    name: d.name.clone(),
                },
                format!("{}: {util:.0}% busy, {wait:.1} ms/IO", d.name),
            )
            .evidence(
                "utilization",
                format!("{util:.0}%"),
                "/proc/diskstats io_ticks",
            )
            .evidence(
                "average wait",
                format!("{wait:.1} ms over {} IOs", fmt_int(ios)),
                "/proc/diskstats",
            );
            if ios >= 10 && wait >= limit {
                f.outcome = Outcome::StructuralRisk;
                f.title = format!("{}: {wait:.0} ms average I/O latency", d.name);
                slow.push(d.name.clone());
            }
            out.push(f);
        }
        let mut h = Finding::new(
            id,
            Outcome::Healthy,
            Scope::Host,
            "I/O pressure: no significant stalls",
        );
        if let Some(s) = some {
            h = h.evidence("psi io some", format!("{s:.1}%"), "/proc/pressure/io");
        }
        if let Some(fv) = full {
            h = h.evidence("psi io full", format!("{fv:.1}%"), "/proc/pressure/io");
        }
        if full.is_some_and(|v| v >= 10.0) {
            h.outcome = Outcome::ConfirmedIssue;
            h.title = format!(
                "I/O stalls: all active tasks blocked on I/O {:.1}% of the time",
                full.unwrap_or(0.0)
            );
        } else if some.is_some_and(|v| v >= 10.0) {
            h.outcome = Outcome::StructuralRisk;
            h.title = format!(
                "I/O pressure: some tasks stalled on I/O {:.1}% of the time",
                some.unwrap_or(0.0)
            );
        } else if some.is_none() {
            h.outcome = Outcome::InsufficientData;
            h.title = "I/O PSI unavailable".into();
        }
        if h.outcome.is_actionable() {
            h = h.detail(if slow.is_empty() {
                "Tasks are waiting on storage. On a VM or network volume, the provider's IOPS/throughput cap is a common cause and is only visible outside the guest."
            } else {
                "Tasks are waiting on storage and the devices listed separately show high per-request latency."
            });
        }
        out.insert(0, h);
        out
    }
}

struct Scheduler;

static SCHED: RuleMeta = RuleMeta {
    id: "IO-002",
    domain: Domain::Io,
    title: "Block I/O scheduler matched to the device",
    description: "On NVMe and paravirtual devices (fast, deep or host-scheduled queues) `none` avoids \
                  per-request scheduling overhead; `bfq` adds noticeable CPU cost on them. On rotational \
                  disks a scheduler (`mq-deadline`/`bfq`) protects reads from write starvation.",
    criteria: &[
        "structural_risk: bfq on a non-rotational device, or none on a rotational device (bare metal only)",
        "healthy: otherwise; in a VM guest `none` is healthy regardless of the emulated rotational flag",
    ],
    sources: &[
        "/sys/block/*/queue/scheduler",
        "/sys/block/*/queue/rotational",
    ],
    privileges: None,
    needs_window: false,
    references: &[
        "https://docs.kernel.org/block/index.html",
        "https://docs.kernel.org/block/bfq-iosched.html",
    ],
};

impl Rule for Scheduler {
    fn meta(&self) -> &'static RuleMeta {
        &SCHED
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = SCHED.id;
        let in_vm = ctx.host.virtualization.kind == VirtKind::VirtualMachine;
        let mut out = Vec::new();
        for d in ctx.inventory.devices.iter().filter(|d| !d.stacked) {
            let (Some(s), Some(rot)) = (d.scheduler.as_deref(), d.rotational) else {
                continue;
            };
            let scope = Scope::Device {
                name: d.name.clone(),
            };
            let kind = if rot { "rotational" } else { "non-rotational" };
            let mut f = Finding::new(
                id,
                Outcome::Healthy,
                scope,
                format!("{}: scheduler {s} ({kind})", d.name),
            )
            .evidence("scheduler", s, "/sys/block/<dev>/queue/scheduler")
            .evidence(
                "rotational",
                if rot { "1" } else { "0" },
                "/sys/block/<dev>/queue/rotational",
            );
            let want = match (rot, s) {
                (false, "bfq") => Some(if d.available_schedulers.iter().any(|a| a == "none") {
                    "none"
                } else {
                    "mq-deadline"
                }),
                // In a VM guest the rotational flag describes the emulated
                // disk, not the backing storage, and the hypervisor already
                // schedules I/O: `none` is the usual guest recommendation.
                (true, "none") if in_vm => None,
                (true, "none") if d.available_schedulers.iter().any(|a| a == "mq-deadline") => {
                    Some("mq-deadline")
                }
                _ => None,
            };
            if let Some(want) = want {
                f.outcome = Outcome::StructuralRisk;
                f.title = format!("{}: {s} scheduler on a {kind} device", d.name);
                f = f.remediation(Remediation {
                    summary: format!("Use the {want} scheduler on {}", d.name),
                    why: if rot { "Without a scheduler, a stream of writes can starve reads on a spinning disk.".into() } else { "BFQ's per-process fairness costs CPU per request and limits IOPS on fast devices.".into() },
                    side_effects: vec!["Takes effect immediately for new requests; no remount needed.".into()],
                    restart: None,
                    actions: vec![Action::AppSetting { description: format!("Runtime: `echo {want} > /sys/block/{}/queue/scheduler`. Persist with a udev rule, e.g. /etc/udev/rules.d/60-io-scheduler.rules: `ACTION==\"add|change\", KERNEL==\"{}\", ATTR{{queue/scheduler}}=\"{want}\"`.", d.name, d.name) }],
                    verify: vec![format!("cat {}", shell_quote(&format!("/sys/block/{}/queue/scheduler", d.name)))],
                });
            }
            if in_vm && rot && s == "none" {
                f = f.note("Virtual disk: the rotational flag reflects the emulated device; the hypervisor schedules I/O on the real storage, so `none` is appropriate in the guest.");
            }
            out.push(f);
        }
        if out.is_empty() {
            out.push(Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "No block devices with a configurable scheduler",
            ));
        }
        out
    }
}

struct MountOptions;

static MOUNTOPT: RuleMeta = RuleMeta {
    id: "IO-003",
    domain: Domain::Io,
    title: "Access-time updates on data filesystems",
    description: "`strictatime` writes inode metadata on every read. The default `relatime` limits this \
                  to once a day and is fine for most workloads; `noatime` removes it entirely and is \
                  recommended by several databases for their data volumes. Only strictatime is flagged.",
    criteria: &[
        "structural_risk: a persistent filesystem is mounted with strictatime",
        "healthy: relatime or noatime",
    ],
    sources: &["/proc/self/mountinfo"],
    privileges: None,
    needs_window: false,
    references: &["mount(8) atime options"],
};

impl Rule for MountOptions {
    fn meta(&self) -> &'static RuleMeta {
        &MOUNTOPT
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = MOUNTOPT.id;
        let mounts = match &ctx.inventory.mounts {
            Ok(m) => m,
            Err(e) => return vec![unreadable(id, Scope::Host, "mount table", e)],
        };
        let data: Vec<_> = mounts
            .iter()
            .filter(|m| !PSEUDO_FS.contains(&m.fstype.as_str()) && m.source.starts_with('/'))
            .collect();
        let strict: Vec<_> = data
            .iter()
            .filter(|m| m.options.iter().any(|o| o == "strictatime"))
            .collect();
        if strict.is_empty() {
            return vec![Finding::new(
                id,
                Outcome::Healthy,
                Scope::Host,
                format!("{} data filesystems use relatime/noatime", data.len()),
            )];
        }
        strict
            .into_iter()
            .map(|m| {
                Finding::new(id, Outcome::StructuralRisk, Scope::Mount { path: m.mount_point.clone() }, format!("{} mounted with strictatime", m.mount_point))
                    .evidence("options", m.options.join(","), "/proc/self/mountinfo")
                    .remediation(Remediation {
                        summary: format!("Stop per-read metadata writes on {}", m.mount_point),
                        why: "Every file read becomes a metadata write.".into(),
                        side_effects: vec!["Tools relying on exact access times (some mail clients, tmp cleaners) see stale atimes.".into()],
                        restart: None,
                        actions: vec![Action::AppSetting { description: format!("Replace strictatime with noatime (or relatime) in /etc/fstab for {}, then `mount -o remount,noatime {}`.", m.mount_point, m.mount_point) }],
                        verify: vec![format!("findmnt -no OPTIONS {}", shell_quote(&m.mount_point))],
                    })
            })
            .collect()
    }
}

struct Capacity;

static CAPACITY: RuleMeta = RuleMeta {
    id: "IO-004",
    domain: Domain::Io,
    title: "Filesystem space and inode exhaustion",
    description: "Space and inodes available to unprivileged writers (statvfs f_bavail / f_ffree) on \
                  persistent filesystems.",
    criteria: &[
        "confirmed_issue: >= 98% of space or inodes used, or >= 90% space with < 1 GiB available",
        "structural_risk: >= 90% of space or inodes used, or >= 80% space with < 5 GiB available",
        "healthy: otherwise (a percentage alone is not a risk when tens of GiB remain)",
    ],
    sources: &["/proc/self/mountinfo", "statvfs(3)"],
    privileges: None,
    needs_window: false,
    references: &["statvfs(3)", "df(1)"],
};

impl Rule for Capacity {
    fn meta(&self) -> &'static RuleMeta {
        &CAPACITY
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = CAPACITY.id;
        let mounts = match &ctx.inventory.mounts {
            Ok(m) => m,
            Err(e) => return vec![unreadable(id, Scope::Host, "mount table", e)],
        };
        let mut out = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for m in mounts
            .iter()
            .filter(|m| !PSEUDO_FS.contains(&m.fstype.as_str()) && m.source.starts_with('/'))
        {
            // Bind mounts of the same device repeat the same numbers.
            if !seen.insert(m.source.clone()) {
                continue;
            }
            let scope = Scope::Mount {
                path: m.mount_point.clone(),
            };
            let u = match &m.usage {
                Ok(u) => u,
                Err(e) => {
                    out.push(unreadable(
                        id,
                        scope,
                        &format!("statvfs({})", m.mount_point),
                        e,
                    ));
                    continue;
                }
            };
            if u.blocks == 0 {
                continue;
            }
            // Used share as seen by unprivileged writers: used / (used + avail).
            let used_blocks = u.blocks.saturating_sub(u.bfree);
            let space = pct(
                used_blocks as f64,
                used_blocks.saturating_add(u.bavail) as f64,
            );
            let inodes = if u.files > 0 {
                pct(u.files.saturating_sub(u.ffree) as f64, u.files as f64)
            } else {
                0.0
            };
            let worst = space.max(inodes);
            let outcome = capacity_outcome(space, inodes, u.bavail.saturating_mul(u.frsize));
            let what = if inodes > space { "inodes" } else { "space" };
            let mut f = Finding::new(
                id,
                outcome,
                scope,
                format!("{}: {worst:.0}% {what} used", m.mount_point),
            )
            .evidence(
                "space",
                format!(
                    "{space:.0}% used, {} free",
                    fmt_bytes(u.bavail.saturating_mul(u.frsize))
                ),
                "statvfs",
            )
            .evidence(
                "inodes",
                if u.files > 0 {
                    format!("{inodes:.0}% used, {} free", fmt_int(u.ffree))
                } else {
                    "not reported".into()
                },
                "statvfs",
            );
            if outcome.is_actionable() {
                f = f.detail(if what == "inodes" {
                    "The filesystem is running out of inodes: writes fail with ENOSPC even though space remains. Usually caused by millions of small files (sessions, caches, mail queues)."
                } else {
                    "When full, writes fail with ENOSPC: databases stop accepting writes and logs are lost."
                });
                // Name the largest known logs on this filesystem: they are
                // the usual cause and the first thing to check.
                let mut logs: Vec<_> = ctx
                    .inventory
                    .logs
                    .tracked
                    .iter()
                    .filter(|l| l.mount.as_deref() == Some(m.mount_point.as_str()) && l.size > 0)
                    .collect();
                logs.sort_by_key(|l| std::cmp::Reverse(l.size));
                for l in logs.iter().take(3) {
                    f = f.evidence(
                        format!("largest log: {}", l.path),
                        fmt_bytes(l.size),
                        if l.rotation.is_empty() {
                            "no rotation found (LOG-001)"
                        } else {
                            "rotated (see LOG-005)"
                        },
                    );
                }
                let mp = shell_quote(&m.mount_point);
                let mut actions = vec![Action::AppSetting {
                    description: format!(
                        "Find what uses the space: `sudo du -xh --max-depth=2 {mp} | sort -h | tail -20`. \
                         The largest logs listed in this finding are handled by the LOG-001/LOG-005 steps of this plan."
                    ),
                }];
                if m.source.starts_with("/dev/mapper/") {
                    actions.push(Action::AppSetting {
                        description: format!(
                            "{} is an LVM/device-mapper volume: if its volume group has free space (`sudo vgs`), \
                             grow it online with `sudo lvextend -r -L +5G {}`.",
                            m.mount_point,
                            shell_quote(&m.source)
                        ),
                    });
                }
                f = f.remediation(Remediation {
                    summary: format!("Free space on {}", m.mount_point),
                    why: "Every writer on this filesystem fails once it is full; the space must be freed or the filesystem grown.".into(),
                    side_effects: vec!["[RISK] Deleting or truncating files loses their data: check what they are first.".into()],
                    restart: None,
                    actions,
                    verify: vec![format!("df -h {mp}")],
                });
            }
            out.push(f);
        }
        if out.is_empty() {
            out.push(Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "No persistent filesystems found",
            ));
        }
        out
    }
}

const GIB: u64 = 1 << 30;

/// Space thresholds combine the used share with the absolute space left:
/// 86% of a 500 GiB volume still leaves weeks of headroom, while 82% of a
/// 20 GiB volume does not.
pub(crate) fn capacity_outcome(space_pct: f64, inode_pct: f64, avail_bytes: u64) -> Outcome {
    if space_pct >= 98.0 || inode_pct >= 98.0 || (space_pct >= 90.0 && avail_bytes < GIB) {
        Outcome::ConfirmedIssue
    } else if space_pct >= 90.0 || inode_pct >= 90.0 || (space_pct >= 80.0 && avail_bytes < 5 * GIB)
    {
        Outcome::StructuralRisk
    } else {
        Outcome::Healthy
    }
}

struct FillRate;

/// Horizon within which a filling filesystem is urgent.
const FILL_HORIZON_S: f64 = 24.0 * 3600.0;

static FILL: RuleMeta = RuleMeta {
    id: "IO-005",
    domain: Domain::Io,
    title: "Filesystem fill rate",
    description: "Measures how fast each real filesystem's free space shrinks during the window, \
                  whatever the cause, and reports only urgency: normal data growth is not a finding.",
    criteria: &[
        "confirmed_issue: at the rate observed over >= 10 min the filesystem fills within 24 h",
        "probable_issue: the same over a shorter window",
        "healthy: free space stable, growing, or lasting beyond 24 h",
        "insufficient_data: no observation window",
    ],
    sources: &["statvfs(2) on each mount point, sampled every interval"],
    privileges: None,
    needs_window: true,
    references: &["statvfs(3)"],
};

/// Bytes per second at which free space shrank and the seconds left, from
/// the first and last sample of the window. `None` when space did not shrink.
pub fn fill_rate(first_avail: f64, last_avail: f64, window_s: f64) -> Option<(f64, f64)> {
    if window_s <= 0.0 || last_avail >= first_avail {
        return None;
    }
    let rate = (first_avail - last_avail) / window_s;
    Some((rate, last_avail.max(0.0) / rate))
}

impl Rule for FillRate {
    fn meta(&self) -> &'static RuleMeta {
        &FILL
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = FILL.id;
        if !ctx.windowed() {
            return vec![needs_window(id, Scope::Host, "filesystem fill rate")];
        }
        let window_ms = ctx.observation.duration_ms.max(1);
        let window_s = window_ms as f64 / 1000.0;
        let mut out = Vec::new();
        let mut checked = 0;
        for mount in &ctx.inventory.logs.filesystems {
            let Some(g) = ctx
                .observation
                .gauge(&crate::collectors::logs::fs_key(mount))
            else {
                continue;
            };
            checked += 1;
            let Some((rate, left)) = fill_rate(g.first, g.last, window_s) else {
                continue;
            };
            if left > FILL_HORIZON_S {
                continue;
            }
            let outcome = if window_ms >= crate::rules::log::CONFIRM_WINDOW_MS {
                Outcome::ConfirmedIssue
            } else {
                Outcome::ProbableIssue
            };
            let mut f = Finding::new(
                id,
                outcome,
                Scope::Mount {
                    path: mount.clone(),
                },
                format!(
                    "{mount} fills in about {} at the observed rate",
                    fmt_duration_ms((left * 1000.0) as u64)
                ),
            )
            .detail("When it is full, every writer on this filesystem fails at once.")
            .evidence(
                "free space",
                fmt_bytes(g.last as u64),
                format!("statvfs({mount})"),
            )
            .evidence(
                "shrinking by",
                format!(
                    "{}/s over {}",
                    fmt_bytes(rate as u64),
                    fmt_duration_ms(window_ms)
                ),
                format!("statvfs({mount})"),
            );
            let causes: Vec<&str> = ctx
                .inventory
                .logs
                .tracked
                .iter()
                .filter(|l| l.mount.as_deref() == Some(mount.as_str()) && l.rotation.is_empty())
                .map(|l| l.path.as_str())
                .take(3)
                .collect();
            if !causes.is_empty() {
                f = f.note(format!(
                    "Unrotated logs on this filesystem (see LOG-001): {}",
                    causes.join(", ")
                ));
            }
            if outcome == Outcome::ProbableIssue {
                f = f.note("Short window: confirm with `headroom watch --duration 1h`.");
            }
            out.push(f);
        }
        if out.is_empty() {
            // A filesystem that is already full cannot shrink further, so
            // "nothing fills" must not read as "all is well" for it.
            let full: Vec<String> = ctx
                .inventory
                .mounts
                .as_ref()
                .map(|ms| {
                    ms.iter()
                        .filter_map(|m| {
                            let u = m.usage.as_ref().ok()?;
                            let used = u.blocks.saturating_sub(u.bfree);
                            let pctv = pct(used as f64, used.saturating_add(u.bavail) as f64);
                            (capacity_outcome(pctv, 0.0, u.bavail.saturating_mul(u.frsize))
                                == Outcome::ConfirmedIssue)
                                .then(|| m.mount_point.clone())
                        })
                        .collect()
                })
                .unwrap_or_default();
            let title = if full.is_empty() {
                "No filesystem fills within 24 hours".to_string()
            } else {
                format!(
                    "No other filesystem fills within 24 hours ({} already full, see IO-004)",
                    full.join(", ")
                )
            };
            out.push(
                Finding::new(id, Outcome::Healthy, Scope::Host, title).evidence(
                    "filesystems measured",
                    checked.to_string(),
                    "statvfs",
                ),
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn scheduler_rotational_none_depends_on_platform() {
        let mut k = Kit::new();
        k.inv.devices = vec![dev("sda", true, "none")];
        k.host.virtualization.kind = VirtKind::BareMetal;
        assert_eq!(k.run(&Scheduler)[0].outcome, Outcome::StructuralRisk);
        k.host.virtualization.kind = VirtKind::VirtualMachine;
        let f = k.run(&Scheduler);
        assert_eq!(f[0].outcome, Outcome::Healthy);
        assert!(!f[0].notes.is_empty());
        // bfq on a non-rotational virtual disk is still flagged.
        k.inv.devices = vec![dev("vda", false, "bfq")];
        assert_eq!(k.run(&Scheduler)[0].outcome, Outcome::StructuralRisk);
    }

    use super::*;
    use crate::collectors::block::{BlockDevice, FsUsage, Mount};
    use crate::rules::testkit::Kit;

    fn dev(name: &str, rot: bool, sched: &str) -> BlockDevice {
        BlockDevice {
            name: name.into(),
            rotational: Some(rot),
            scheduler: Some(sched.into()),
            available_schedulers: vec!["none".into(), "mq-deadline".into(), "bfq".into()],
            nr_requests: None,
            stacked: false,
        }
    }

    fn mount(
        mp: &str,
        opts: &str,
        blocks: u64,
        bfree: u64,
        bavail: u64,
        files: u64,
        ffree: u64,
    ) -> Mount {
        Mount {
            mount_point: mp.into(),
            source: format!("/dev/{}", mp.len()),
            fstype: "ext4".into(),
            options: opts.split(',').map(Into::into).collect(),
            usage: Ok(FsUsage {
                blocks,
                bfree,
                bavail,
                frsize: 4096,
                files,
                ffree,
            }),
        }
    }

    #[test]
    fn scheduler() {
        let mut k = Kit::new();
        k.inv.devices = vec![
            dev("nvme0n1", false, "bfq"),
            dev("sda", true, "none"),
            dev("vda", false, "none"),
        ];
        let f = k.run(&Scheduler);
        assert_eq!(
            f.iter().map(|f| f.outcome).collect::<Vec<_>>(),
            vec![
                Outcome::StructuralRisk,
                Outcome::StructuralRisk,
                Outcome::Healthy
            ]
        );
    }

    #[test]
    fn capacity_thresholds_boundaries() {
        use Outcome::*;
        let big = 60 * GIB;
        assert_eq!(
            capacity_outcome(86.0, 24.0, big),
            Healthy,
            "86% with 60 GiB free is not a risk"
        );
        assert_eq!(capacity_outcome(89.9, 0.0, big), Healthy);
        assert_eq!(capacity_outcome(90.0, 0.0, big), StructuralRisk);
        assert_eq!(capacity_outcome(97.9, 0.0, big), StructuralRisk);
        assert_eq!(capacity_outcome(98.0, 0.0, big), ConfirmedIssue);
        assert_eq!(capacity_outcome(79.9, 0.0, GIB), Healthy);
        assert_eq!(capacity_outcome(80.0, 0.0, 5 * GIB - 1), StructuralRisk);
        assert_eq!(capacity_outcome(80.0, 0.0, 5 * GIB), Healthy);
        assert_eq!(capacity_outcome(90.0, 0.0, GIB - 1), ConfirmedIssue);
        assert_eq!(capacity_outcome(90.0, 0.0, GIB), StructuralRisk);
        assert_eq!(capacity_outcome(10.0, 90.0, big), StructuralRisk, "inodes");
        assert_eq!(capacity_outcome(10.0, 98.0, big), ConfirmedIssue, "inodes");
    }

    #[test]
    fn capacity_counts_reserved_blocks() {
        let mut k = Kit::new();
        // 100 blocks, 10 free but only 4 available to users -> 96/100 = 96%.
        k.inv.mounts = Ok(vec![
            mount("/", "rw,relatime", 100, 10, 4, 1000, 900),
            mount("/data", "rw,strictatime", 100, 50, 50, 1000, 10),
        ]);
        let f = k.run(&Capacity);
        assert_eq!(f[0].outcome, Outcome::ConfirmedIssue);
        assert_eq!(f[1].outcome, Outcome::ConfirmedIssue);
        assert!(f[1].title.contains("inodes"));
        let m = k.run(&MountOptions);
        assert_eq!((m.len(), m[0].outcome), (1, Outcome::StructuralRisk));
    }

    #[test]
    fn io_pressure_and_latency() {
        let mut k = Kit::new();
        k.inv.devices = vec![dev("sda", true, "mq-deadline")];
        k.window(
            10,
            &[
                ("psi.io.some.total", 0, 0),
                ("psi.io.full.total", 0, 2_000_000),
                ("disk.sda.io_ms", 0, 9000),
                ("disk.sda.reads", 0, 50),
                ("disk.sda.writes", 0, 50),
                ("disk.sda.read_ms", 0, 6000),
                ("disk.sda.write_ms", 0, 6000),
            ],
            &[],
        );
        let f = k.run(&IoPressure);
        assert_eq!(f[0].outcome, Outcome::ConfirmedIssue);
        assert_eq!(f[1].outcome, Outcome::StructuralRisk); // 120 ms/IO
    }

    #[test]
    fn fill_rate_boundaries() {
        assert_eq!(fill_rate(100.0, 100.0, 10.0), None, "stable");
        assert_eq!(fill_rate(100.0, 120.0, 10.0), None, "freed space");
        assert_eq!(fill_rate(100.0, 90.0, 0.0), None, "no window");
        assert_eq!(fill_rate(100.0, 90.0, 10.0), Some((1.0, 90.0)));
        assert_eq!(fill_rate(100.0, 0.0, 10.0), Some((10.0, 0.0)));
    }

    #[test]
    fn fill_rate_outcomes() {
        use crate::collectors::logs::fs_key;
        let mut k = Kit::new();
        k.inv.logs.filesystems = vec!["/data".into()];
        let key = fs_key("/data");
        // Shrinking 1 byte/s; `left` bytes remain at the end of the window.
        let mut run = |secs: u64, left: f64| {
            let k2 = key.as_str();
            k.samples(&[
                (0, &[], &[(k2, left + secs as f64)]),
                (secs, &[], &[(k2, left)]),
            ]);
            k.run(&FillRate)[0].outcome
        };
        assert_eq!(run(600, 86_400.0), Outcome::ConfirmedIssue, "exactly 24 h");
        assert_eq!(run(600, 86_401.0), Outcome::Healthy, "24 h + 1 s");
        assert_eq!(run(600, 0.0), Outcome::ConfirmedIssue, "already full");
        let short = run(599, 86_400.0);
        assert_eq!(short, Outcome::ProbableIssue, "window 1 s short of 10 min");
    }
}

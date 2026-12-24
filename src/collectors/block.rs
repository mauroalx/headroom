//! Block devices and filesystems: `/proc/diskstats`, `/sys/block/*/queue`,
//! `/proc/self/mountinfo` and `statvfs`.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::model::Sample;
use crate::sysroot::{ReadError, Sysroot};

/// `/proc/diskstats` fields recorded (1-based after major/minor/name).
pub const DISKSTAT_FIELDS: [(&str, usize); 7] = [
    ("reads", 0),
    ("read_ms", 3),
    ("writes", 4),
    ("write_ms", 7),
    ("in_flight", 8),
    ("io_ms", 9),
    ("weighted_ms", 10),
];

#[derive(Debug, Clone, Default, PartialEq)]
pub struct BlockDevice {
    pub name: String,
    pub rotational: Option<bool>,
    pub scheduler: Option<String>,
    pub available_schedulers: Vec<String>,
    pub nr_requests: Option<u64>,
    /// Device-mapper / md / loop style stacked or virtual device.
    pub stacked: bool,
}

fn is_ignored_device(name: &str) -> bool {
    name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("zram")
        || name.starts_with("sr")
}

pub fn devices(root: &Sysroot) -> Vec<BlockDevice> {
    let Ok(names) = root.read_dir_names("/sys/block", 65_536) else {
        return Vec::new();
    };
    names
        .into_iter()
        .filter(|n| !is_ignored_device(n))
        .map(|name| {
            let q = format!("/sys/block/{name}/queue");
            let sched_raw = root.read_trimmed(&format!("{q}/scheduler")).ok();
            BlockDevice {
                rotational: root
                    .read_u64(&format!("{q}/rotational"))
                    .ok()
                    .map(|v| v == 1),
                scheduler: sched_raw.as_deref().and_then(super::memory::bracketed),
                available_schedulers: sched_raw
                    .map(|s| {
                        s.split_whitespace()
                            .map(|t| t.trim_matches(['[', ']']).to_string())
                            .collect()
                    })
                    .unwrap_or_default(),
                nr_requests: root.read_u64(&format!("{q}/nr_requests")).ok(),
                stacked: name.starts_with("dm-") || name.starts_with("md"),
                name,
            }
        })
        .collect()
}

pub fn parse_diskstats(text: &str) -> BTreeMap<String, Vec<u64>> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 14 {
            continue;
        }
        let vals: Option<Vec<u64>> = toks[3..].iter().map(|t| t.parse().ok()).collect();
        if let Some(v) = vals {
            out.insert(toks[2].to_string(), v);
        }
    }
    out
}

pub fn sample(root: &Sysroot, devices: &[String], s: &mut Sample) {
    if devices.is_empty() {
        return;
    }
    match root.read("/proc/diskstats") {
        Ok(text) => {
            let all = parse_diskstats(&text);
            for d in devices {
                let Some(v) = all.get(d) else { continue };
                for (f, idx) in DISKSTAT_FIELDS {
                    let Some(val) = v.get(idx) else { continue };
                    if f == "in_flight" {
                        s.gauges.insert(format!("disk.{d}.{f}"), *val as f64);
                    } else {
                        s.counters.insert(format!("disk.{d}.{f}"), *val);
                    }
                }
            }
        }
        Err(e) => {
            s.unavailable.insert("/proc/diskstats".into(), e);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct FsUsage {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub frsize: u64,
    pub files: u64,
    pub ffree: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Mount {
    pub mount_point: String,
    pub source: String,
    pub fstype: String,
    pub options: Vec<String>,
    pub usage: Result<FsUsage, ReadError>,
}

const PSEUDO_FS: [&str; 26] = [
    "proc",
    "sysfs",
    "devpts",
    "tmpfs",
    "devtmpfs",
    "cgroup",
    "cgroup2",
    "securityfs",
    "debugfs",
    "tracefs",
    "pstore",
    "bpf",
    "mqueue",
    "hugetlbfs",
    "configfs",
    "fusectl",
    "autofs",
    "binfmt_misc",
    "nsfs",
    "squashfs",
    "efivarfs",
    "ramfs",
    "rpc_pipefs",
    "overlay",
    "nfsd",
    "selinuxfs",
];

/// Undoes the octal escaping (`\040`) used in mountinfo.
pub fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 4 <= b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = (b[i + 1] - b'0') as u32 * 64
                + (b[i + 2] - b'0') as u32 * 8
                + (b[i + 3] - b'0') as u32;
            if let Ok(v) = u8::try_from(v) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses `/proc/self/mountinfo`, keeping block-backed and network filesystems.
pub fn parse_mountinfo(text: &str) -> Vec<(String, String, String, Vec<String>)> {
    mountinfo_entries(text)
        .filter(|(_, _, fstype, _)| {
            !PSEUDO_FS.contains(&fstype.as_str()) && !fstype.starts_with("fuse.")
        })
        .collect()
}

/// Every well-formed `/proc/self/mountinfo` line as `(mount point, source,
/// fstype, mount options followed by superblock options)`, pseudo
/// filesystems included.
pub fn mountinfo_entries(
    text: &str,
) -> impl Iterator<Item = (String, String, String, Vec<String>)> + '_ {
    text.lines().filter_map(|line| {
        let (left, right) = line.split_once(" - ")?;
        let l: Vec<&str> = left.split_whitespace().collect();
        let r: Vec<&str> = right.split_whitespace().collect();
        if l.len() < 6 || r.len() < 3 {
            return None;
        }
        let mut opts: Vec<String> = l[5].split(',').map(str::to_string).collect();
        opts.extend(r[2].split(',').map(str::to_string));
        Some((
            unescape_mount(l[4]),
            unescape_mount(r[1]),
            r[0].to_string(),
            opts,
        ))
    })
}

fn statvfs_live(path: &std::path::Path) -> Result<FsUsage, ReadError> {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| ReadError::Io("path contains NUL".into()))?;
    // SAFETY: statvfs is plain data; zeroed is valid and the call fills it.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: c is a valid NUL-terminated path and st a valid out-pointer.
    let rc = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(ReadError::from_io(&std::io::Error::last_os_error()));
    }
    Ok(FsUsage {
        blocks: st.f_blocks as u64,
        bfree: st.f_bfree as u64,
        bavail: st.f_bavail as u64,
        frsize: st.f_frsize as u64,
        files: st.f_files as u64,
        ffree: st.f_ffree as u64,
    })
}

/// `statvfs` of a mount point (fixture: `.headroom-fixture/statvfs.json`).
pub fn statvfs(root: &Sysroot, mount_point: &str) -> Result<FsUsage, ReadError> {
    if root.is_host() {
        return statvfs_live(&root.path(mount_point));
    }
    match root.fixture_json::<BTreeMap<String, FsUsage>>("statvfs.json") {
        Some(Ok(m)) => m.get(mount_point).cloned().ok_or(ReadError::NotFound),
        Some(Err(e)) => Err(e),
        None => Err(ReadError::NotFound),
    }
}

impl FsUsage {
    /// Bytes available to unprivileged writers.
    pub fn avail_bytes(&self) -> u64 {
        self.bavail.saturating_mul(self.frsize)
    }

    /// Total size in bytes.
    pub fn size_bytes(&self) -> u64 {
        self.blocks.saturating_mul(self.frsize)
    }
}

pub fn mounts(root: &Sysroot) -> Result<Vec<Mount>, ReadError> {
    let text = root.read("/proc/self/mountinfo")?;
    let fixture_usage: Option<BTreeMap<String, FsUsage>> = root
        .fixture_json::<BTreeMap<String, FsUsage>>("statvfs.json")
        .and_then(Result::ok);
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for (mp, source, fstype, options) in parse_mountinfo(&text) {
        if !seen.insert(mp.clone()) {
            continue; // over-mounted paths: report once
        }
        let usage = if root.is_host() {
            statvfs_live(&root.path(&mp))
        } else {
            fixture_usage
                .as_ref()
                .and_then(|m| m.get(&mp).cloned())
                .ok_or(ReadError::NotFound)
        };
        out.push(Mount {
            mount_point: mp,
            source,
            fstype,
            options,
            usage,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_filters_pseudo_and_unescapes() {
        let t = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,errors=remount-ro\n\
                 23 22 0:5 / /proc rw - proc proc rw\n\
                 24 22 8:2 / /srv/my\\040data rw,noatime - xfs /dev/sdb1 rw\n\
                 25 22 0:50 / /snap/x ro - squashfs /dev/loop0 ro\n\
                 garbage\n";
        let m = parse_mountinfo(t);
        assert_eq!(m.len(), 2);
        assert_eq!(m[1].0, "/srv/my data");
        assert!(m[1].3.contains(&"noatime".to_string()));
    }

    #[test]
    fn unescape_edges() {
        assert_eq!(unescape_mount("a\\040b"), "a b");
        assert_eq!(unescape_mount("trailing\\"), "trailing\\");
        assert_eq!(unescape_mount("bad\\9zz"), "bad\\9zz");
        assert_eq!(unescape_mount(""), "");
    }

    #[test]
    fn diskstats() {
        let t = " 259 0 nvme0n1 100 0 800 50 200 0 1600 70 3 90 120 0 0 0 0\n 7 0 loop0 1 2\n";
        let d = parse_diskstats(t);
        assert_eq!(d["nvme0n1"][9], 90);
        assert!(!d.contains_key("loop0"));
    }
}

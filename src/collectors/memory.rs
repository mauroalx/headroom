//! Memory counters: `/proc/meminfo`, `/proc/vmstat`, THP settings.

use crate::model::Sample;
use crate::sysroot::Sysroot;
use crate::util::parse_colon_numbers;

/// `/proc/meminfo` keys recorded as gauges (values in kB, HugePages counts).
pub const MEMINFO_KEYS: [&str; 16] = [
    "MemTotal",
    "MemFree",
    "MemAvailable",
    "Buffers",
    "Cached",
    "SwapTotal",
    "SwapFree",
    "Committed_AS",
    "CommitLimit",
    "AnonHugePages",
    "HugePages_Total",
    "HugePages_Free",
    "Hugepagesize",
    "Shmem",
    "Slab",
    "SUnreclaim",
];

/// `/proc/vmstat` counters recorded each sample.
pub const VMSTAT_KEYS: [&str; 11] = [
    "pswpin",
    "pswpout",
    "pgmajfault",
    "oom_kill",
    "allocstall_normal",
    "allocstall_movable",
    "compact_stall",
    "pgscan_direct",
    "pgsteal_direct",
    "thp_fault_fallback",
    "workingset_refault_file",
];

pub fn sample(root: &Sysroot, s: &mut Sample) {
    match root.read("/proc/meminfo") {
        Ok(text) => {
            let m = parse_colon_numbers(&text);
            for k in MEMINFO_KEYS {
                if let Some(v) = m.get(k) {
                    s.gauges.insert(format!("mem.{k}"), *v as f64);
                }
            }
        }
        Err(e) => {
            s.unavailable.insert("/proc/meminfo".into(), e);
        }
    }
    match root.read("/proc/vmstat") {
        Ok(text) => {
            for line in text.lines() {
                let mut it = line.split_whitespace();
                let (Some(k), Some(v)) = (it.next(), it.next()) else {
                    continue;
                };
                if VMSTAT_KEYS.contains(&k) {
                    if let Ok(v) = v.parse::<u64>() {
                        s.counters.insert(format!("vmstat.{k}"), v);
                    }
                }
            }
        }
        Err(e) => {
            s.unavailable.insert("/proc/vmstat".into(), e);
        }
    }
}

/// Selected value of a sysfs multiple-choice attribute (`always [madvise] never`).
pub fn bracketed(text: &str) -> Option<String> {
    let start = text.find('[')?;
    let end = text[start..].find(']')? + start;
    Some(text[start + 1..end].to_string())
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ThpSettings {
    pub enabled: Option<String>,
    pub defrag: Option<String>,
}

pub fn thp(root: &Sysroot) -> ThpSettings {
    let base = "/sys/kernel/mm/transparent_hugepage";
    ThpSettings {
        enabled: root
            .read_trimmed(&format!("{base}/enabled"))
            .ok()
            .and_then(|s| bracketed(&s)),
        defrag: root
            .read_trimmed(&format!("{base}/defrag"))
            .ok()
            .and_then(|s| bracketed(&s)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bracket_selection() {
        assert_eq!(
            bracketed("always [madvise] never").as_deref(),
            Some("madvise")
        );
        assert_eq!(
            bracketed("[always] madvise never").as_deref(),
            Some("always")
        );
        assert_eq!(bracketed("always madvise never"), None);
        assert_eq!(bracketed("[unterminated"), None);
    }
}

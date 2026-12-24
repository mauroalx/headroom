use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::sysroot::ReadError;

/// One point-in-time reading of the host's dynamic counters and gauges.
///
/// Metric keys are stable dotted names (`netstat.TcpExt.ListenOverflows`,
/// `cpu.all.steal`, `cg./system.slice/api.service.cpu.nr_throttled`). Counters
/// are monotonically increasing kernel counters whose *difference* matters;
/// gauges are instantaneous values. Keeping both flat makes delta analysis
/// generic and lets external collectors contribute metrics without code
/// changes in the engine.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Sample {
    pub seq: u64,
    pub mono_ns: u64,
    pub wall_unix_ms: u64,
    /// Kernel boot identifier; a change means every counter restarted.
    pub boot_id: Option<String>,
    #[serde(default)]
    pub counters: BTreeMap<String, u64>,
    #[serde(default)]
    pub gauges: BTreeMap<String, f64>,
    /// Sources that could not be read for this sample and why. Absence of a
    /// metric is never interpreted as a zero value.
    #[serde(default)]
    pub unavailable: BTreeMap<String, ReadError>,
}

/// Summary of the observation window a review is based on.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WindowSummary {
    pub start_unix_ms: u64,
    pub end_unix_ms: u64,
    pub duration_ms: u64,
    pub samples: u64,
    /// Events that invalidated deltas for some or all metrics (reboot,
    /// counter reset).
    pub discontinuities: Vec<String>,
    /// Set when the campaign ended before its requested duration.
    pub truncated: Option<String>,
}

/// headroom's own resource usage while producing a review.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SelfOverhead {
    pub cpu_time_ms: u64,
    pub wall_ms: u64,
    pub rss_kb: Option<u64>,
    pub peak_rss_kb: Option<u64>,
    /// Bytes written to local storage for this review/campaign.
    pub storage_bytes: u64,
}

impl SelfOverhead {
    /// Average CPU utilisation of one core, in percent.
    pub fn cpu_percent(&self) -> f64 {
        if self.wall_ms == 0 {
            0.0
        } else {
            self.cpu_time_ms as f64 * 100.0 / self.wall_ms as f64
        }
    }
}

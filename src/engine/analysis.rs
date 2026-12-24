//! Time-series analysis: turns a stream of [`Sample`]s into an
//! [`Observation`] of counter deltas, rates, peaks and percentiles, and
//! gauge summaries.
//!
//! Correctness rules:
//! * A counter is only differenced between two samples that both contain it.
//! * A decrease is a reset (module reload, interface re-creation, wrap); the
//!   interval is skipped and recorded as a discontinuity, never turned into a
//!   huge or negative delta.
//! * A `boot_id` change invalidates every counter across that interval.
//! * Streaming and bounded: memory is proportional to the number of distinct
//!   keys, plus a fixed-size rate reservoir for a small set of keys.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::Sample;

/// Maximum retained per-interval rates per key (for percentiles). When full,
/// every other value is dropped and the keep-stride doubles, preserving a
/// uniform subsample of the whole window.
const RESERVOIR: usize = 4096;
/// Maximum distinct reset discontinuities recorded verbatim.
const MAX_DISCONTINUITIES: usize = 64;

/// Counter keys whose per-interval rate distribution is retained.
fn wants_distribution(key: &str) -> bool {
    key.starts_with("netstat.TcpExt.Listen")
        || key.ends_with(".nr_throttled")
        || key.ends_with(".throttled_usec")
        || key.starts_with("vmstat.pswp")
        || key == "vmstat.pgmajfault"
        || key.starts_with("conntrack.stat.")
        || (key.starts_with("softnet.") && !key.ends_with(".processed"))
        || key.ends_with(".rx_drop")
        || key.ends_with(".io_ms")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CounterStat {
    /// Sum of valid per-interval increases.
    pub delta: u64,
    /// Time covered by valid intervals for this key, in nanoseconds.
    pub covered_ns: u64,
    pub peak_rate: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_rate: Option<f64>,
    /// First and last raw values seen (useful for since-boot context).
    pub first: u64,
    pub last: u64,
}

impl CounterStat {
    pub fn rate(&self) -> Option<f64> {
        (self.covered_ns > 0).then_some(self.delta as f64 / (self.covered_ns as f64 / 1e9))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct GaugeStat {
    /// Value in the first sample that carried this gauge.
    #[serde(default)]
    pub first: f64,
    pub last: f64,
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    pub n: u64,
}

/// The analysed observation window that rules evaluate.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Observation {
    pub samples: u64,
    pub duration_ms: u64,
    pub start_unix_ms: u64,
    pub end_unix_ms: u64,
    pub counters: BTreeMap<String, CounterStat>,
    pub gauges: BTreeMap<String, GaugeStat>,
    pub discontinuities: Vec<String>,
    /// Sources that were unreadable in at least one sample.
    pub unavailable: BTreeMap<String, String>,
}

impl Observation {
    pub fn has_window(&self) -> bool {
        self.samples >= 2 && self.duration_ms > 0
    }

    pub fn counter(&self, key: &str) -> Option<&CounterStat> {
        self.counters.get(key).filter(|c| c.covered_ns > 0)
    }

    pub fn delta(&self, key: &str) -> Option<u64> {
        self.counter(key).map(|c| c.delta)
    }

    pub fn rate(&self, key: &str) -> Option<f64> {
        self.counter(key).and_then(CounterStat::rate)
    }

    /// Raw value of a counter in the latest sample (since boot / reset).
    pub fn last_raw(&self, key: &str) -> Option<u64> {
        self.counters.get(key).map(|c| c.last)
    }

    pub fn gauge(&self, key: &str) -> Option<&GaugeStat> {
        self.gauges.get(key)
    }

    /// Sum of deltas over keys matching `prefix*suffix`.
    pub fn sum_delta(&self, prefix: &str, suffix: &str) -> Option<u64> {
        let mut any = false;
        let mut sum = 0u64;
        for (k, c) in self.counters.range(prefix.to_string()..) {
            if !k.starts_with(prefix) {
                break;
            }
            if k.ends_with(suffix) && c.covered_ns > 0 {
                any = true;
                sum = sum.saturating_add(c.delta);
            }
        }
        any.then_some(sum)
    }

    /// Keys matching `prefix*suffix` with their stats.
    pub fn matching<'a>(
        &'a self,
        prefix: &'a str,
        suffix: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a CounterStat)> + 'a {
        self.counters
            .range(prefix.to_string()..)
            .take_while(move |(k, _)| k.starts_with(prefix))
            .filter(move |(k, c)| k.ends_with(suffix) && c.covered_ns > 0)
            .map(|(k, c)| (k.as_str(), c))
    }

    pub fn duration_s(&self) -> f64 {
        self.duration_ms as f64 / 1000.0
    }
}

#[derive(Debug, Clone, Default)]
struct Reservoir {
    values: Vec<f64>,
    stride: u64,
    seen: u64,
}

impl Reservoir {
    fn push(&mut self, v: f64) {
        if self.stride == 0 {
            self.stride = 1;
        }
        self.seen += 1;
        if (self.seen - 1) % self.stride != 0 {
            return;
        }
        if self.values.len() >= RESERVOIR {
            let mut i = 0;
            self.values.retain(|_| {
                i += 1;
                i % 2 == 1
            });
            self.stride *= 2;
        }
        self.values.push(v);
    }

    fn p95(&self) -> Option<f64> {
        if self.values.is_empty() {
            return None;
        }
        let mut v = self.values.clone();
        v.sort_by(|a, b| a.total_cmp(b));
        let idx = ((v.len() as f64) * 0.95).ceil() as usize;
        Some(v[idx.saturating_sub(1).min(v.len() - 1)])
    }
}

/// Incrementally folds samples into an [`Observation`].
#[derive(Debug, Clone, Default)]
pub struct Aggregator {
    obs: Observation,
    prev: Option<Sample>,
    reservoirs: BTreeMap<String, Reservoir>,
    gauge_sums: BTreeMap<String, f64>,
}

impl Aggregator {
    pub fn new() -> Self {
        Self::default()
    }

    fn note(&mut self, msg: String) {
        if self.obs.discontinuities.len() < MAX_DISCONTINUITIES {
            self.obs.discontinuities.push(msg);
        } else if self.obs.discontinuities.len() == MAX_DISCONTINUITIES {
            self.obs
                .discontinuities
                .push("further discontinuities omitted".into());
        }
    }

    pub fn push(&mut self, s: Sample) {
        let o = &mut self.obs;
        if o.samples == 0 {
            o.start_unix_ms = s.wall_unix_ms;
        }
        o.samples += 1;
        o.end_unix_ms = s.wall_unix_ms;
        for (k, e) in &s.unavailable {
            o.unavailable
                .entry(k.clone())
                .or_insert_with(|| e.to_string());
        }
        for (k, v) in &s.gauges {
            let g = o.gauges.entry(k.clone()).or_insert(GaugeStat {
                first: *v,
                last: *v,
                min: *v,
                max: *v,
                mean: 0.0,
                n: 0,
            });
            g.last = *v;
            g.min = g.min.min(*v);
            g.max = g.max.max(*v);
            g.n += 1;
            let sum = self.gauge_sums.entry(k.clone()).or_insert(0.0);
            *sum += *v;
            g.mean = *sum / g.n as f64;
        }

        let Some(prev) = self.prev.take() else {
            for (k, v) in &s.counters {
                o.counters.insert(
                    k.clone(),
                    CounterStat {
                        first: *v,
                        last: *v,
                        ..Default::default()
                    },
                );
            }
            self.prev = Some(s);
            return;
        };

        let dt_ns = s.mono_ns.saturating_sub(prev.mono_ns);
        let rebooted = matches!((&prev.boot_id, &s.boot_id), (Some(a), Some(b)) if a != b);
        if rebooted {
            self.note(format!(
                "host rebooted between samples {} and {}",
                prev.seq, s.seq
            ));
        } else if dt_ns == 0 {
            self.note(format!(
                "non-increasing clock between samples {} and {}",
                prev.seq, s.seq
            ));
        } else {
            self.obs.duration_ms = self.obs.duration_ms.saturating_add(dt_ns / 1_000_000);
        }
        let mut resets = Vec::new();
        for (k, v) in &s.counters {
            let entry = self.obs.counters.entry(k.clone()).or_insert(CounterStat {
                first: *v,
                ..Default::default()
            });
            entry.last = *v;
            if rebooted || dt_ns == 0 {
                continue;
            }
            let Some(p) = prev.counters.get(k) else {
                continue;
            };
            if v < p {
                resets.push(k.clone());
                continue;
            }
            let d = v - p;
            entry.delta = entry.delta.saturating_add(d);
            entry.covered_ns = entry.covered_ns.saturating_add(dt_ns);
            let r = d as f64 / (dt_ns as f64 / 1e9);
            entry.peak_rate = entry.peak_rate.max(r);
            if wants_distribution(k) {
                let res = self.reservoirs.entry(k.clone()).or_default();
                res.push(r);
                entry.p95_rate = res.p95();
            }
        }
        if !resets.is_empty() {
            let shown: Vec<_> = resets.iter().take(5).cloned().collect();
            let more = resets.len().saturating_sub(shown.len());
            self.note(format!(
                "counter reset between samples {} and {}: {}{}",
                prev.seq,
                s.seq,
                shown.join(", "),
                if more > 0 {
                    format!(" (+{more} more)")
                } else {
                    String::new()
                }
            ));
        }
        self.prev = Some(s);
    }

    #[cfg(test)]
    pub fn observation(&self) -> &Observation {
        &self.obs
    }

    pub fn finish(self) -> (Observation, Option<Sample>) {
        (self.obs, self.prev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(seq: u64, t_s: u64, boot: &str, counters: &[(&str, u64)]) -> Sample {
        Sample {
            seq,
            mono_ns: t_s * 1_000_000_000,
            wall_unix_ms: t_s * 1000,
            boot_id: Some(boot.into()),
            counters: counters.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
            ..Default::default()
        }
    }

    const K: &str = "netstat.TcpExt.ListenOverflows";

    #[test]
    fn single_sample_has_no_window() {
        let mut a = Aggregator::new();
        a.push(s(0, 0, "b", &[(K, 5)]));
        let o = a.observation();
        assert!(!o.has_window());
        assert_eq!(o.delta(K), None);
        assert_eq!(o.last_raw(K), Some(5));
    }

    #[test]
    fn delta_rate_peak_p95() {
        let mut a = Aggregator::new();
        a.push(s(0, 0, "b", &[(K, 100)]));
        a.push(s(1, 1, "b", &[(K, 100)]));
        a.push(s(2, 3, "b", &[(K, 140)]));
        let o = a.observation();
        assert_eq!(o.delta(K), Some(40));
        assert_eq!(o.rate(K), Some(40.0 / 3.0));
        assert_eq!(o.counter(K).unwrap().peak_rate, 20.0);
        assert_eq!(o.counter(K).unwrap().p95_rate, Some(20.0));
        assert_eq!(o.duration_ms, 3000);
    }

    #[test]
    fn reset_is_skipped_not_negative() {
        let mut a = Aggregator::new();
        a.push(s(0, 0, "b", &[(K, 1000)]));
        a.push(s(1, 1, "b", &[(K, 3)]));
        a.push(s(2, 2, "b", &[(K, 5)]));
        let o = a.observation();
        assert_eq!(o.delta(K), Some(2));
        assert_eq!(o.counter(K).unwrap().covered_ns, 1_000_000_000);
        assert_eq!(o.discontinuities.len(), 1);
    }

    #[test]
    fn reboot_invalidates_interval() {
        let mut a = Aggregator::new();
        a.push(s(0, 0, "b1", &[(K, 1000)]));
        a.push(s(1, 5, "b2", &[(K, 2000)]));
        let o = a.observation();
        assert_eq!(o.delta(K), None);
        assert_eq!(o.duration_ms, 0);
        assert!(o.discontinuities[0].contains("rebooted"));
    }

    #[test]
    fn key_missing_in_one_sample_is_not_zero() {
        let mut a = Aggregator::new();
        a.push(s(0, 0, "b", &[]));
        a.push(s(1, 1, "b", &[(K, 50)]));
        assert_eq!(a.observation().delta(K), None);
    }

    #[test]
    fn max_counter_value_does_not_overflow() {
        let mut a = Aggregator::new();
        a.push(s(0, 0, "b", &[(K, 0)]));
        a.push(s(1, 1, "b", &[(K, u64::MAX)]));
        a.push(s(2, 2, "b", &[(K, u64::MAX)]));
        assert_eq!(a.observation().delta(K), Some(u64::MAX));
    }

    #[test]
    fn reservoir_bounded_and_uniform() {
        let mut r = Reservoir::default();
        for i in 0..(RESERVOIR * 4) {
            r.push(i as f64);
        }
        assert!(r.values.len() <= RESERVOIR);
        let p = r.p95().unwrap();
        let exact = (RESERVOIR * 4) as f64 * 0.95;
        assert!((p - exact).abs() / exact < 0.01, "p95 {p} vs {exact}");
        assert_eq!(Reservoir::default().p95(), None);
    }

    #[test]
    fn sum_and_matching() {
        let mut a = Aggregator::new();
        a.push(s(
            0,
            0,
            "b",
            &[
                ("softnet.cpu0.dropped", 1),
                ("softnet.cpu1.dropped", 1),
                ("softnet.cpu0.processed", 9),
            ],
        ));
        a.push(s(
            1,
            1,
            "b",
            &[
                ("softnet.cpu0.dropped", 4),
                ("softnet.cpu1.dropped", 2),
                ("softnet.cpu0.processed", 99),
            ],
        ));
        let o = a.observation();
        assert_eq!(o.sum_delta("softnet.", ".dropped"), Some(4));
        assert_eq!(o.matching("softnet.", ".dropped").count(), 2);
        assert_eq!(o.sum_delta("nope.", ".x"), None);
    }
}

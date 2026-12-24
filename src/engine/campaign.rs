//! Observation runs: the short `inspect` window and long `watch` campaigns.
//!
//! The loop only reads `/proc` and `/sys` (no subprocesses), measures its own
//! CPU time and RSS, and turns the result into a [`Review`].

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::collectors::{self, Inventory, InventoryOptions, SamplePlan};
use crate::engine::analysis::{Aggregator, Observation};
use crate::engine::registry::{self, Context};
use crate::model::{
    CoverageGap, Finding, Focus, HostContext, PrivilegeState, REVIEW_SCHEMA_VERSION, Review,
    ReviewMode, Sample, SelfOverhead, WindowSummary,
};
use crate::plugins::workloads;
use crate::sysroot::{ReadError, Sysroot};
use crate::{discovery, privileges, util};

/// Where samples come from.
pub enum Source {
    /// The live host: the same root, read repeatedly with real sleeps.
    Host(Sysroot),
    /// A recorded scenario: one fixture tree per sample, no sleeping.
    Snapshots(Vec<Sysroot>),
}

impl Source {
    /// Opens `--sysroot`: a directory with `t0/`, `t1/`, ... snapshot trees
    /// is a multi-sample scenario; any other directory is a single snapshot.
    pub fn open(dir: Option<&std::path::Path>) -> Result<Source, String> {
        let Some(dir) = dir else {
            return Ok(Source::Host(Sysroot::host()));
        };
        let mut snaps = Vec::new();
        for i in 0.. {
            let p = dir.join(format!("t{i}"));
            if !p.is_dir() {
                break;
            }
            snaps.push(Sysroot::fixture(p)?);
        }
        if snaps.is_empty() {
            snaps.push(Sysroot::fixture(dir)?);
        }
        Ok(Source::Snapshots(snaps))
    }

    fn first(&self) -> &Sysroot {
        match self {
            Source::Host(r) => r,
            Source::Snapshots(v) => &v[0],
        }
    }
}

/// Set from the SIGINT/SIGTERM handler; checked by the sampling loop.
static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// Installs SIGINT/SIGTERM handlers that request a clean stop, so an
/// interrupted campaign still produces a (truncated) review.
pub fn install_stop_handlers() {
    for sig in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: the handler only performs an atomic store, which is
        // async-signal-safe; sigaction is given a fully initialised struct.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_signal as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

/// Sleeps up to `ms`, waking early when a stop is requested.
fn sleep_interruptible(ms: u64) {
    let mut left = ms;
    while left > 0 && !stop_requested() {
        let step = left.min(200);
        std::thread::sleep(Duration::from_millis(step));
        left -= step;
    }
}

/// headroom's own CPU time (user + system) in milliseconds.
fn self_cpu_ms() -> u64 {
    // SAFETY: getrusage only writes into the provided struct.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } != 0 {
        return 0;
    }
    let tv = |t: libc::timeval| {
        (t.tv_sec as u64)
            .saturating_mul(1000)
            .saturating_add(t.tv_usec as u64 / 1000)
    };
    tv(ru.ru_utime).saturating_add(tv(ru.ru_stime))
}

/// Current and peak RSS of this process, from `/proc/self/status`.
fn self_rss_kb() -> (Option<u64>, Option<u64>) {
    let Ok(text) = Sysroot::host().read("/proc/self/status") else {
        return (None, None);
    };
    let kb =
        |k| util::status_field(&text, k).and_then(|v| v.split_whitespace().next()?.parse().ok());
    (kb("VmRSS"), kb("VmHWM"))
}

/// Tracks headroom's own cost over a run.
pub struct OverheadMeter {
    cpu0: u64,
    mono0: u64,
    host: Sysroot,
}

impl OverheadMeter {
    pub fn start() -> Self {
        let host = Sysroot::host();
        OverheadMeter {
            cpu0: self_cpu_ms(),
            mono0: host.mono_ns(),
            host,
        }
    }

    pub fn finish(&self, storage_bytes: u64) -> SelfOverhead {
        let (rss, peak) = self_rss_kb();
        SelfOverhead {
            cpu_time_ms: self_cpu_ms().saturating_sub(self.cpu0),
            wall_ms: self.host.mono_ns().saturating_sub(self.mono0) / 1_000_000,
            rss_kb: rss,
            peak_rss_kb: peak,
            storage_bytes,
        }
    }
}

/// Parameters of a run.
#[derive(Debug, Clone)]
pub struct RunSpec {
    pub mode: ReviewMode,
    /// Total observation time. Zero for `--instant`.
    pub duration_ms: u64,
    /// Time between samples (inspect: equal to the window).
    pub interval_ms: u64,
    pub focus: Focus,
    pub tag: Option<String>,
    pub inventory: InventoryOptions,
    /// Review ID to use; generated when absent (watch campaigns choose it
    /// up front so the campaign and its review share one ID).
    pub id: Option<String>,
}

/// Receives each sample as it is taken (watch persistence and progress).
pub trait SampleSink {
    /// Called after every sample. Returning an error aborts the run.
    fn on_sample(&mut self, _s: &Sample, _agg: &Aggregator) -> Result<(), String> {
        Ok(())
    }
}

pub struct NoSink;
impl SampleSink for NoSink {}

/// Executes a run end to end: discovery, sampling, inventory, evaluation.
pub fn run(source: &Source, spec: &RunSpec, sink: &mut dyn SampleSink) -> Result<Review, String> {
    let meter = OverheadMeter::start();
    let first = source.first();
    let host = discovery::discover(first);
    let privs = privileges::inspect(first);
    let created = first.wall_unix_ms();

    // The inventory decides what to sample (cgroups, NIC IRQs, disks). In
    // inspect mode it is also the final inventory, taken immediately before
    // the window opens.
    let mut inventory = collectors::inventory(first, &spec.inventory);
    let plan = inventory.sample_plan();

    let mut agg = Aggregator::new();
    let mut truncated = None;
    match source {
        Source::Snapshots(snaps) => {
            let n = if spec.duration_ms == 0 {
                1
            } else {
                snaps.len()
            };
            for (i, root) in snaps.iter().take(n).enumerate() {
                let s = collectors::sample(root, &plan, i as u64);
                sink.on_sample(&s, &agg)?;
                agg.push(s);
            }
        }
        Source::Host(root) => {
            sample_host(root, spec, &plan, &mut agg, sink, &mut truncated)?;
            if spec.mode == ReviewMode::Watch {
                // Long campaigns re-read configuration at the end so the
                // review reflects the processes and limits that were
                // running when it concluded.
                inventory = collectors::inventory(root, &spec.inventory);
            }
        }
    }

    let (observation, _) = agg.finish();
    let overhead = meter.finish(0);
    let review = assemble(AssembleInput {
        id: spec
            .id
            .clone()
            .unwrap_or_else(|| new_review_id(first, created)),
        created_unix_ms: created,
        mode: spec.mode,
        tag: spec.tag.clone(),
        focus: spec.focus.clone(),
        host,
        privileges: privs,
        inventory: &inventory,
        observation: &observation,
        truncated,
        overhead,
    });
    Ok(review)
}

fn sample_host(
    root: &Sysroot,
    spec: &RunSpec,
    plan: &SamplePlan,
    agg: &mut Aggregator,
    sink: &mut dyn SampleSink,
    truncated: &mut Option<String>,
) -> Result<(), String> {
    let start = root.mono_ns();
    let mut seq = 0u64;
    let s = collectors::sample(root, plan, seq);
    sink.on_sample(&s, agg)?;
    agg.push(s);
    if spec.duration_ms == 0 {
        return Ok(());
    }
    let interval = spec.interval_ms.max(1);
    loop {
        seq += 1;
        // Schedule against the start time so per-sample cost does not drift
        // the cadence.
        let due_ms = seq.saturating_mul(interval).min(spec.duration_ms);
        let elapsed_ms = root.mono_ns().saturating_sub(start) / 1_000_000;
        sleep_interruptible(due_ms.saturating_sub(elapsed_ms));
        if stop_requested() {
            let ran = root.mono_ns().saturating_sub(start) / 1_000_000;
            *truncated = Some(format!(
                "stopped after {} of {} requested",
                util::fmt_duration_ms(ran),
                util::fmt_duration_ms(spec.duration_ms)
            ));
            // Close the window with a final sample so the partial interval
            // still counts.
            let s = collectors::sample(root, plan, seq);
            sink.on_sample(&s, agg)?;
            agg.push(s);
            return Ok(());
        }
        let s = collectors::sample(root, plan, seq);
        sink.on_sample(&s, agg)?;
        agg.push(s);
        if due_ms >= spec.duration_ms {
            return Ok(());
        }
    }
}

/// Review identifiers: `YYYYMMDDTHHMMSSZ-xxxx` (UTC time + random suffix).
pub fn new_review_id(root: &Sysroot, unix_ms: u64) -> String {
    format!(
        "{}-{}",
        util::compact_utc(unix_ms),
        util::short_random(root)
    )
}

pub struct AssembleInput<'a> {
    pub id: String,
    pub created_unix_ms: u64,
    pub mode: ReviewMode,
    pub tag: Option<String>,
    pub focus: Focus,
    pub host: HostContext,
    pub privileges: PrivilegeState,
    pub inventory: &'a Inventory,
    pub observation: &'a Observation,
    pub truncated: Option<String>,
    pub overhead: SelfOverhead,
}

/// Evaluates all rules and builds the review.
pub fn assemble(i: AssembleInput) -> Review {
    let workloads = i
        .inventory
        .process_table()
        .map(workloads::detect)
        .unwrap_or_default();
    let ctx = Context {
        host: &i.host,
        privileges: &i.privileges,
        inventory: i.inventory,
        observation: i.observation,
        workloads: &workloads,
        focus: &i.focus,
    };
    let mut findings: Vec<Finding> = registry::evaluate_all(&ctx);
    // Stable order: by outcome severity, then rule, then subject.
    findings.sort_by(|a, b| {
        (a.outcome, &a.rule_id, a.scope.identity()).cmp(&(
            b.outcome,
            &b.rule_id,
            b.scope.identity(),
        ))
    });
    let window = i.observation.has_window().then(|| WindowSummary {
        start_unix_ms: i.observation.start_unix_ms,
        end_unix_ms: i.observation.end_unix_ms,
        duration_ms: i.observation.duration_ms,
        samples: i.observation.samples,
        discontinuities: i.observation.discontinuities.clone(),
        truncated: i.truncated.clone(),
    });
    Review {
        schema_version: REVIEW_SCHEMA_VERSION,
        id: i.id,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        created_unix_ms: i.created_unix_ms,
        mode: i.mode,
        tag: i.tag,
        focus: i.focus,
        coverage_gaps: coverage_gaps(i.inventory, i.observation),
        host: i.host,
        privileges: i.privileges,
        window,
        findings,
        overhead: i.overhead,
        redacted: false,
    }
}

fn unlock_for(err: &ReadError) -> Option<String> {
    matches!(err, ReadError::PermissionDenied).then(|| "re-run with sudo".to_string())
}

/// Sources that could not be read, so their checks are blind spots.
fn coverage_gaps(inv: &Inventory, obs: &Observation) -> Vec<CoverageGap> {
    let mut gaps = Vec::new();
    let mut push = |source: &str, err: &ReadError| {
        gaps.push(CoverageGap {
            source: source.to_string(),
            reason: err.to_string(),
            permission_denied: *err == ReadError::PermissionDenied,
            unlock: unlock_for(err),
        });
    };
    if let Err(e) = &inv.listeners {
        push("netlink sock_diag (listening sockets)", e);
    }
    if let Err(e) = &inv.connections {
        push("netlink sock_diag (connections)", e);
    }
    if let Err(e) = &inv.processes {
        push("/proc process table", e);
    }
    if let Err(e) = &inv.cgroups {
        push("/sys/fs/cgroup", e);
    }
    if let Err(e) = &inv.mounts {
        push("/proc/self/mountinfo", e);
    }
    if matches!(&inv.cgroups, Ok((_, true))) {
        gaps.push(CoverageGap {
            source: "/sys/fs/cgroup".into(),
            reason: format!(
                "cgroup discovery reached its limit ({} groups visited or {} tracked); some groups were not analysed",
                collectors::cgroups::MAX_CGROUPS_VISITED,
                collectors::cgroups::MAX_CGROUPS_TRACKED
            ),
            permission_denied: false,
            unlock: None,
        });
    }
    if let Some(t) = inv.process_table() {
        if t.denied_fd_count > 0 {
            gaps.push(CoverageGap {
                source: "/proc/<pid>/fd".into(),
                reason: format!("permission denied for {} process(es)", t.denied_fd_count),
                permission_denied: true,
                unlock: Some(privileges::UNLOCK_FOREIGN_FDS.into()),
            });
        }
        if t.fd_budget_exhausted {
            gaps.push(CoverageGap {
                source: "/proc/<pid>/fd".into(),
                reason: "fd scan budget exhausted; some processes were not counted".into(),
                permission_denied: false,
                unlock: None,
            });
        }
        if t.truncated {
            gaps.push(CoverageGap {
                source: "/proc".into(),
                reason: "process table truncated".into(),
                permission_denied: false,
                unlock: None,
            });
        }
    }
    for (src, reason) in &obs.unavailable {
        // Absent optional files (no conntrack module, no PSI) are reported by
        // the rules as not applicable; only refusals are coverage gaps.
        if reason == &ReadError::PermissionDenied.to_string() {
            gaps.push(CoverageGap {
                source: src.clone(),
                reason: reason.clone(),
                permission_denied: true,
                unlock: Some("re-run with sudo".into()),
            });
        } else if reason.starts_with("I/O error") || reason.starts_with("larger than") {
            gaps.push(CoverageGap {
                source: src.clone(),
                reason: reason.clone(),
                permission_denied: false,
                unlock: None,
            });
        }
    }
    gaps
}

/// Rebuilds an observation from a campaign's stored samples (used when the
/// campaign process died), with what was read from storage.
pub fn replay(
    store: &crate::store::Store,
    id: &str,
) -> Result<(Observation, crate::store::SampleScan), String> {
    let mut agg = Aggregator::new();
    let scan = store.for_each_sample(id, |s| agg.push(s))?;
    Ok((agg.finish().0, scan))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FixtureDir;

    #[test]
    fn replay_rebuilds_the_window_from_stored_samples() {
        let fx = FixtureDir::new("replay");
        let st = crate::store::Store::open(fx.dir().to_path_buf()).unwrap();
        let mut w = st.create_campaign("c", &0u32, 1 << 20).unwrap();
        for (i, v) in [100u64, 160, 400].into_iter().enumerate() {
            let mut s = Sample {
                seq: i as u64,
                mono_ns: i as u64 * 1_000_000_000,
                wall_unix_ms: 1_000 + i as u64 * 1_000,
                ..Default::default()
            };
            s.counters
                .insert("netstat.TcpExt.ListenOverflows".into(), v);
            w.append(&s).unwrap();
        }
        let (obs, scan) = replay(&st, "c").unwrap();
        assert_eq!(scan.unreadable, 0);
        assert_eq!(scan.bytes, w.written());
        assert_eq!(obs.samples, 3);
        assert_eq!(obs.delta("netstat.TcpExt.ListenOverflows"), Some(300));
        assert!(replay(&st, "../c").is_err());
    }

    #[test]
    fn snapshot_source_detects_series() {
        let fx = FixtureDir::new("series");
        for t in ["t0", "t1"] {
            fx.write(
                &format!("{t}/.headroom-fixture/meta.json"),
                r#"{"mono_ns": 1, "wall_unix_ms": 1}"#,
            );
        }
        match Source::open(Some(fx.dir())).unwrap() {
            Source::Snapshots(v) => assert_eq!(v.len(), 2),
            Source::Host(_) => panic!(),
        }
        let single = FixtureDir::new("single");
        match Source::open(Some(single.dir())).unwrap() {
            Source::Snapshots(v) => assert_eq!(v.len(), 1),
            Source::Host(_) => panic!(),
        }
    }
}

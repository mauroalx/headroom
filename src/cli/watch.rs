//! `headroom watch`: long passive observation campaigns.
//!
//! A campaign is a row in the store database (owner PID and its start time,
//! parameters, progress, status) plus its raw samples, bounded by
//! `--max-storage`. `<store>/campaigns/<id>/watch.log` keeps the stderr of a
//! detached campaign.
//!
//! The review produced at the end uses the campaign ID. `watch stop` only
//! signals a process whose PID *and* kernel start time match the recorded
//! owner, so a recycled PID is never signalled. A campaign whose process died
//! can still be concluded from its stored samples.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::collectors::processes;
use crate::engine::analysis::Aggregator;
use crate::engine::campaign::{self, AssembleInput, RunSpec, SampleSink, Source};
use crate::model::{ReviewMode, Sample};
use crate::store::{CampaignWriter, Store, valid_id};
use crate::sysroot::Sysroot;
use crate::{collectors, discovery, privileges, util};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Running,
    Finished,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CampaignState {
    pub id: String,
    pub pid: u32,
    /// `/proc/<pid>/stat` start time of the owner (clock ticks since boot).
    pub pid_starttime: u64,
    pub boot_id: Option<String>,
    pub started_unix_ms: u64,
    pub duration_ms: u64,
    pub interval_ms: u64,
    pub max_storage: u64,
    pub tag: Option<String>,
    pub status: Status,
    pub samples: u64,
    pub storage_bytes: u64,
    #[serde(default)]
    pub storage_capped: bool,
    pub updated_unix_ms: u64,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub review_id: Option<String>,
}

pub struct Paths {
    pub dir: PathBuf,
    pub log: PathBuf,
}

pub fn paths(store: &Store, id: &str) -> Result<Paths, String> {
    if !valid_id(id) {
        return Err(format!("invalid campaign id {id:?}"));
    }
    let dir = store.campaigns_dir()?.join(id);
    Ok(Paths {
        log: dir.join("watch.log"),
        dir,
    })
}

/// Start time of a running process; `None` once it has exited, including
/// while it lingers as an unreaped zombie (it can no longer save a review).
fn starttime_of(pid: u32) -> Option<u64> {
    let text = Sysroot::host().read(&format!("/proc/{pid}/stat")).ok()?;
    let state = text.rsplit_once(')')?.1.split_whitespace().next()?;
    if matches!(state, "Z" | "X" | "x") {
        return None;
    }
    processes::parse_stat(&text).map(|(_, _, _, start, _)| start)
}

/// Whether the recorded owner is still the same live process.
pub fn owner_alive(st: &CampaignState) -> bool {
    let boot = Sysroot::host()
        .read_trimmed("/proc/sys/kernel/random/boot_id")
        .ok();
    if st.boot_id.is_some() && boot != st.boot_id {
        return false;
    }
    starttime_of(st.pid) == Some(st.pid_starttime)
}

struct WatchSink {
    log: CampaignWriter,
    state: CampaignState,
    last_flush_mono: u64,
    host: Sysroot,
}

impl SampleSink for WatchSink {
    fn on_sample(&mut self, s: &Sample, _agg: &Aggregator) -> Result<(), String> {
        self.log.append(s)?;
        self.state.samples += 1;
        self.state.storage_bytes = self.log.written();
        self.state.storage_capped = self.log.capped;
        // Persist progress at most every 30 s.
        let now = self.host.mono_ns();
        if now.saturating_sub(self.last_flush_mono) >= 30_000_000_000 || self.state.samples == 1 {
            self.last_flush_mono = now;
            self.state.updated_unix_ms = self.host.wall_unix_ms();
            self.log.put_state(&self.state)?;
        }
        Ok(())
    }
}

pub struct WatchArgs {
    pub spec: RunSpec,
    pub max_storage: u64,
    pub detach: bool,
}

/// Prepares the campaign directory (in the calling process, so setup errors
/// are reported before detaching).
pub fn prepare(store: &Store, args: &mut WatchArgs) -> Result<(String, Paths), String> {
    let host = Sysroot::host();
    let id = campaign::new_review_id(&host, host.wall_unix_ms());
    args.spec.id = Some(id.clone());
    let p = paths(store, &id)?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&p.dir)
        .map_err(|e| format!("cannot create {}: {e}", p.dir.display()))?;
    Ok((id, p))
}

use std::os::unix::fs::DirBuilderExt;

/// Runs the campaign in the current process until done or stopped, then
/// saves the review. Returns the saved review.
pub fn run_campaign(
    store: &Store,
    source: &Source,
    args: &WatchArgs,
) -> Result<crate::model::Review, String> {
    let host = Sysroot::host();
    let pid = std::process::id();
    let state = CampaignState {
        id: args.spec.id.clone().unwrap_or_default(),
        pid,
        pid_starttime: starttime_of(pid).ok_or("cannot read own process start time")?,
        boot_id: host.read_trimmed("/proc/sys/kernel/random/boot_id").ok(),
        started_unix_ms: host.wall_unix_ms(),
        duration_ms: args.spec.duration_ms,
        interval_ms: args.spec.interval_ms,
        max_storage: args.max_storage,
        tag: args.spec.tag.clone(),
        status: Status::Running,
        samples: 0,
        storage_bytes: 0,
        storage_capped: false,
        updated_unix_ms: host.wall_unix_ms(),
        error: None,
        review_id: None,
    };
    let mut sink = WatchSink {
        log: store.create_campaign(&state.id, &state, args.max_storage)?,
        state,
        last_flush_mono: host.mono_ns(),
        host: host.clone(),
    };
    campaign::install_stop_handlers();
    let result = campaign::run(source, &args.spec, &mut sink);
    let mut state = sink.state.clone();
    state.updated_unix_ms = host.wall_unix_ms();
    match result {
        Ok(mut res) => {
            if sink.log.capped {
                let note = format!(
                    "raw sample storage reached --max-storage ({}); later samples were analysed but not persisted",
                    util::fmt_bytes(args.max_storage)
                );
                if let Some(w) = res.window.as_mut() {
                    w.discontinuities.push(note);
                }
            }
            res.overhead.storage_bytes = sink.log.written();
            match store.save(&mut res) {
                Ok(n) => {
                    state.status = Status::Finished;
                    state.review_id = Some(res.id.clone());
                    state.storage_bytes = sink.log.written() + n;
                    sink.log.put_state(&state)?;
                    Ok(res)
                }
                Err(e) => {
                    state.status = Status::Failed;
                    state.error = Some(e.clone());
                    let _ = sink.log.put_state(&state);
                    Err(e)
                }
            }
        }
        Err(e) => {
            state.status = Status::Failed;
            state.error = Some(e.clone());
            let _ = sink.log.put_state(&state);
            Err(e)
        }
    }
}

/// Forks a detached child that runs the campaign. Returns in the parent with
/// the child PID once the child has recorded its state; the child never
/// returns.
pub fn detach(store: &Store, source: &Source, args: &WatchArgs, p: Paths) -> Result<u32, String> {
    let id = args.spec.id.clone().ok_or("campaign id not prepared")?;
    let log_path = p.log.clone();
    // Open the log before forking so failure is reported to the caller.
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&log_path)
        .map_err(|e| format!("{}: {e}", log_path.display()))?;
    // SAFETY: headroom is single-threaded at this point (no threads are
    // spawned before command dispatch), so the child may continue running
    // ordinary Rust code after fork. `Store` keeps no SQLite connection
    // open between calls, so none is inherited by the child.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!("fork failed: {}", std::io::Error::last_os_error()));
    }
    if pid == 0 {
        use std::os::fd::AsRawFd;
        // SAFETY: plain syscalls on descriptors owned by this process.
        unsafe {
            libc::setsid();
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if null >= 0 {
                libc::dup2(null, 0);
                libc::dup2(null, 1);
                libc::close(null);
            }
            libc::dup2(log.as_raw_fd(), 2);
        }
        drop(log);
        let code = match run_campaign(store, source, args) {
            Ok(r) => {
                eprintln!("campaign finished: review {}", r.id);
                0
            }
            Err(e) => {
                eprintln!("campaign failed: {e}");
                1
            }
        };
        std::process::exit(code);
    }
    // Parent: wait briefly for the child to record itself.
    for _ in 0..50 {
        if let Ok(st) = store.campaign_state::<CampaignState>(&id) {
            if st.pid == pid as u32 {
                return Ok(pid as u32);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(format!(
        "detached campaign (pid {pid}) did not start within 5s; see {}",
        log_path.display()
    ))
}

use std::os::unix::fs::OpenOptionsExt;

/// The newest campaigns (at most 1000), newest first.
pub fn list(store: &Store) -> Result<Vec<crate::store::Listed<CampaignState>>, String> {
    store.campaign_states(1000)
}

/// Flush policy: keep campaigns still marked running (alive, or stale and
/// not yet concluded with `watch stop`) and campaigns whose state cannot be
/// read, so nothing in an unknown state is deleted without `--all`.
pub fn keep_on_flush(state: Option<&str>) -> bool {
    match state.map(serde_json::from_str::<CampaignState>) {
        Some(Ok(st)) => st.status == Status::Running,
        _ => true,
    }
}

/// IDs of campaigns marked running whose owner process is alive.
pub fn running_campaigns(store: &Store) -> Result<Vec<String>, String> {
    let mut ids = Vec::new();
    for (id, st) in store.campaign_states::<CampaignState>(usize::MAX >> 1)? {
        if let Ok(st) = st {
            if st.status == Status::Running && owner_alive(&st) {
                ids.push(id);
            }
        }
    }
    Ok(ids)
}

/// Stops the given campaigns and waits until none of their processes is
/// alive. Fails (so the caller deletes nothing) if any is still running.
pub fn stop_all(store: &Store, ids: &[String]) -> Result<(), String> {
    for id in ids {
        match stop(store, Some(id)) {
            Ok(_) => {}
            // It may have finished on its own since it was listed, or ended
            // with an error; either way its process is stopping.
            Err(e) if e.starts_with("no campaign matches") || e.starts_with("campaign failed") => {}
            Err(e) => {
                return Err(format!(
                    "could not stop campaign {id}: {e}; nothing was deleted"
                ));
            }
        }
    }
    for id in ids {
        if let Ok(st) = store.campaign_state::<CampaignState>(id) {
            // The process records its final state just before exiting.
            for _ in 0..100 {
                if !owner_alive(&st) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            if owner_alive(&st) {
                return Err(format!(
                    "campaign {id} (pid {}) is still running; nothing was deleted",
                    st.pid
                ));
            }
        }
    }
    Ok(())
}

pub enum StopResult {
    /// Signalled the live owner; it saved this review.
    Stopped(String),
    /// The owner was gone; the review was rebuilt from its stored samples.
    Recovered(String),
    AlreadyDone(Option<String>),
}

/// Stops a running campaign, or concludes a dead one from its stored samples.
pub fn stop(store: &Store, id: Option<&str>) -> Result<StopResult, String> {
    let all = list(store)?;
    let target = match id {
        Some(q) => {
            let m: Vec<_> = all
                .iter()
                .filter(|(i, _)| i == q || i.starts_with(q) || i.ends_with(q))
                .collect();
            match m.as_slice() {
                [one] => (*one).clone(),
                [] => {
                    return Err(format!(
                        "no campaign matches {q:?} (see `headroom watch status`)"
                    ));
                }
                _ => return Err(format!("{q:?} matches several campaigns; use the full id")),
            }
        }
        None => {
            let running: Vec<_> = all
                .iter()
                .filter(|(_, s)| matches!(s, Ok(s) if s.status == Status::Running))
                .collect();
            match running.as_slice() {
                [one] => (*one).clone(),
                [] => return Err("no running campaign".into()),
                _ => return Err("several campaigns are running; pass an id".into()),
            }
        }
    };
    let (cid, st) = target;
    let st = st?;
    if st.status != Status::Running {
        return Ok(StopResult::AlreadyDone(st.review_id));
    }
    let p = paths(store, &cid)?;
    if owner_alive(&st) {
        // SAFETY: kill with a validated PID; identity was checked through the
        // kernel start time immediately before.
        if unsafe { libc::kill(st.pid as libc::pid_t, libc::SIGTERM) } != 0 {
            return Err(format!(
                "cannot signal pid {}: {}",
                st.pid,
                std::io::Error::last_os_error()
            ));
        }
        for _ in 0..300 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if let Ok(now) = store.campaign_state::<CampaignState>(&cid) {
                match now.status {
                    Status::Finished => {
                        return Ok(StopResult::Stopped(now.review_id.unwrap_or(cid)));
                    }
                    Status::Failed => {
                        return Err(format!(
                            "campaign failed: {}",
                            now.error.unwrap_or_default()
                        ));
                    }
                    Status::Running => {}
                }
            }
        }
        return Err(format!(
            "campaign {cid} did not finish within 30s of SIGTERM; see {}",
            p.log.display()
        ));
    }
    recover(store, &st).map(StopResult::Recovered)
}

/// Builds a review from the stored samples of a campaign whose process died.
fn recover(store: &Store, st: &CampaignState) -> Result<String, String> {
    let (observation, scan) = campaign::replay(store, &st.id)?;
    let host_root = Sysroot::host();
    let inventory = collectors::inventory(&host_root, &Default::default());
    let mut review = campaign::assemble(AssembleInput {
        id: st.id.clone(),
        created_unix_ms: st.started_unix_ms,
        mode: ReviewMode::Watch,
        tag: st.tag.clone(),
        focus: Default::default(),
        host: discovery::discover(&host_root),
        privileges: privileges::inspect(&host_root),
        inventory: &inventory,
        observation: &observation,
        truncated: Some(format!(
            "campaign process ended unexpectedly; review rebuilt from {} stored samples{}; configuration read at recovery time",
            observation.samples,
            if scan.unreadable > 0 {
                format!(" ({} unreadable sample(s) skipped)", scan.unreadable)
            } else {
                String::new()
            }
        )),
        overhead: Default::default(),
    });
    review.overhead.storage_bytes = scan.bytes;
    store.save(&mut review)?;
    let mut done = st.clone();
    done.status = Status::Finished;
    done.review_id = Some(review.id.clone());
    // The state row is flushed only periodically; the stored samples are
    // the authoritative record of how far the dead campaign got.
    done.samples = observation.samples + scan.unreadable;
    done.storage_bytes = scan.bytes;
    done.error = Some("owner process was gone; concluded from its stored samples".into());
    done.updated_unix_ms = host_root.wall_unix_ms();
    store.put_campaign_state(&st.id, &done)?;
    Ok(review.id)
}

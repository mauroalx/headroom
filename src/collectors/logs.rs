//! Log files and the mechanisms that rotate them (RFC 0003).
//!
//! The inventory decides which files are logs and records, for each one,
//! the static evidence that something rotates it:
//! - a container engine limit;
//! - a logrotate rule (counted only when logrotate is scheduled);
//! - a cron job or systemd timer that references the file;
//! - a recently rotated sibling (`app.log.1`, `app.log-20261224.gz`).
//!
//! Growth and rotation during the window come from the per-sample size and
//! inode gauges and are judged by the `LOG` rules.
//!
//! Only file metadata, configuration and scheduled-job text are read: never
//! log contents, and nothing is executed.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::collectors::block::{self, Mount};
use crate::collectors::containers::{ContainerEngine, LogConfig};
use crate::collectors::processes::ProcessTable;
use crate::collectors::systemd::{self, UNIT_DIRS};
use crate::model::Sample;
use crate::sysroot::{FileKind, ReadError, Sysroot};

/// Files whose size and inode are sampled.
pub const MAX_TRACKED: usize = 256;
/// Filesystems whose free space is sampled (IO-005).
pub const MAX_FILESYSTEMS: usize = 64;
const VARLOG: &str = "/var/log";
const VARLOG_MAX_DEPTH: usize = 4;
const VARLOG_MAX_ENTRIES: usize = 20_000;
/// Configuration and job files read (logrotate, crontabs, scripts, units).
pub const MAX_JOB_FILES: usize = 512;
const MAX_JOB_BYTES: u64 = 64 * 1024;
const MAX_FDINFO_READS: usize = 256;
const MAX_SIBLING_LISTING: usize = 4096;
const JOURNAL_MAX_ENTRIES: usize = 8192;
/// A rotated sibling younger than this shows that rotation is working.
pub const RECENT_ROTATION_S: i64 = 7 * 86_400;
/// Directory references shallower than this (`/`, `/var`, `/var/log`) are
/// too broad to count as a job covering a log.
const MIN_DIR_REF_DEPTH: usize = 3;

/// Where a tracked log came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogSource {
    Container {
        name: String,
    },
    /// A file a process has open for writing.
    Open {
        pid: u32,
        comm: String,
    },
    /// Found by the `/var/log` walk.
    VarLog,
    /// A deleted file a process still has open for writing; sampled through
    /// `/proc/<pid>/fd/<n>`.
    Deleted {
        pid: u32,
        comm: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedLog {
    /// Path as users know it (for deleted files, the old path).
    pub path: String,
    /// Path whose metadata is sampled.
    pub stat_path: String,
    pub source: LogSource,
    pub size: u64,
    /// Static rotation evidence, one description each; empty = none found.
    pub rotation: Vec<String>,
    /// Mount point of the filesystem holding the file.
    pub mount: Option<String>,
    /// The container log's driver is unbounded (`json-file` without
    /// `max-size`).
    pub unbounded_container: bool,
    /// The logrotate rule covering this file, if any (scheduled or not).
    pub logrotate: Option<LogrotateRule>,
    /// Last rotation recorded in logrotate's state file.
    pub last_rotated: Option<i64>,
}

/// A deleted regular file some process still holds open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedFile {
    pub pid: u32,
    pub fd: u32,
    pub comm: String,
    pub unit: Option<String>,
    pub path: String,
    pub size: u64,
    /// Open for writing (from `fdinfo`); `None` if unknown.
    pub writing: Option<bool>,
    pub mount: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Logrotate {
    pub rules: Vec<LogrotateRule>,
    /// How logrotate is scheduled, if it is.
    pub scheduled: Option<String>,
    /// Last rotation per path, Unix seconds, from logrotate's state file.
    pub last_rotated: BTreeMap<String, i64>,
}

/// One pattern of a logrotate block and the limits that apply to it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogrotateRule {
    pub pattern: String,
    /// File that declares it.
    pub file: String,
    /// Rotation interval in seconds (`hourly` ... `yearly`), from the block
    /// or the global defaults; `None` when neither sets one.
    pub period_s: Option<u64>,
    /// `size`/`maxsize` in bytes: rotation also happens past this size.
    pub max_bytes: Option<u64>,
    /// `minsize` in bytes: a smaller file is not rotated on schedule.
    pub min_bytes: Option<u64>,
    /// `size` (not `maxsize`): rotation depends on size only, the
    /// calendar interval is ignored.
    pub size_only: bool,
    /// `notifempty`: an empty file is not rotated.
    pub notifempty: bool,
}

/// Rotation settings parsed from a logrotate block (or the global scope).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Directives {
    pub period_s: Option<u64>,
    pub max_bytes: Option<u64>,
    pub min_bytes: Option<u64>,
    pub size_only: Option<bool>,
    pub notifempty: Option<bool>,
}

impl Directives {
    /// Applies one directive line; returns whether it was one of ours.
    fn apply(&mut self, line: &str) -> bool {
        const HOUR: u64 = 3600;
        let mut it = line
            .split(|c: char| c.is_whitespace() || c == '=')
            .filter(|s| !s.is_empty());
        let Some(word) = it.next() else { return false };
        let period = match word {
            "hourly" => Some(HOUR),
            "daily" => Some(24 * HOUR),
            "weekly" => Some(7 * 24 * HOUR),
            "monthly" => Some(31 * 24 * HOUR),
            "yearly" => Some(366 * 24 * HOUR),
            _ => None,
        };
        if period.is_some() {
            self.period_s = period;
            return true;
        }
        match word {
            "size" | "maxsize" => {
                if let Some(b) = it.next().and_then(logrotate_size) {
                    self.max_bytes = Some(b);
                    self.size_only = Some(word == "size");
                }
                true
            }
            "minsize" => {
                self.min_bytes = it.next().and_then(logrotate_size);
                true
            }
            "notifempty" | "ifempty" => {
                self.notifempty = Some(word == "notifempty");
                true
            }
            _ => false,
        }
    }

    /// Block settings over global defaults.
    fn over(self, base: Directives) -> Directives {
        Directives {
            period_s: self.period_s.or(base.period_s),
            max_bytes: self.max_bytes.or(base.max_bytes),
            min_bytes: self.min_bytes.or(base.min_bytes),
            size_only: self.size_only.or(base.size_only),
            notifempty: self.notifempty.or(base.notifempty),
        }
    }
}

/// logrotate sizes: bytes, or with a `k`, `M` or `G` suffix (case-insensitive).
pub fn logrotate_size(v: &str) -> Option<u64> {
    let v = v.trim();
    let (num, mult) = match v.chars().last()?.to_ascii_lowercase() {
        'k' => (&v[..v.len() - 1], 1u64 << 10),
        'm' => (&v[..v.len() - 1], 1 << 20),
        'g' => (&v[..v.len() - 1], 1 << 30),
        _ => (v, 1),
    };
    num.parse::<u64>().ok()?.checked_mul(mult)
}

/// Parses logrotate's state file (`"/path" YYYY-M-D-H:M:S` per line, or the
/// older `YYYY-M-D`) into path -> Unix seconds (UTC; logrotate writes local
/// time, so values can be off by the UTC offset).
pub fn parse_logrotate_state(text: &str) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    for line in text
        .lines()
        .skip_while(|l| l.starts_with("logrotate state"))
    {
        let line = line.trim();
        let (path, date) = if let Some(rest) = line.strip_prefix('"') {
            match rest.split_once('"') {
                Some((p, d)) => (p, d.trim()),
                None => continue,
            }
        } else {
            match line.rsplit_once(char::is_whitespace) {
                Some((p, d)) => (p.trim(), d.trim()),
                None => continue,
            }
        };
        let mut f = date.split(['-', ':']).map(|x| x.parse::<i64>());
        let (Some(Ok(y)), Some(Ok(m)), Some(Ok(d))) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if !(1..=12).contains(&m) || !(1..=31).contains(&d) || y < 1970 {
            continue;
        }
        let hms: Vec<i64> = f.map_while(Result::ok).collect();
        let secs = crate::util::days_from_civil(y, m as u32, d as u32) * 86_400
            + hms.first().copied().unwrap_or(0) * 3600
            + hms.get(1).copied().unwrap_or(0) * 60
            + hms.get(2).copied().unwrap_or(0);
        out.insert(path.to_string(), secs);
    }
    out
}

/// State files logrotate uses by default on common distributions.
const LOGROTATE_STATE: [&str; 3] = [
    "/var/lib/logrotate/status",
    "/var/lib/logrotate/logrotate.status",
    "/var/lib/logrotate.status",
];

/// A cron entry or timer service and the absolute paths it references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// `file:line`, or the service unit file.
    pub location: String,
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Journald {
    pub present: bool,
    pub persistent: bool,
    /// Directory holding the journal files.
    pub dir: String,
    pub current_size: u64,
    /// Explicit settings, raw (`SystemMaxUse=8G`), with the file that set it.
    pub max_use: Option<(String, String)>,
    pub keep_free: Option<(String, String)>,
    pub mount: Option<String>,
}

/// Docker's daemon-wide default for new containers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonDefault {
    pub driver: String,
    /// Why new containers are bounded, `None` if they are not.
    pub bound: Option<String>,
    /// `/etc/docker/daemon.json`, or "built-in default" when absent.
    pub source: String,
}

/// A source that could not be read completely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogGap {
    pub source: String,
    pub reason: String,
    pub permission_denied: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LogInventory {
    pub tracked: Vec<TrackedLog>,
    pub deleted: Vec<DeletedFile>,
    pub logrotate: Logrotate,
    pub jobs: Vec<Job>,
    /// Whether a cron daemon runs; `None` when the process table is unknown.
    pub cron_running: Option<bool>,
    pub journald: Journald,
    pub daemon_default: Option<DaemonDefault>,
    /// Mount points whose free space is sampled.
    pub filesystems: Vec<String>,
    pub gaps: Vec<LogGap>,
}

impl LogInventory {
    fn gap(&mut self, source: &str, err: &ReadError) {
        self.gaps.push(LogGap {
            source: source.to_string(),
            reason: err.to_string(),
            permission_denied: *err == ReadError::PermissionDenied,
        });
    }

    fn limit(&mut self, source: &str, reason: String) {
        self.gaps.push(LogGap {
            source: source.to_string(),
            reason,
            permission_denied: false,
        });
    }
}

/// Sample key for a tracked log's metric (`size`, `ino`).
pub fn log_key(stat_path: &str, metric: &str) -> String {
    format!("log.{stat_path}.{metric}")
}

/// Sample key for a filesystem's available bytes.
pub fn fs_key(mount: &str) -> String {
    format!("fs.{mount}.avail")
}

/// Records size and inode of every tracked log and the free space of every
/// sampled filesystem. A file that vanished between samples records
/// nothing; any other failure is recorded in `s.unavailable`.
pub fn sample(root: &Sysroot, logs: &[String], filesystems: &[String], s: &mut Sample) {
    for p in logs {
        match root.stat(p) {
            Ok(st) => {
                s.gauges.insert(log_key(p, "size"), st.size as f64);
                // Kept below 2^52 so the f64 stays exact; only changes matter.
                s.gauges
                    .insert(log_key(p, "ino"), (st.ino % (1 << 52)) as f64);
            }
            Err(ReadError::NotFound) => {}
            Err(e) => {
                s.unavailable.insert(p.clone(), e);
            }
        }
    }
    for m in filesystems {
        match block::statvfs(root, m) {
            Ok(u) => {
                s.gauges.insert(fs_key(m), u.avail_bytes() as f64);
            }
            Err(ReadError::NotFound) => {}
            Err(e) => {
                s.unavailable.insert(format!("statvfs({m})"), e);
            }
        }
    }
}

/// Real (block-backed) mounts, longest mount point first, for prefix lookup.
fn real_mounts(mounts: &[Mount]) -> Vec<&Mount> {
    let mut v: Vec<&Mount> = mounts
        .iter()
        .filter(|m| m.source.starts_with('/') && m.usage.is_ok())
        .collect();
    v.sort_by_key(|m| std::cmp::Reverse(m.mount_point.len()));
    v
}

/// Mount point holding `path`.
pub fn mount_of(mounts: &[&Mount], path: &str) -> Option<String> {
    mounts
        .iter()
        .find(|m| {
            m.mount_point == "/"
                || path == m.mount_point
                || path.starts_with(&format!("{}/", m.mount_point))
        })
        .map(|m| m.mount_point.clone())
}

/// `fnmatch(3)` with `FNM_PATHNAME`: `*` and `?` never match `/`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    fn go(p: &[u8], t: &[u8]) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some(b'*') => {
                let rest = &p[1..];
                let mut i = 0;
                loop {
                    if go(rest, &t[i..]) {
                        return true;
                    }
                    if i == t.len() || t[i] == b'/' {
                        return false;
                    }
                    i += 1;
                }
            }
            Some(b'?') => !t.is_empty() && t[0] != b'/' && go(&p[1..], &t[1..]),
            Some(b'[') => {
                let Some(close) = p.iter().skip(2).position(|&c| c == b']').map(|i| i + 2) else {
                    return t.first() == Some(&b'[') && go(&p[1..], &t[1..]);
                };
                let Some(&c) = t.first() else { return false };
                if c == b'/' {
                    return false;
                }
                let mut set = &p[1..close];
                let negate = matches!(set.first(), Some(b'!') | Some(b'^'));
                if negate {
                    set = &set[1..];
                }
                let mut hit = false;
                let mut i = 0;
                while i < set.len() {
                    if i + 2 < set.len() && set[i + 1] == b'-' {
                        hit |= set[i] <= c && c <= set[i + 2];
                        i += 3;
                    } else {
                        hit |= set[i] == c;
                        i += 1;
                    }
                }
                hit != negate && go(&p[close + 1..], &t[1..])
            }
            Some(&c) => t.first() == Some(&c) && go(&p[1..], &t[1..]),
        }
    }
    go(pattern.as_bytes(), text.as_bytes())
}

fn has_glob(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

/// Whether a path reference found in a job covers `path`.
pub fn ref_covers(r: &str, path: &str) -> bool {
    let r = r.trim_end_matches('/');
    if r.is_empty() {
        return false;
    }
    if r == path || (has_glob(r) && glob_match(r, path)) {
        return true;
    }
    let depth = r.split('/').filter(|c| !c.is_empty()).count();
    if depth < MIN_DIR_REF_DEPTH {
        return false;
    }
    if has_glob(r) {
        // A directory glob (`/srv/*/logs`) covering one of path's ancestors.
        let mut anc = path;
        while let Some((parent, _)) = anc.rsplit_once('/') {
            if parent.is_empty() {
                break;
            }
            if glob_match(r, parent) {
                return true;
            }
            anc = parent;
        }
        return false;
    }
    path.starts_with(&format!("{r}/"))
}

/// Absolute path references in shell-like text.
pub fn path_refs(text: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let line = line.trim_start();
        if line.starts_with('#') {
            continue;
        }
        for tok in line.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    ';' | '|' | '&' | '(' | ')' | '<' | '>' | '\'' | '"' | '=' | '`' | ','
                )
        }) {
            let tok = tok.trim_end_matches(['/', '.', ':']);
            if tok.len() > 1 && tok.starts_with('/') && !tok.starts_with("//") {
                out.insert(tok.to_string());
            }
        }
    }
    out.into_iter().collect()
}

/// Whether a file name looks like a rotated or compressed copy.
pub fn looks_rotated(name: &str) -> bool {
    const COMPRESSED: [&str; 6] = [".gz", ".xz", ".bz2", ".zst", ".lz4", ".zip"];
    let base = COMPRESSED
        .iter()
        .find_map(|e| name.strip_suffix(e))
        .unwrap_or(name);
    if base.len() != name.len() {
        return true;
    }
    let numeric_tail = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if let Some((_, tail)) = base.rsplit_once('.') {
        if numeric_tail(tail) {
            return true;
        }
    }
    // `name.N.log`, as tools that rotate their own logs name the copies
    // (open-vm-tools, many Java and .NET loggers).
    if let Some((_, tail)) = base.strip_suffix(".log").and_then(|b| b.rsplit_once('.')) {
        if numeric_tail(tail) {
            return true;
        }
    }
    if let Some((_, tail)) = base.rsplit_once('-') {
        let tail = tail.split('.').next().unwrap_or("");
        if tail.len() == 8 && numeric_tail(tail) {
            return true;
        }
    }
    false
}

/// Whether `sibling` is a rotated copy of the file named `name`:
/// `name.N`, `name.N.gz`, `name-YYYYMMDD[.gz]`.
pub fn is_rotated_sibling(name: &str, sibling: &str) -> bool {
    // pm2-logrotate: `app-out.log` -> `app-out__<timestamp>.log[.gz]`.
    if let Some(stem) = name.strip_suffix(".log") {
        if let Some(rest) = sibling
            .strip_prefix(stem)
            .and_then(|r| r.strip_prefix("__"))
        {
            let rest = rest.strip_suffix(".gz").unwrap_or(rest);
            return rest.strip_suffix(".log").is_some_and(|ts| {
                ts.len() >= 8 && ts.bytes().next().is_some_and(|b| b.is_ascii_digit())
            });
        }
    }
    // `name.log` -> `name.N.log[.gz]`.
    if let Some(stem) = name.strip_suffix(".log") {
        if let Some(n) = sibling
            .strip_prefix(stem)
            .and_then(|r| r.strip_prefix('.'))
            .map(|r| r.strip_suffix(".gz").unwrap_or(r))
            .and_then(|r| r.strip_suffix(".log"))
        {
            if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) {
                return true;
            }
        }
    }
    let Some(rest) = sibling.strip_prefix(name) else {
        return false;
    };
    let digits = |s: &str, n: Option<usize>| {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && n.is_none_or(|n| s.len() == n)
    };
    let strip_ext = |s: &str| {
        [".gz", ".xz", ".bz2", ".zst", ".lz4"]
            .iter()
            .find_map(|e| s.strip_suffix(e))
            .unwrap_or(s)
            .to_string()
    };
    if let Some(n) = rest.strip_prefix('.') {
        return digits(&strip_ext(n), None);
    }
    if let Some(d) = rest.strip_prefix('-') {
        return digits(&strip_ext(d), Some(8));
    }
    false
}

struct Budget {
    files: usize,
}

impl Budget {
    /// Charges one file read; `false` once exhausted.
    fn take(&mut self) -> bool {
        if self.files == 0 {
            return false;
        }
        self.files -= 1;
        true
    }
}

/// Reads a small text file (scripts, configs) within the job budget.
fn read_text(root: &Sysroot, path: &str, budget: &mut Budget) -> Option<Result<String, ReadError>> {
    if !budget.take() {
        return None;
    }
    Some(root.read_limited(path, MAX_JOB_BYTES).and_then(|t| {
        if t.contains('\0') {
            Err(ReadError::Io("binary file".into()))
        } else {
            Ok(t)
        }
    }))
}

/// Parses logrotate configuration text: rule patterns, and `include`
/// targets.
/// A logrotate block: its patterns and effective settings.
pub type RotateBlock = (Vec<String>, Directives);

/// Parses a logrotate configuration into blocks `(patterns, settings)`,
/// include targets, and the global settings in effect at the end of the
/// file. `globals` are the defaults inherited from the including file.
pub fn parse_logrotate_blocks(
    text: &str,
    mut globals: Directives,
) -> (Vec<RotateBlock>, Vec<String>, Directives) {
    let mut blocks: Vec<RotateBlock> = Vec::new();
    let mut current = Directives::default();
    let mut includes = Vec::new();
    let mut pending: Vec<String> = Vec::new();
    let mut depth = 0usize;
    let mut in_script = false;
    for raw in text.lines() {
        let line = raw.trim();
        if in_script {
            if line == "endscript" {
                in_script = false;
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if depth > 0 {
            if matches!(
                line,
                "postrotate" | "prerotate" | "firstaction" | "lastaction" | "preremove"
            ) {
                in_script = true;
            } else if line.starts_with('}') {
                depth -= 1;
                if depth == 0 {
                    if let Some(b) = blocks.last_mut() {
                        b.1 = current.over(globals);
                    }
                }
            } else {
                current.apply(line);
            }
            continue;
        }
        if !line.contains('{')
            && !line.starts_with('/')
            && !line.starts_with('"')
            && globals.apply(line)
        {
            continue;
        }
        let mut rest = line;
        if let Some(arg) = rest.strip_prefix("include") {
            if arg.starts_with(char::is_whitespace) {
                includes.push(arg.trim().trim_matches('"').to_string());
                continue;
            }
        }
        let opens = rest.contains('{');
        if opens {
            rest = rest.split('{').next().unwrap_or("");
        }
        let chars = rest.chars().peekable();
        let mut tok = String::new();
        let mut quoted = false;
        for c in chars {
            match c {
                '"' => quoted = !quoted,
                c if c.is_whitespace() && !quoted => {
                    if tok.starts_with('/') {
                        pending.push(std::mem::take(&mut tok));
                    }
                    tok.clear();
                }
                c => tok.push(c),
            }
        }
        if tok.starts_with('/') {
            pending.push(tok);
        }
        if opens {
            current = Directives::default();
            blocks.push((std::mem::take(&mut pending), globals));
            depth += 1;
            if line.trim_end().ends_with('}') {
                depth -= 1; // one-line block
            }
        }
    }
    (blocks, includes, globals)
}

/// Splits a crontab line into its command, or `None` for comments,
/// variable assignments and malformed lines. `user_field`: the line has a
/// user column (`/etc/crontab`, `/etc/cron.d/*`).
pub fn cron_command(line: &str, user_field: bool) -> Option<&str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let first = line.split_whitespace().next()?;
    if !first.starts_with('@') && first.contains('=') {
        return None; // MAILTO=..., SHELL=...
    }
    let fields = if first.starts_with('@') { 1 } else { 5 } + usize::from(user_field);
    let mut rest = line;
    for _ in 0..fields {
        rest = rest.trim_start();
        let end = rest.find(char::is_whitespace)?;
        rest = &rest[end..];
    }
    let cmd = rest.trim();
    (!cmd.is_empty()).then_some(cmd)
}

fn scan_cron(root: &Sysroot, inv: &mut LogInventory, budget: &mut Budget) -> Vec<(String, String)> {
    // (location, text) of every job, before following scripts.
    let mut jobs = Vec::new();
    let mut crontab = |path: &str,
                       user_field: bool,
                       inv: &mut LogInventory,
                       budget: &mut Budget| {
        match read_text(root, path, budget) {
            None => {}
            Some(Ok(text)) => {
                for (i, line) in text.lines().enumerate() {
                    if let Some(cmd) = cron_command(line, user_field) {
                        jobs.push((format!("{path}:{}", i + 1), cmd.to_string()));
                    }
                }
            }
            Some(Err(ReadError::NotFound)) => {}
            Some(Err(e)) => inv.gap(path, &e),
        }
    };
    crontab("/etc/crontab", true, inv, budget);
    for (dir, user_field) in [
        ("/etc/cron.d", true),
        ("/var/spool/cron/crontabs", false),
        ("/var/spool/cron", false),
    ] {
        match root.read_dir_names(dir, 4096) {
            Ok(mut names) => {
                names.sort();
                for n in names {
                    if n.starts_with('.') || n.ends_with('~') || n.contains(".dpkg-") {
                        continue;
                    }
                    let p = format!("{dir}/{n}");
                    if root.lstat(&p).is_ok_and(|s| s.kind == FileKind::File) {
                        crontab(&p, user_field, inv, budget);
                    }
                }
            }
            Err(ReadError::NotFound) => {}
            Err(e) => inv.gap(dir, &e),
        }
    }
    // run-parts directories: each script is a job.
    for period in ["hourly", "daily", "weekly", "monthly"] {
        let dir = format!("/etc/cron.{period}");
        let Ok(mut names) = root.read_dir_names(&dir, 4096) else {
            continue;
        };
        names.sort();
        for n in names {
            if n.starts_with('.') || n.contains(".dpkg-") || n == "placeholder" {
                continue;
            }
            let p = format!("{dir}/{n}");
            match read_text(root, &p, budget) {
                Some(Ok(text)) => jobs.push((p, text)),
                Some(Err(ReadError::NotFound)) | None => {}
                Some(Err(e)) => inv.gap(&p, &e),
            }
        }
    }
    jobs
}

/// Resolves a unit file through the unit search path.
fn unit_file(root: &Sysroot, unit: &str) -> Option<String> {
    UNIT_DIRS
        .iter()
        .map(|d| format!("{d}/{unit}"))
        .find(|p| root.exists(p))
}

fn masked(root: &Sysroot, unit: &str) -> bool {
    ["/etc/systemd/system", "/run/systemd/system"]
        .iter()
        .any(|d| {
            root.read_link(&format!("{d}/{unit}"))
                .is_ok_and(|t| t == "/dev/null")
        })
}

/// Enabled timers, from `timers.target.wants` links.
fn enabled_timers(root: &Sysroot) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for d in UNIT_DIRS {
        if let Ok(names) = root.read_dir_names(&format!("{d}/timers.target.wants"), 4096) {
            out.extend(names.into_iter().filter(|n| n.ends_with(".timer")));
        }
    }
    out.retain(|t| !masked(root, t));
    out
}

fn scan_timers(
    root: &Sysroot,
    inv: &mut LogInventory,
    budget: &mut Budget,
) -> Vec<(String, String)> {
    let mut jobs = Vec::new();
    for timer in enabled_timers(root) {
        let service = unit_file(root, &timer)
            .and_then(|f| match read_text(root, &f, budget) {
                Some(Ok(t)) => systemd::parse_ini(&t)
                    .into_iter()
                    .find(|(sec, k, _)| sec == "Timer" && k == "Unit")
                    .map(|(_, _, v)| v),
                _ => None,
            })
            .unwrap_or_else(|| timer.trim_end_matches(".timer").to_string() + ".service");
        let Some(file) = unit_file(root, &service) else {
            continue;
        };
        match read_text(root, &file, budget) {
            Some(Ok(t)) => {
                let exec: Vec<String> = systemd::parse_ini(&t)
                    .into_iter()
                    .filter(|(sec, k, _)| sec == "Service" && k.starts_with("Exec"))
                    .map(|(_, _, v)| v)
                    .collect();
                jobs.push((format!("{file} ({timer})"), exec.join("\n")));
            }
            Some(Err(e)) if e != ReadError::NotFound => inv.gap(&file, &e),
            _ => {}
        }
    }
    jobs
}

/// Script paths a job runs, worth following one level.
fn followable(r: &str) -> bool {
    ![
        "/bin/",
        "/sbin/",
        "/usr/bin/",
        "/usr/sbin/",
        "/dev/",
        "/proc/",
        "/sys/",
    ]
    .iter()
    .any(|p| r.starts_with(p))
        && !has_glob(r)
}

fn collect_jobs(root: &Sysroot, inv: &mut LogInventory, budget: &mut Budget) {
    let mut raw = scan_cron(root, inv, budget);
    raw.extend(scan_timers(root, inv, budget));
    for (location, text) in raw {
        let mut refs: BTreeSet<String> = path_refs(&text).into_iter().collect();
        for r in refs.clone() {
            if !followable(&r) || !root.lstat(&r).is_ok_and(|s| s.kind == FileKind::File) {
                continue;
            }
            match read_text(root, &r, budget) {
                Some(Ok(script)) => refs.extend(path_refs(&script)),
                Some(Err(ReadError::TooLarge(_))) => inv.limit(
                    &r,
                    format!("script larger than {MAX_JOB_BYTES} bytes was not scanned"),
                ),
                Some(Err(ReadError::Io(_))) | Some(Err(ReadError::NotFound)) => {}
                Some(Err(e)) => inv.gap(&r, &e),
                None => {}
            }
        }
        inv.jobs.push(Job {
            location,
            refs: refs.into_iter().collect(),
        });
    }
    if budget.files == 0 {
        inv.limit(
            "scheduled jobs",
            format!("stopped after reading {MAX_JOB_FILES} configuration and script files"),
        );
    }
}

fn collect_logrotate(
    root: &Sysroot,
    inv: &mut LogInventory,
    budget: &mut Budget,
    systemd_booted: bool,
) {
    let mut queue: VecDeque<String> = VecDeque::from(["/etc/logrotate.conf".to_string()]);
    let mut seen = BTreeSet::new();
    // Globals set in logrotate.conf before an include apply to the included
    // files; tracking them per file in order is close enough for defaults.
    let mut globals = Directives::default();
    while let Some(target) = queue.pop_front() {
        if !seen.insert(target.clone()) {
            continue;
        }
        if root.is_dir(&target) {
            match root.read_dir_names(&target, 4096) {
                Ok(mut names) => {
                    names.sort();
                    for n in names {
                        // logrotate's default tabooext list, abridged.
                        if n.starts_with('.')
                            || n.ends_with('~')
                            || [
                                ".dpkg-old",
                                ".dpkg-dist",
                                ".dpkg-new",
                                ".rpmsave",
                                ".rpmorig",
                                ".rpmnew",
                                ".disabled",
                                ".bak",
                                ".swp",
                            ]
                            .iter()
                            .any(|e| n.ends_with(e))
                        {
                            continue;
                        }
                        queue.push_back(format!("{target}/{n}"));
                    }
                }
                Err(e) => inv.gap(&target, &e),
            }
            continue;
        }
        match read_text(root, &target, budget) {
            Some(Ok(text)) => {
                let (blocks, includes, g) = parse_logrotate_blocks(&text, globals);
                if target == "/etc/logrotate.conf" {
                    globals = g;
                }
                for (patterns, d) in blocks {
                    inv.logrotate
                        .rules
                        .extend(patterns.into_iter().map(|pattern| LogrotateRule {
                            pattern,
                            file: target.clone(),
                            period_s: d.period_s,
                            max_bytes: d.max_bytes,
                            min_bytes: d.min_bytes,
                            size_only: d.size_only.unwrap_or(false),
                            notifempty: d.notifempty.unwrap_or(false),
                        }));
                }
                queue.extend(includes);
            }
            Some(Err(ReadError::NotFound)) | None => {}
            Some(Err(e)) => inv.gap(&target, &e),
        }
    }
    if inv.logrotate.rules.is_empty() {
        return;
    }
    for f in LOGROTATE_STATE {
        match root.read_limited(f, 4 << 20) {
            Ok(t) => {
                inv.logrotate.last_rotated = parse_logrotate_state(&t);
                break;
            }
            Err(ReadError::NotFound) => {}
            Err(e) => {
                inv.gap(f, &e);
                break;
            }
        }
    }
    if enabled_timers(root).contains("logrotate.timer") {
        inv.logrotate.scheduled = Some("logrotate.timer is enabled".into());
        return;
    }
    let cron_ok = inv.cron_running != Some(false);
    if cron_ok {
        // Debian's cron.daily script exits early on systemd hosts, leaving
        // the job to the timer; it does not schedule anything there.
        let daily = "/etc/cron.daily/logrotate";
        if let Some(Ok(t)) = read_text(root, daily, budget) {
            if !(systemd_booted && t.contains("/run/systemd/system")) {
                inv.logrotate.scheduled = Some(format!("{daily} (cron)"));
                return;
            }
        }
        if let Some(j) = inv.jobs.iter().find(|j| {
            !j.location.starts_with(daily) && j.refs.iter().any(|r| r.ends_with("/logrotate"))
        }) {
            inv.logrotate.scheduled = Some(format!("{} runs logrotate", j.location));
        }
    }
}

/// Journal size settings in effect, as (value, file). Later files win.
fn collect_journald(
    root: &Sysroot,
    inv: &mut LogInventory,
    mounts: &[&Mount],
    budget: &mut Budget,
) {
    let j = &mut inv.journald;
    j.present = [
        "/run/systemd/journal",
        "/var/log/journal",
        "/run/log/journal",
    ]
    .iter()
    .any(|d| root.is_dir(d));
    if !j.present {
        return;
    }
    let mut files: Vec<String> = [
        "/etc/systemd/journald.conf",
        "/usr/lib/systemd/journald.conf",
    ]
    .iter()
    .find(|f| root.exists(f))
    .map(|f| vec![f.to_string()])
    .unwrap_or_default();
    // Drop-ins: sorted by file name; a name in a higher-priority directory
    // hides the same name in lower ones.
    let mut dropins: BTreeMap<String, String> = BTreeMap::new();
    for d in [
        "/usr/lib/systemd/journald.conf.d",
        "/usr/local/lib/systemd/journald.conf.d",
        "/run/systemd/journald.conf.d",
        "/etc/systemd/journald.conf.d",
    ] {
        if let Ok(names) = root.read_dir_names(d, 1024) {
            for n in names.into_iter().filter(|n| n.ends_with(".conf")) {
                dropins.insert(n.clone(), format!("{d}/{n}"));
            }
        }
    }
    files.extend(dropins.into_values());
    let mut storage = "auto".to_string();
    for f in files {
        let Some(Ok(text)) = read_text(root, &f, budget) else {
            continue;
        };
        for (sec, k, v) in systemd::parse_ini(&text) {
            if sec != "Journal" {
                continue;
            }
            match k.as_str() {
                "Storage" => storage = v,
                "SystemMaxUse" => inv.journald.max_use = Some((v, f.clone())),
                "SystemKeepFree" => inv.journald.keep_free = Some((v, f.clone())),
                _ => {}
            }
        }
    }
    let j = &mut inv.journald;
    j.persistent =
        storage == "persistent" || (storage == "auto" && root.is_dir("/var/log/journal"));
    j.dir = if j.persistent {
        "/var/log/journal"
    } else {
        "/run/log/journal"
    }
    .into();
    j.mount = mount_of(mounts, &j.dir);
    // Bounded walk: <dir>/<machine-id>/*.journal*.
    let mut entries = JOURNAL_MAX_ENTRIES;
    let mut size = 0u64;
    let dir = j.dir.clone();
    if let Ok(machines) = root.read_dir_names(&dir, entries) {
        entries = entries.saturating_sub(machines.len());
        for m in machines {
            let md = format!("{dir}/{m}");
            if !root.is_dir(&md) {
                continue;
            }
            match root.read_dir_names(&md, entries) {
                Ok(names) => {
                    entries = entries.saturating_sub(names.len());
                    for n in names.iter().filter(|n| n.contains(".journal")) {
                        if let Ok(st) = root.lstat(&format!("{md}/{n}")) {
                            size = size.saturating_add(st.size);
                        }
                    }
                }
                Err(ReadError::TooLarge(_)) => {
                    inv.gaps.push(LogGap {
                        source: md.clone(),
                        reason: format!(
                            "more than {JOURNAL_MAX_ENTRIES} journal files; size undercounted"
                        ),
                        permission_denied: false,
                    });
                }
                Err(_) => {}
            }
        }
    }
    inv.journald.current_size = size;
}

fn collect_daemon_default(root: &Sysroot, inv: &mut LogInventory, engine: &ContainerEngine) {
    if matches!(engine, ContainerEngine::Absent) {
        return;
    }
    let path = "/etc/docker/daemon.json";
    #[derive(serde::Deserialize, Default)]
    struct Daemon {
        #[serde(rename = "log-driver", default)]
        driver: Option<String>,
        #[serde(rename = "log-opts", default)]
        opts: Option<BTreeMap<String, serde_json::Value>>,
    }
    let (d, source) = match root.read_limited(path, MAX_JOB_BYTES) {
        Ok(t) => match serde_json::from_str::<Daemon>(&t) {
            Ok(d) => (d, path.to_string()),
            Err(e) => {
                inv.limit(path, format!("not valid JSON: {e}"));
                return;
            }
        },
        Err(ReadError::NotFound) => (Daemon::default(), "built-in default".to_string()),
        Err(e) => {
            inv.gap(path, &e);
            return;
        }
    };
    let cfg = LogConfig {
        driver: d.driver.unwrap_or_else(|| "json-file".into()),
        config: d.opts.map(|m| {
            m.into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        v.as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| v.to_string()),
                    )
                })
                .collect()
        }),
        size: None,
    };
    inv.daemon_default = Some(DaemonDefault {
        bound: cfg.bound(),
        driver: cfg.driver,
        source,
    });
}

/// Walks `/var/log` (depth and entry bounded) for log files: regular files
/// that are not rotated copies, outside the journal.
fn walk_varlog(root: &Sysroot, inv: &mut LogInventory) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut remaining = VARLOG_MAX_ENTRIES;
    let mut queue: VecDeque<(String, usize)> = VecDeque::from([(VARLOG.to_string(), 0)]);
    while let Some((dir, depth)) = queue.pop_front() {
        let names = match root.read_dir_names(&dir, remaining.max(1)) {
            Ok(n) => n,
            Err(ReadError::TooLarge(_)) => {
                inv.limit(
                    VARLOG,
                    format!("walk stopped after {VARLOG_MAX_ENTRIES} entries"),
                );
                break;
            }
            Err(ReadError::NotFound) => continue,
            Err(e) => {
                inv.gap(&dir, &e);
                continue;
            }
        };
        remaining = remaining.saturating_sub(names.len());
        for n in names {
            let p = format!("{dir}/{n}");
            // The journal has its own rule (LOG-003); the installer's
            // records are written once at install time.
            if p == "/var/log/journal" || p == "/var/log/installer" {
                continue;
            }
            let Ok(st) = root.lstat(&p) else { continue };
            match st.kind {
                FileKind::Dir if depth + 1 < VARLOG_MAX_DEPTH => queue.push_back((p, depth + 1)),
                // Fixed-size binary databases (one record per user), not logs.
                FileKind::File if matches!(n.as_str(), "lastlog" | "faillog" | "tallylog") => {}
                FileKind::File if !looks_rotated(&n) => out.push((p, st.size)),
                _ => {}
            }
        }
        if remaining == 0 {
            inv.limit(
                VARLOG,
                format!("walk stopped after {VARLOG_MAX_ENTRIES} entries"),
            );
            break;
        }
    }
    out
}

/// Whether descriptor `fd` of `pid` is open for writing, from `fdinfo`.
fn open_for_write(root: &Sysroot, pid: u32, fd: u32) -> Option<bool> {
    let text = root.read(&format!("/proc/{pid}/fdinfo/{fd}")).ok()?;
    let flags = text
        .lines()
        .find_map(|l| l.strip_prefix("flags:"))
        .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())?;
    Some(flags & 0o3 != 0) // O_WRONLY or O_RDWR
}

/// The logrotate rule whose pattern matches `path`.
fn covering_rule<'a>(inv: &'a LogInventory, path: &str) -> Option<&'a LogrotateRule> {
    inv.logrotate
        .rules
        .iter()
        .find(|r| glob_match(&r.pattern, path) || r.pattern == path)
}

/// Static rotation evidence for one file.
fn rotation_evidence(root: &Sysroot, inv: &LogInventory, path: &str, now_s: i64) -> Vec<String> {
    let mut ev = Vec::new();
    if let Some(how) = &inv.logrotate.scheduled {
        if let Some(r) = covering_rule(inv, path) {
            ev.push(format!(
                "logrotate rule {} in {} ({how})",
                r.pattern, r.file
            ));
        }
    }
    for j in &inv.jobs {
        // Timer services run without cron; cron entries need a cron daemon.
        let timer = j.location.ends_with(".timer)");
        if !timer && inv.cron_running == Some(false) {
            continue;
        }
        if let Some(r) = j.refs.iter().find(|r| ref_covers(r, path)) {
            ev.push(format!("scheduled job {} references {r}", j.location));
            break;
        }
    }
    if let Some(home) = pm2_home(path) {
        let module = format!("{home}/modules/pm2-logrotate");
        if root.is_dir(&module) {
            ev.push(format!("pm2-logrotate module installed ({module})"));
        }
    }
    if let Some((dir, name)) = path.rsplit_once('/') {
        let dir = if dir.is_empty() { "/" } else { dir };
        if let Ok(names) = root.read_dir_names(dir, MAX_SIBLING_LISTING) {
            let newest = names
                .iter()
                .filter(|n| is_rotated_sibling(name, n))
                .filter_map(|n| {
                    root.lstat(&format!("{}/{n}", dir.trim_end_matches('/')))
                        .ok()
                        .map(|s| (s.mtime, n))
                })
                .max();
            if let Some((mtime, n)) = newest {
                if now_s.saturating_sub(mtime) <= RECENT_ROTATION_S {
                    let days = now_s.saturating_sub(mtime) / 86_400;
                    ev.push(format!("rotated copy {n} written {days} day(s) ago"));
                }
            }
        }
    }
    ev
}

/// The PM2 home of a file in its `logs/` directory (`~/.pm2/logs/x.log`
/// -> `~/.pm2`). Only paths inside a directory named `.pm2` (the default)
/// or holding a `PM2_HOME`-style layout are treated as PM2 logs.
pub fn pm2_home(path: &str) -> Option<&str> {
    let (dir, _) = path.rsplit_once('/')?;
    let home = dir.strip_suffix("/logs")?;
    home.rsplit('/')
        .next()
        .filter(|n| *n == ".pm2")
        .map(|_| home)
}

/// Whether `comm` is the PM2 daemon (`PM2 v5.3.0: God`, truncated by the
/// kernel to 15 bytes).
pub fn is_pm2_daemon(comm: &str) -> bool {
    comm.starts_with("PM2 v")
}

pub fn inventory(
    root: &Sysroot,
    mounts: &Result<Vec<Mount>, ReadError>,
    processes: &Result<ProcessTable, ReadError>,
    engine: &ContainerEngine,
) -> LogInventory {
    let mut inv = LogInventory::default();
    let empty = Vec::new();
    let mounts_v = mounts.as_ref().unwrap_or(&empty);
    let real = real_mounts(mounts_v);
    let now_s = (root.wall_unix_ms() / 1000) as i64;
    let mut budget = Budget {
        files: MAX_JOB_FILES,
    };

    inv.cron_running = processes.as_ref().ok().map(|t| {
        t.processes.iter().any(|p| {
            matches!(
                p.comm.as_str(),
                "cron" | "crond" | "anacron" | "fcron" | "cronie"
            )
        })
    });
    let systemd_booted = root.is_dir("/run/systemd/system");
    collect_jobs(root, &mut inv, &mut budget);
    collect_logrotate(root, &mut inv, &mut budget, systemd_booted);
    collect_journald(root, &mut inv, &real, &mut budget);
    collect_daemon_default(root, &mut inv, engine);

    // Candidates, in priority order; deduplicated by path.
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut candidates: Vec<(String, String, LogSource, Option<String>)> = Vec::new();
    if let ContainerEngine::Ok { containers, .. } = engine {
        for c in containers {
            if c.log_path.is_empty() || !seen.insert(c.log_path.clone()) {
                continue;
            }
            candidates.push((
                c.log_path.clone(),
                c.log_path.clone(),
                LogSource::Container {
                    name: c.name.clone(),
                },
                c.host_config.log_config.bound(),
            ));
        }
    }
    if let Ok(t) = processes {
        if t.open_files_truncated {
            inv.limit(
                "/proc/<pid>/fd",
                format!(
                    "more than {} candidate log files open; the rest were not checked",
                    crate::collectors::processes::MAX_OPEN_FILES
                ),
            );
        }
        let mut fdinfo_reads = MAX_FDINFO_READS;
        for of in &t.open_files {
            let comm = t.get(of.pid).map(|p| p.comm.clone()).unwrap_or_default();
            let unit = t.get(of.pid).and_then(|p| p.unit.clone());
            if !of.deleted && seen.contains(&of.path) {
                continue;
            }
            let writing = if fdinfo_reads > 0 {
                fdinfo_reads -= 1;
                open_for_write(root, of.pid, of.fd)
            } else {
                None
            };
            let fd_path = format!("/proc/{}/fd/{}", of.pid, of.fd);
            if of.deleted {
                let size = root.stat(&fd_path).map(|s| s.size).unwrap_or(0);
                inv.deleted.push(DeletedFile {
                    pid: of.pid,
                    fd: of.fd,
                    comm: comm.clone(),
                    unit,
                    path: of.path.clone(),
                    size,
                    writing,
                    mount: mount_of(&real, &of.path),
                });
                if writing == Some(true) {
                    candidates.push((
                        of.path.clone(),
                        fd_path,
                        LogSource::Deleted { pid: of.pid, comm },
                        None,
                    ));
                }
            } else if writing == Some(true) && seen.insert(of.path.clone()) {
                candidates.push((
                    of.path.clone(),
                    of.path.clone(),
                    LogSource::Open { pid: of.pid, comm },
                    None,
                ));
            }
        }
        if fdinfo_reads == 0 && t.open_files.len() > MAX_FDINFO_READS {
            inv.limit(
                "/proc/<pid>/fdinfo",
                format!("write mode checked for the first {MAX_FDINFO_READS} candidate files only"),
            );
        }
    }
    let mut varlog = walk_varlog(root, &mut inv);
    varlog.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    for (p, _) in varlog {
        if seen.insert(p.clone()) {
            candidates.push((p.clone(), p, LogSource::VarLog, None));
        }
    }
    if candidates.len() > MAX_TRACKED {
        inv.limit(
            "log files",
            format!(
                "{} candidate logs; only the first {MAX_TRACKED} are tracked",
                candidates.len()
            ),
        );
        candidates.truncate(MAX_TRACKED);
    }

    for (path, stat_path, source, engine_bound) in candidates {
        let size = match root.stat(&stat_path) {
            Ok(s) => s.size,
            Err(ReadError::NotFound) => continue,
            Err(e) => {
                inv.gap(&path, &e);
                continue;
            }
        };
        let is_container = matches!(source, LogSource::Container { .. });
        let mut rotation: Vec<String> = engine_bound
            .iter()
            .map(|b| format!("container engine limit: {b}"))
            .collect();
        if !matches!(source, LogSource::Deleted { .. }) {
            rotation.extend(rotation_evidence(root, &inv, &path, now_s));
        }
        let logrotate = covering_rule(&inv, &path).cloned();
        let last_rotated = inv.logrotate.last_rotated.get(&path).copied();
        inv.tracked.push(TrackedLog {
            logrotate,
            last_rotated,
            mount: mount_of(&real, &path),
            unbounded_container: is_container && engine_bound.is_none(),
            path,
            stat_path,
            source,
            size,
            rotation,
        });
    }
    if let ContainerEngine::Denied { socket } = engine {
        inv.gaps.push(LogGap {
            source: socket.clone(),
            reason: "permission denied: container logs and their limits were not checked".into(),
            permission_denied: true,
        });
    }

    // One mount point per device: bind mounts repeat the same numbers.
    let mut by_source: BTreeMap<&str, &str> = BTreeMap::new();
    for m in &real {
        let e = by_source
            .entry(m.source.as_str())
            .or_insert(m.mount_point.as_str());
        if m.mount_point.len() < e.len() {
            *e = m.mount_point.as_str();
        }
    }
    let mut fs: Vec<String> = by_source.values().map(|m| m.to_string()).collect();
    fs.sort();
    if fs.len() > MAX_FILESYSTEMS {
        inv.limit(
            "filesystems",
            format!(
                "{} filesystems; free space sampled for the first {MAX_FILESYSTEMS}",
                fs.len()
            ),
        );
        fs.truncate(MAX_FILESYSTEMS);
    }
    inv.filesystems = fs;
    inv
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pm2_layout_and_rotated_copies() {
        assert_eq!(
            pm2_home("/home/app/.pm2/logs/api-out.log"),
            Some("/home/app/.pm2")
        );
        assert_eq!(
            pm2_home("/root/.pm2/logs/worker-error-3.log"),
            Some("/root/.pm2")
        );
        assert_eq!(pm2_home("/var/log/logs/x.log"), None, "not under .pm2");
        assert_eq!(pm2_home("/home/app/.pm2/api-out.log"), None);
        assert!(is_pm2_daemon("PM2 v5.3.0: God"));
        assert!(!is_pm2_daemon("node"));
        assert!(is_rotated_sibling(
            "api-out.log",
            "api-out__2026-12-01_00-00-00.log"
        ));
        assert!(is_rotated_sibling(
            "api-out.log",
            "api-out__2026-12-01_00-00-00.log.gz"
        ));
        assert!(!is_rotated_sibling("api-out.log", "api-out__.log"));
        assert!(!is_rotated_sibling("api-out.log", "api-out__x.log"));
        assert!(!is_rotated_sibling("api-out.log", "api-other.log"));
    }

    #[test]
    fn logrotate_blocks_carry_frequency_and_size_with_global_defaults() {
        let conf = "weekly\nrotate 4\ncreate\ninclude /etc/logrotate.d\n";
        let (b, inc, g) = parse_logrotate_blocks(conf, Directives::default());
        assert!(b.is_empty());
        assert_eq!(inc, vec!["/etc/logrotate.d"]);
        assert_eq!(
            g,
            Directives {
                period_s: Some(604_800),
                ..Default::default()
            }
        );
        // Debian's /etc/logrotate.d/rsyslog: no frequency of its own.
        let rsyslog = "/var/log/syslog\n/var/log/daemon.log\n{\n\trotate 4\n\tmissingok\n\tpostrotate\n\t\tdaily\n\t\t/usr/lib/rsyslog/rsyslog-rotate\n\tendscript\n}\n/var/log/app.log {\n  daily\n  maxsize 100M\n}\n/srv/x.log { hourly; }\n/srv/y.log {\n  size=2G\n}\n";
        let (b, _, _) = parse_logrotate_blocks(rsyslog, g);
        assert_eq!(b[0].0, vec!["/var/log/syslog", "/var/log/daemon.log"]);
        assert_eq!(
            b[0].1,
            Directives {
                period_s: Some(604_800),
                ..Default::default()
            },
            "global weekly; 'daily' inside a script is ignored"
        );
        assert_eq!(
            b[1].1,
            Directives {
                period_s: Some(86_400),
                max_bytes: Some(100 << 20),
                size_only: Some(false),
                ..Default::default()
            }
        );
        assert_eq!(b[3].1.max_bytes, Some(2 << 30));
        assert_eq!(b[3].1.size_only, Some(true));
        let (w, _, _) = parse_logrotate_blocks(
            "/var/log/wtmp {\n monthly\n minsize 1M\n notifempty\n}\n",
            Directives::default(),
        );
        assert_eq!(w[0].1.min_bytes, Some(1 << 20));
        assert_eq!(w[0].1.notifempty, Some(true));
        assert_eq!(logrotate_size("100k"), Some(100 << 10));
        assert_eq!(logrotate_size("100"), Some(100));
        assert_eq!(logrotate_size("1G"), Some(1 << 30));
        assert_eq!(logrotate_size("x"), None);
        assert_eq!(logrotate_size(""), None);
        assert_eq!(logrotate_size("99999999999999999999G"), None);
    }

    #[test]
    fn logrotate_state_parsing() {
        let st = parse_logrotate_state(
            "logrotate state -- version 2\n\"/var/log/syslog\" 2026-11-1-6:25:1\n\"/var/log/a b.log\" 2026-12-24-0:0:0\n/var/log/old.log 2025-1-31\n\"/bad\" 2026-13-1-0:0:0\n\"/bad2\" garbage\n",
        );
        assert_eq!(
            st.get("/var/log/syslog"),
            Some(&(crate::util::days_from_civil(2026, 11, 1) * 86_400 + 6 * 3600 + 25 * 60 + 1))
        );
        assert!(st.contains_key("/var/log/a b.log"));
        assert_eq!(
            st.get("/var/log/old.log"),
            Some(&(crate::util::days_from_civil(2025, 1, 31) * 86_400))
        );
        assert!(!st.contains_key("/bad") && !st.contains_key("/bad2"));
        assert_eq!(crate::util::days_from_civil(1970, 1, 1), 0);
        assert_eq!(crate::util::days_from_civil(2000, 3, 1), 11_017);
    }

    #[test]
    fn numbered_log_copies_count_as_rotation() {
        assert!(looks_rotated("vmware-vmsvc-root.1.log"));
        assert!(looks_rotated("app.12.log.gz"));
        assert!(!looks_rotated("vmware-vmsvc-root.log"));
        assert!(!looks_rotated("v1.log"), "no dot before the number");
        assert!(!looks_rotated("app.x.log"));
        assert!(is_rotated_sibling(
            "vmware-vmsvc-root.log",
            "vmware-vmsvc-root.1.log"
        ));
        assert!(is_rotated_sibling("app.log", "app.3.log.gz"));
        assert!(!is_rotated_sibling("app.log", "app..log"));
        assert!(!is_rotated_sibling("app.log", "app.a.log"));
        assert!(!is_rotated_sibling("app.log", "app-other.1.log"));
    }
}

//! Filesystem root abstraction.
//!
//! Every collector reads `/proc`, `/sys` and `/etc` through a [`Sysroot`]
//! instead of touching absolute paths directly. On a live host the root is
//! `/`; in tests it is a fixture tree, which makes every parser and rule
//! deterministic on any operating system.
//!
//! A fixture tree may contain a `.headroom-fixture/` directory with:
//! - `meta.json`: clock and system constants for the snapshot (see [`FixtureMeta`]);
//! - `denied`: newline-separated absolute paths (prefixes) that must behave as
//!   if reading them failed with `EACCES`, so permission handling is testable
//!   even when the test suite runs as root;
//! - JSON substitutes for live-only sources (netlink socket dumps, container
//!   engine API responses, filesystem usage), read through [`Sysroot::fixture_json`].

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Default upper bound for a single text read. `/proc` and `/sys` files that
/// headroom parses are far smaller; anything larger is rejected rather than
/// buffered without limit.
pub const DEFAULT_READ_LIMIT: u64 = 4 * 1024 * 1024;

/// Why a read did not produce content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "detail")]
pub enum ReadError {
    /// The path does not exist (or the process it described has exited).
    NotFound,
    /// The kernel refused access (`EACCES`/`EPERM`).
    PermissionDenied,
    /// The kernel exposes the path but the feature is disabled or unsupported
    /// (`EOPNOTSUPP`, `EINVAL`), e.g. PSI files when booted with `psi=0`.
    Unsupported,
    /// The file exceeded the read budget; its content was not trusted.
    TooLarge(u64),
    /// Any other I/O failure, with its description.
    Io(String),
}

impl ReadError {
    pub fn from_io(err: &io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::NotFound => ReadError::NotFound,
            io::ErrorKind::PermissionDenied => ReadError::PermissionDenied,
            _ => match err.raw_os_error() {
                Some(libc::ESRCH) | Some(libc::ENOENT) => ReadError::NotFound,
                Some(libc::EACCES) | Some(libc::EPERM) => ReadError::PermissionDenied,
                Some(libc::EOPNOTSUPP) | Some(libc::EINVAL) | Some(libc::ENODEV) => {
                    ReadError::Unsupported
                }
                _ => ReadError::Io(err.to_string()),
            },
        }
    }
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::NotFound => f.write_str("not found"),
            ReadError::PermissionDenied => f.write_str("permission denied"),
            ReadError::Unsupported => f.write_str("not supported by this kernel/configuration"),
            ReadError::TooLarge(limit) => write!(f, "larger than the {limit}-byte read budget"),
            ReadError::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    #[default]
    File,
    Dir,
    Symlink,
    Other,
}

/// The parts of `stat(2)` headroom uses.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStat {
    pub size: u64,
    #[serde(default = "one")]
    pub ino: u64,
    /// Modification time, Unix seconds.
    #[serde(default)]
    pub mtime: i64,
    #[serde(default)]
    pub kind: FileKind,
}

fn one() -> u64 {
    1
}

/// Constants a fixture snapshot declares instead of querying the live kernel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureMeta {
    /// Monotonic clock reading for this snapshot, in nanoseconds.
    pub mono_ns: u64,
    /// Wall clock time for this snapshot, in Unix milliseconds.
    pub wall_unix_ms: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
    /// PID that `/proc/self` stands for in this fixture.
    #[serde(default)]
    pub self_pid: u32,
}

fn default_page_size() -> u64 {
    4096
}

#[derive(Debug, Clone)]
enum Backend {
    Host,
    Fixture {
        meta: FixtureMeta,
        denied: BTreeSet<String>,
    },
}

/// A virtualizable view of the root filesystem.
#[derive(Debug, Clone)]
pub struct Sysroot {
    root: PathBuf,
    backend: Backend,
}

impl Sysroot {
    /// The live host, rooted at `/`.
    pub fn host() -> Self {
        Sysroot {
            root: PathBuf::from("/"),
            backend: Backend::Host,
        }
    }

    /// A fixture tree. `meta.json` is mandatory so that time-dependent
    /// analysis never silently falls back to the live clock.
    pub fn fixture(root: impl Into<PathBuf>) -> Result<Self, String> {
        let root = root.into();
        let meta_path = root.join(".headroom-fixture/meta.json");
        let raw = fs::read_to_string(&meta_path)
            .map_err(|e| format!("fixture {}: {e}", meta_path.display()))?;
        let meta: FixtureMeta = serde_json::from_str(&raw)
            .map_err(|e| format!("fixture {}: {e}", meta_path.display()))?;
        let denied = match fs::read_to_string(root.join(".headroom-fixture/denied")) {
            Ok(s) => s
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(|l| l.trim_end_matches('/').to_string())
                .collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeSet::new(),
            Err(e) => return Err(format!("fixture denied list: {e}")),
        };
        Ok(Sysroot {
            root,
            backend: Backend::Fixture { meta, denied },
        })
    }

    pub fn is_host(&self) -> bool {
        matches!(self.backend, Backend::Host)
    }

    /// Resolves an absolute guest path (`/proc/stat`) inside the root.
    pub fn path(&self, abs: &str) -> PathBuf {
        debug_assert!(
            abs.starts_with('/'),
            "sysroot paths must be absolute: {abs}"
        );
        self.root.join(abs.trim_start_matches('/'))
    }

    fn check_denied(&self, abs: &str) -> Result<(), ReadError> {
        if let Backend::Fixture { denied, .. } = &self.backend {
            let abs = abs.trim_end_matches('/');
            for d in denied {
                if abs == d || abs.starts_with(&format!("{d}/")) {
                    return Err(ReadError::PermissionDenied);
                }
            }
        }
        Ok(())
    }

    /// Reads a text file with the default read budget.
    pub fn read(&self, abs: &str) -> Result<String, ReadError> {
        self.read_limited(abs, DEFAULT_READ_LIMIT)
    }

    /// Reads a text file, refusing files larger than `limit` bytes. The
    /// budget is enforced while reading, so an unexpectedly huge file is
    /// never fully buffered.
    pub fn read_limited(&self, abs: &str, limit: u64) -> Result<String, ReadError> {
        self.check_denied(abs)?;
        let file = fs::File::open(self.path(abs)).map_err(|e| ReadError::from_io(&e))?;
        let mut buf = Vec::new();
        file.take(limit.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| ReadError::from_io(&e))?;
        if buf.len() as u64 > limit {
            return Err(ReadError::TooLarge(limit));
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    /// Reads a single-line value (sysctl, sysfs attribute), trimmed.
    pub fn read_trimmed(&self, abs: &str) -> Result<String, ReadError> {
        self.read_limited(abs, 64 * 1024)
            .map(|s| s.trim().to_string())
    }

    /// Reads and parses a single integer value.
    pub fn read_u64(&self, abs: &str) -> Result<u64, ReadError> {
        let s = self.read_trimmed(abs)?;
        s.parse::<u64>()
            .map_err(|_| ReadError::Io(format!("{abs}: not an unsigned integer: {s:?}")))
    }

    /// Lists directory entry names, refusing directories with more than
    /// `max_entries` entries. Order is sorted for determinism.
    pub fn read_dir_names(&self, abs: &str, max_entries: usize) -> Result<Vec<String>, ReadError> {
        self.check_denied(abs)?;
        let rd = fs::read_dir(self.path(abs)).map_err(|e| ReadError::from_io(&e))?;
        let mut names = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| ReadError::from_io(&e))?;
            if names.len() >= max_entries {
                return Err(ReadError::TooLarge(max_entries as u64));
            }
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    /// Reads a symlink target as text.
    pub fn read_link(&self, abs: &str) -> Result<String, ReadError> {
        self.check_denied(abs)?;
        fs::read_link(self.path(abs))
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|e| ReadError::from_io(&e))
    }

    pub fn exists(&self, abs: &str) -> bool {
        self.check_denied(abs).is_ok() && self.path(abs).symlink_metadata().is_ok()
    }

    pub fn is_dir(&self, abs: &str) -> bool {
        self.check_denied(abs).is_ok() && self.path(abs).is_dir()
    }

    /// Monotonic clock in nanoseconds (fixture: declared value).
    pub fn mono_ns(&self) -> u64 {
        match &self.backend {
            Backend::Host => {
                let mut ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                // SAFETY: clock_gettime only writes into the provided timespec.
                let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
                if rc != 0 {
                    return 0;
                }
                (ts.tv_sec as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(ts.tv_nsec as u64)
            }
            Backend::Fixture { meta, .. } => meta.mono_ns,
        }
    }

    /// Wall clock in Unix milliseconds (fixture: declared value).
    pub fn wall_unix_ms(&self) -> u64 {
        match &self.backend {
            Backend::Host => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            Backend::Fixture { meta, .. } => meta.wall_unix_ms,
        }
    }

    pub fn page_size(&self) -> u64 {
        match &self.backend {
            Backend::Host => {
                // SAFETY: sysconf has no memory-safety preconditions.
                let v = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                if v > 0 { v as u64 } else { 4096 }
            }
            Backend::Fixture { meta, .. } => meta.page_size,
        }
    }

    /// PID of the running headroom process (fixture: declared value).
    pub fn self_pid(&self) -> u32 {
        match &self.backend {
            Backend::Host => std::process::id(),
            Backend::Fixture { meta, .. } => meta.self_pid,
        }
    }

    /// Metadata of a file, following symlinks (so `/proc/<pid>/fd/<n>`
    /// describes the open file, even when it was deleted). In a fixture,
    /// `.headroom-fixture/stat.json` (`{"<path>": {"size", "ino", "mtime"}}`)
    /// overrides the real metadata; files absent from it report their real
    /// size, inode 1 and mtime 0, so results never depend on checkout time.
    pub fn stat(&self, abs: &str) -> Result<FileStat, ReadError> {
        self.stat_impl(abs, true)
    }

    /// Like [`Sysroot::stat`] but does not follow a final symlink.
    pub fn lstat(&self, abs: &str) -> Result<FileStat, ReadError> {
        self.stat_impl(abs, false)
    }

    fn stat_impl(&self, abs: &str, follow: bool) -> Result<FileStat, ReadError> {
        self.check_denied(abs)?;
        if let Some(Ok(map)) =
            self.fixture_json::<std::collections::BTreeMap<String, FileStat>>("stat.json")
        {
            if let Some(st) = map.get(abs) {
                return Ok(st.clone());
            }
        }
        let p = self.path(abs);
        let md = if follow {
            fs::metadata(&p)
        } else {
            fs::symlink_metadata(&p)
        }
        .map_err(|e| ReadError::from_io(&e))?;
        use std::os::unix::fs::MetadataExt;
        let host = self.is_host();
        Ok(FileStat {
            size: md.len(),
            ino: if host { md.ino() } else { 1 },
            mtime: if host { md.mtime() } else { 0 },
            kind: if md.is_file() {
                FileKind::File
            } else if md.is_dir() {
                FileKind::Dir
            } else if md.file_type().is_symlink() {
                FileKind::Symlink
            } else {
                FileKind::Other
            },
        })
    }

    /// Reads a JSON substitute for a live-only source in a fixture tree.
    /// Returns `None` on a live host, so callers use the real source there.
    pub fn fixture_json<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
    ) -> Option<Result<T, ReadError>> {
        match &self.backend {
            Backend::Host => None,
            Backend::Fixture { .. } => {
                let abs = format!("/.headroom-fixture/{name}");
                Some(self.read(&abs).and_then(|raw| {
                    serde_json::from_str(&raw).map_err(|e| ReadError::Io(format!("{abs}: {e}")))
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("headroom-sysroot-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".headroom-fixture")).unwrap();
        fs::write(
            dir.join(".headroom-fixture/meta.json"),
            r#"{"mono_ns": 5, "wall_unix_ms": 7}"#,
        )
        .unwrap();
        dir
    }

    #[test]
    fn read_budget_is_enforced_at_exact_limit() {
        let dir = scratch("limit");
        fs::write(dir.join("f"), b"12345").unwrap();
        let root = Sysroot::fixture(&dir).unwrap();
        assert_eq!(root.read_limited("/f", 5).unwrap(), "12345");
        assert_eq!(root.read_limited("/f", 4), Err(ReadError::TooLarge(4)));
        assert_eq!(root.read_limited("/f", 0), Err(ReadError::TooLarge(0)));
        fs::write(dir.join("empty"), b"").unwrap();
        assert_eq!(root.read_limited("/empty", 0).unwrap(), "");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn denied_list_applies_to_prefixes_only_on_component_boundaries() {
        let dir = scratch("denied");
        fs::create_dir_all(dir.join("proc/10/fd")).unwrap();
        fs::create_dir_all(dir.join("proc/100")).unwrap();
        fs::write(dir.join("proc/100/stat"), "x").unwrap();
        fs::write(dir.join(".headroom-fixture/denied"), "/proc/10/fd\n").unwrap();
        let root = Sysroot::fixture(&dir).unwrap();
        assert_eq!(
            root.read_dir_names("/proc/10/fd", 10),
            Err(ReadError::PermissionDenied)
        );
        assert_eq!(root.read("/proc/100/stat").unwrap(), "x");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_meta_is_rejected() {
        let dir = std::env::temp_dir().join(format!("headroom-nometa-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(Sysroot::fixture(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dir_listing_budget() {
        let dir = scratch("dirs");
        fs::create_dir_all(dir.join("d")).unwrap();
        for i in 0..3 {
            fs::write(dir.join(format!("d/{i}")), "").unwrap();
        }
        let root = Sysroot::fixture(&dir).unwrap();
        assert_eq!(root.read_dir_names("/d", 3).unwrap().len(), 3);
        assert_eq!(root.read_dir_names("/d", 2), Err(ReadError::TooLarge(2)));
        fs::remove_dir_all(dir).unwrap();
    }
}

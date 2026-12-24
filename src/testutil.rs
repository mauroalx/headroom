//! Helpers for building throwaway fixture trees in unit tests. Directories
//! live under the system temp dir, are unique per process and call, and are
//! removed when the guard drops.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::sysroot::Sysroot;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

pub struct FixtureDir {
    pub path: PathBuf,
}

impl FixtureDir {
    pub fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "headroom-test-{}-{}-{}",
            std::process::id(),
            n,
            name
        ));
        assert!(path.starts_with(std::env::temp_dir()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(path.join(".headroom-fixture")).unwrap();
        let fx = FixtureDir { path };
        fx.write(
            ".headroom-fixture/meta.json",
            r#"{"mono_ns": 1000000000, "wall_unix_ms": 1798156800000, "self_pid": 1}"#,
        );
        fx
    }

    pub fn write(&self, rel: &str, content: &str) -> &Self {
        let p = self.path.join(rel.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
        self
    }

    pub fn symlink(&self, rel: &str, target: &str) -> &Self {
        let p = self.path.join(rel.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, p).unwrap();
        self
    }

    pub fn mkdir(&self, rel: &str) -> &Self {
        std::fs::create_dir_all(self.path.join(rel.trim_start_matches('/'))).unwrap();
        self
    }

    pub fn root(&self) -> Sysroot {
        Sysroot::fixture(&self.path).unwrap()
    }

    pub fn dir(&self) -> &Path {
        &self.path
    }
}

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

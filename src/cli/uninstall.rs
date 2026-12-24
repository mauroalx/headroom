//! `headroom uninstall` (RFC 0006): removes the running binary and, with
//! `--purge`, the files headroom created in its store. It never removes a
//! directory recursively: only files headroom itself creates are deleted,
//! and directories only once they are empty.

use std::fs;
use std::path::{Path, PathBuf};

use super::{EXIT_ERROR, EXIT_OK, UninstallArgs, ask, euid_root, out, watch};
use crate::store::{self, DB_FILE, Presence, Store, valid_id};
use crate::util;

/// Upper bound on dpkg list files read while checking package ownership.
const MAX_DPKG_LISTS: usize = 20_000;
/// Upper bound on bytes read from one dpkg list file.
const MAX_DPKG_LIST_BYTES: u64 = 8 * 1024 * 1024;

/// Whether `path` is one of the lines of a dpkg `.list` file.
pub fn listed_in(list: &str, path: &Path) -> bool {
    let p = path.to_string_lossy();
    list.lines().any(|l| l == p)
}

/// The package that owns `path`, according to dpkg's file lists.
pub(crate) fn dpkg_owner(path: &Path) -> Option<String> {
    let rd = fs::read_dir("/var/lib/dpkg/info").ok()?;
    for e in rd.take(MAX_DPKG_LISTS).flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(pkg) = name.strip_suffix(".list") else {
            continue;
        };
        if e.metadata()
            .map(|m| m.len() > MAX_DPKG_LIST_BYTES)
            .unwrap_or(true)
        {
            continue;
        }
        if let Ok(text) = fs::read_to_string(e.path()) {
            if listed_in(&text, path) {
                return Some(pkg.to_string());
            }
        }
    }
    None
}

/// Whether this process may create and delete entries in `dir`.
pub(crate) fn can_modify(dir: &Path) -> bool {
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    // SAFETY: valid NUL-terminated path; access only queries permissions.
    unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

/// The executable this process was started from.
pub(crate) fn current_binary() -> Result<PathBuf, String> {
    let exe = fs::read_link("/proc/self/exe")
        .map_err(|e| format!("cannot resolve the running binary: {e}"))?;
    let s = exe.to_string_lossy();
    if s.ends_with(" (deleted)") {
        return Err("the running binary was already removed".into());
    }
    let md = fs::symlink_metadata(&exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    if !md.is_file() {
        return Err(format!("{} is not a regular file", exe.display()));
    }
    Ok(exe)
}

/// Files and directories of a store that headroom created, and anything
/// else found there (kept).
#[derive(Debug, Default)]
struct StoreFiles {
    files: Vec<PathBuf>,
    /// Emptied before removal: campaign directories, then `campaigns/`.
    dirs: Vec<PathBuf>,
    foreign: Vec<PathBuf>,
    bytes: u64,
}

fn store_files(dir: &Path) -> Result<StoreFiles, String> {
    let mut sf = StoreFiles::default();
    let rd = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for e in rd {
        let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
        let name = e.file_name().to_string_lossy().into_owned();
        let p = e.path();
        let md = fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let ours_file = [
            DB_FILE.to_string(),
            format!("{DB_FILE}-wal"),
            format!("{DB_FILE}-shm"),
        ]
        .contains(&name);
        if ours_file && md.is_file() {
            sf.bytes += md.len();
            sf.files.push(p);
        } else if name == "campaigns" && md.is_dir() {
            campaign_files(&p, &mut sf)?;
            sf.dirs.push(p);
        } else {
            sf.foreign.push(p);
        }
    }
    Ok(sf)
}

fn campaign_files(dir: &Path, sf: &mut StoreFiles) -> Result<(), String> {
    for e in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        let md = fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        if !(valid_id(&name) && md.is_dir()) {
            sf.foreign.push(p);
            continue;
        }
        for f in fs::read_dir(&p).map_err(|e| format!("{}: {e}", p.display()))? {
            let f = f.map_err(|e| format!("{}: {e}", p.display()))?;
            let fp = f.path();
            let fmd = fs::symlink_metadata(&fp).map_err(|e| format!("{}: {e}", fp.display()))?;
            if f.file_name() == "watch.log" && fmd.is_file() {
                sf.bytes += fmd.len();
                sf.files.push(fp);
            } else {
                sf.foreign.push(fp);
            }
        }
        sf.dirs.insert(0, p);
    }
    Ok(())
}

pub fn run(a: UninstallArgs) -> Result<u8, String> {
    let exe = current_binary()?;
    if let Some(pkg) = dpkg_owner(&exe) {
        return Err(format!(
            "{} belongs to the package {pkg}; remove it with your package manager (apt remove {pkg})",
            exe.display()
        ));
    }
    let bin_dir = exe.parent().unwrap_or(Path::new("/"));
    if !can_modify(bin_dir) {
        return Err(format!(
            "cannot remove {}: no write permission on {} (installed as root? run `sudo headroom uninstall`)",
            exe.display(),
            bin_dir.display()
        ));
    }

    let store_dir = store::default_dir(euid_root())?;
    let mut purge: Option<(StoreFiles, Vec<String>)> = None;
    if a.purge {
        match store::presence(&store_dir) {
            Presence::Inaccessible(e) => return Err(store::inaccessible(&store_dir, &e)),
            Presence::Absent if !store_dir.exists() => {}
            _ => {
                if !can_modify(&store_dir) {
                    return Err(store::inaccessible(&store_dir, "permission denied"));
                }
                let running = match store::presence(&store_dir) {
                    Presence::Present => {
                        watch::running_campaigns(&Store::existing(store_dir.clone())?)?
                    }
                    _ => Vec::new(),
                };
                purge = Some((store_files(&store_dir)?, running));
            }
        }
    }

    let mut text = format!("Binary: {}\n", exe.display());
    match &purge {
        Some((sf, running)) => {
            text.push_str(&format!(
                "Store: {} ({} file(s), {})\n",
                store_dir.display(),
                sf.files.len(),
                util::fmt_bytes(sf.bytes)
            ));
            if !running.is_empty() {
                text.push_str(&format!(
                    "Running campaigns to stop first: {}\n",
                    running.join(", ")
                ));
            }
            if !sf.foreign.is_empty() {
                text.push_str("Not created by headroom, will be kept:\n");
                for f in &sf.foreign {
                    text.push_str(&format!("  {}\n", f.display()));
                }
            }
        }
        None if a.purge => text.push_str(&format!("Store: none in {}\n", store_dir.display())),
        None => text.push_str(&format!(
            "Store kept: {} (use --purge to remove it too)\n",
            store_dir.display()
        )),
    }
    let other = store::other_store_hint();
    if other.contains("/var/lib/headroom: use sudo") || other.contains("without sudo are in") {
        text.push_str(&format!("Also: {other}\n"));
    }
    eprint!("{text}");
    if !a.yes && !ask("Remove?")? {
        eprintln!("Aborted; nothing was removed.");
        return Ok(EXIT_ERROR);
    }

    if let Some((_, running)) = &purge {
        if !running.is_empty() {
            watch::stop_all(&Store::existing(store_dir.clone())?, running)?;
        }
        // List again: stopped campaigns may have written final files.
        let sf = store_files(&store_dir)?;
        for f in &sf.files {
            fs::remove_file(f).map_err(|e| format!("{}: {e}", f.display()))?;
        }
        for d in &sf.dirs {
            // Fails, and is left in place, only if it still holds files
            // headroom did not create.
            let _ = fs::remove_dir(d);
        }
        let _ = fs::remove_dir(&store_dir);
    }
    fs::remove_file(&exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    let kept = if store_dir.exists() && purge.is_some() {
        format!(
            " {} was kept because it holds other files.",
            store_dir.display()
        )
    } else {
        String::new()
    };
    out(&format!("headroom was removed.{kept}\n"))?;
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpkg_list_matching_is_exact() {
        let list = "/.\n/usr\n/usr/bin\n/usr/bin/headroom\n/usr/share/doc/headroom\n";
        assert!(listed_in(list, Path::new("/usr/bin/headroom")));
        assert!(!listed_in(list, Path::new("/usr/bin/head")));
        assert!(!listed_in(list, Path::new("/usr/local/bin/headroom")));
        assert!(!listed_in("", Path::new("/usr/bin/headroom")));
    }
}

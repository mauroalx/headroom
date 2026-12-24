//! `headroom update` and the update notice (RFC 0007).
//!
//! Trust model: `SHA256SUMS` of a release is signed with an Ed25519 key
//! held only by the release workflow; the public key is compiled in. An
//! archive is installed only if the signature over `SHA256SUMS` verifies,
//! the archive's SHA-256 matches its line, and the archive has exactly the
//! expected layout. Nothing on disk changes before all of that passes.

use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::cli::uninstall::{can_modify, current_binary, dpkg_owner};
use crate::cli::{EXIT_ERROR, EXIT_OK, UpdateArgs, ask, out};

/// The public repository releases come from.
const REPO: &str = "mauroalx/headroom";
/// Ed25519 public key that signs `SHA256SUMS` (hex: 93c467f1c129d67d94767382ba788780ffb956982cffa1ceb3f611b4e06f26fc).
/// The release workflow refuses to sign with any other key.
const RELEASE_PUBKEY: Option<[u8; 32]> = Some([
    0x93, 0xc4, 0x67, 0xf1, 0xc1, 0x29, 0xd6, 0x7d, 0x94, 0x76, 0x73, 0x82, 0xba, 0x78, 0x87, 0x80,
    0xff, 0xb9, 0x56, 0x98, 0x2c, 0xff, 0xa1, 0xce, 0xb3, 0xf6, 0x11, 0xb4, 0xe0, 0x6f, 0x26, 0xfc,
]);
const TARGET: &str = "x86_64-linux-musl";

const MAX_API_BYTES: u64 = 4 << 20;
const MAX_SUMS_BYTES: u64 = 64 << 10;
const MAX_SIG_BYTES: u64 = 1 << 10;
const MAX_ARCHIVE_BYTES: u64 = 64 << 20;
const MAX_BINARY_BYTES: u64 = 64 << 20;
const NOTICE_INTERVAL_S: u64 = 24 * 3600;

/// A release version: `MAJOR.MINOR.PATCH` with an optional `-rc.N`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    /// `u64::MAX` for a final release, so it sorts after its candidates.
    rc: u64,
}

impl Version {
    pub fn parse(s: &str) -> Option<Version> {
        let s = s.trim().strip_prefix('v').unwrap_or(s.trim());
        let (core, rc) = match s.split_once('-') {
            Some((c, pre)) => (c, pre.strip_prefix("rc.")?.parse().ok()?),
            None => (s, u64::MAX),
        };
        let mut it = core.split('.');
        let v = Version {
            major: it.next()?.parse().ok()?,
            minor: it.next()?.parse().ok()?,
            patch: it.next()?.parse().ok()?,
            rc,
        };
        it.next().is_none().then_some(v)
    }

    pub fn is_prerelease(&self) -> bool {
        self.rc != u64::MAX
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if self.is_prerelease() {
            write!(f, "-rc.{}", self.rc)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Asset {
    pub name: String,
    /// API URL; with `Accept: application/octet-stream` it serves the file.
    pub url: String,
    pub size: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Release {
    pub tag_name: String,
    #[serde(default)]
    pub draft: bool,
    /// Marked as a pre-release on GitHub, whatever the tag looks like.
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub assets: Vec<Asset>,
}

pub fn archive_name(v: &Version) -> String {
    format!("headroom-{v}-{TARGET}.tar.gz")
}

/// Published, installable releases (not drafts, with the archive, sums and
/// signature attached), newest first.
pub fn installable(releases: &[Release]) -> Vec<(Version, &Release)> {
    let mut out: Vec<(Version, &Release)> = releases
        .iter()
        .filter(|r| !r.draft)
        .filter_map(|r| Version::parse(&r.tag_name).map(|v| (v, r)))
        .filter(|(v, r)| {
            let has = |n: &str| r.assets.iter().any(|a| a.name == n);
            has(&archive_name(v)) && has("SHA256SUMS") && has("SHA256SUMS.sig")
        })
        .collect();
    out.sort_by_key(|e| std::cmp::Reverse(e.0));
    out
}

/// What `update` should do.
#[derive(Debug, PartialEq, Eq)]
pub enum Choice {
    UpToDate(Version),
    Install(Version),
    /// Two or more releases behind: the user picks, latest by default.
    Ask {
        latest: Version,
        behind: usize,
    },
}

/// Chooses the target from installable releases. Pre-releases are only
/// chosen when asked for by version.
pub fn choose(
    current: Version,
    list: &[(Version, &Release)],
    wanted: Option<Version>,
) -> Result<Choice, String> {
    if let Some(w) = wanted {
        return if list.iter().any(|(v, _)| *v == w) {
            Ok(Choice::Install(w))
        } else {
            Err(format!(
                "version {w} is not a published release with signed assets"
            ))
        };
    }
    // Pre-releases (an `-rc` version, or flagged on GitHub) are installed
    // only when asked for by version.
    let finals: Vec<Version> = list
        .iter()
        .filter(|(v, r)| !v.is_prerelease() && !r.prerelease)
        .map(|(v, _)| *v)
        .collect();
    let Some(&latest) = finals.first() else {
        return Err("no release with signed assets found (releases before update support carry no signature; install those by hand)".into());
    };
    if latest <= current {
        return Ok(Choice::UpToDate(latest));
    }
    let behind = finals.iter().filter(|v| **v > current).count();
    Ok(if behind >= 2 {
        Choice::Ask { latest, behind }
    } else {
        Choice::Install(latest)
    })
}

/// Verifies `sums` against `sig` with `key`, then the archive against its
/// line in `sums`. Returns the archive's hex digest.
pub fn verify(
    key: &[u8; 32],
    sums: &[u8],
    sig: &[u8],
    archive_name: &str,
    archive: &[u8],
) -> Result<String, String> {
    let key =
        VerifyingKey::from_bytes(key).map_err(|_| "invalid release public key".to_string())?;
    let sig = Signature::from_slice(sig)
        .map_err(|_| "SHA256SUMS.sig is not an Ed25519 signature".to_string())?;
    key.verify_strict(sums, &sig)
        .map_err(|_| "SHA256SUMS signature does not verify: the release was not signed by headroom's release key".to_string())?;
    let text = std::str::from_utf8(sums).map_err(|_| "SHA256SUMS is not text".to_string())?;
    let expected = text
        .lines()
        .filter_map(|l| {
            let (h, n) = l.split_once(char::is_whitespace)?;
            Some((h, n.trim().trim_start_matches('*')))
        })
        .find(|(_, n)| *n == archive_name)
        .map(|(h, _)| h.to_ascii_lowercase())
        .ok_or_else(|| format!("{archive_name} is not listed in SHA256SUMS"))?;
    let actual: String = Sha256::digest(archive)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if actual != expected {
        return Err(format!(
            "{archive_name}: SHA-256 {actual} does not match the signed {expected}"
        ));
    }
    Ok(actual)
}

/// Extracts the binary from a verified archive, which must contain exactly
/// `headroom-<v>-<target>/{headroom,LICENSE,NOTICE,README.md}` as regular
/// files: the directory name binds the archive to the version.
pub fn extract_binary(archive: &[u8], v: &Version) -> Result<Vec<u8>, String> {
    let top = format!("headroom-{v}-{TARGET}");
    let expected = ["headroom", "LICENSE", "NOTICE", "README.md"];
    let mut seen = Vec::new();
    let mut binary = None;
    let gz = flate2::read::GzDecoder::new(archive);
    let mut tar = tar::Archive::new(gz);
    let mut top_dir_seen = false;
    for entry in tar.entries().map_err(|e| format!("archive: {e}"))? {
        let mut e = entry.map_err(|e| format!("archive: {e}"))?;
        let path = e.path().map_err(|e| format!("archive: {e}"))?.into_owned();
        let p = path.to_string_lossy().into_owned();
        // `tar -czf x.tar.gz dir` records the directory itself first.
        if p.trim_end_matches('/') == top && e.header().entry_type().is_dir() && !top_dir_seen {
            top_dir_seen = true;
            continue;
        }
        let Some(name) = p.strip_prefix(&format!("{top}/")) else {
            return Err(format!("archive: unexpected entry {p:?}"));
        };
        if !expected.contains(&name) || seen.iter().any(|s: &String| s == name) {
            return Err(format!("archive: unexpected entry {p:?}"));
        }
        if !e.header().entry_type().is_file() {
            return Err(format!("archive: {p:?} is not a regular file"));
        }
        if e.size() > MAX_BINARY_BYTES {
            return Err(format!("archive: {p:?} is too large"));
        }
        if name == "headroom" {
            let mut buf = Vec::with_capacity(e.size() as usize);
            (&mut e)
                .take(MAX_BINARY_BYTES + 1)
                .read_to_end(&mut buf)
                .map_err(|e| format!("archive: {e}"))?;
            if buf.len() as u64 > MAX_BINARY_BYTES || !buf.starts_with(b"\x7fELF") {
                return Err("archive: the binary is not an ELF executable".into());
            }
            binary = Some(buf);
        }
        seen.push(name.to_string());
    }
    if seen.len() != expected.len() {
        return Err(format!("archive: expected {expected:?}, found {seen:?}"));
    }
    binary.ok_or_else(|| "archive: no binary".into())
}

/// Replaces `target` with `bytes` atomically: write a sibling file, fsync,
/// copy the mode, rename over. A crash leaves the old or the new binary.
pub fn replace_binary(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = target.parent().ok_or("binary has no parent directory")?;
    let mode = fs::metadata(target)
        .map_err(|e| format!("{}: {e}", target.display()))?
        .permissions()
        .mode()
        & 0o7777;
    let tmp = dir.join(format!(".headroom-update-{}", std::process::id()));
    let res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp, target)
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot replace {}: {e}", target.display()));
    }
    Ok(())
}

// ---------------------------------------------------------------- network

/// Repository, token and key in use. Development builds may point at
/// another repository with a token and key for testing; release builds
/// never read those variables and never send a token.
struct Source {
    repo: String,
    token: Option<String>,
    key: Option<[u8; 32]>,
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn source() -> Source {
    if cfg!(debug_assertions) {
        if let Ok(repo) = std::env::var("HEADROOM_UPDATE_REPO") {
            return Source {
                repo,
                token: std::env::var("GH_TOKEN").ok().filter(|t| !t.is_empty()),
                key: std::env::var("HEADROOM_UPDATE_PUBKEY")
                    .ok()
                    .and_then(|k| hex32(&k)),
            };
        }
    }
    Source {
        repo: REPO.into(),
        token: None,
        key: RELEASE_PUBKEY,
    }
}

fn agent(timeout: Duration) -> ureq::Agent {
    // ring rather than aws-lc-rs: no C/CMake toolchain beyond musl-gcc and
    // a much smaller static binary. Deprecated only because it lacks
    // post-quantum key exchange, which this one-shot download does not need.
    #[allow(deprecated)]
    let crypto = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(crypto)
        .root_certs(ureq::tls::RootCerts::WebPki)
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .user_agent(format!("headroom/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

/// GET from api.github.com. The token, when present, goes only there; the
/// HTTP client does not forward it across the redirect to the file host.
fn get(
    src: &Source,
    agent: &ureq::Agent,
    url: &str,
    accept: &str,
    limit: u64,
) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://api.github.com/") {
        return Err(format!("refusing to fetch {url}"));
    }
    let mut req = agent
        .get(url)
        .header("Accept", accept)
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(t) = &src.token {
        req = req.header("Authorization", &format!("Bearer {t}"));
    }
    let mut resp = req.call().map_err(|e| format!("{url}: {e}"))?;
    resp.body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|e| format!("{url}: {e}"))
}

fn releases(src: &Source, agent: &ureq::Agent) -> Result<Vec<Release>, String> {
    let url = format!(
        "https://api.github.com/repos/{}/releases?per_page=100",
        src.repo
    );
    let body = get(
        src,
        agent,
        &url,
        "application/vnd.github+json",
        MAX_API_BYTES,
    )?;
    serde_json::from_slice(&body).map_err(|e| format!("release list: {e}"))
}

fn asset(
    src: &Source,
    agent: &ureq::Agent,
    r: &Release,
    name: &str,
    limit: u64,
) -> Result<Vec<u8>, String> {
    let a = r
        .assets
        .iter()
        .find(|a| a.name == name)
        .ok_or_else(|| format!("{name} missing"))?;
    if a.size > limit {
        return Err(format!("{name} is larger than expected ({} bytes)", a.size));
    }
    get(src, agent, &a.url, "application/octet-stream", limit)
}

// ---------------------------------------------------------------- command

pub fn current() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("crate version is valid")
}

pub fn run(a: UpdateArgs) -> Result<u8, String> {
    let src = source();
    let cur = current();
    let ag = agent(Duration::from_secs(60));
    let list = releases(&src, &ag)?;
    let inst = installable(&list);
    let wanted = match &a.to {
        Some(v) => {
            Some(Version::parse(v).ok_or_else(|| format!("{v:?} is not a version like 0.2.4"))?)
        }
        None => None,
    };
    let target = match choose(cur, &inst, wanted)? {
        Choice::UpToDate(l) => {
            out(&format!(
                "headroom {cur} is up to date (latest release: {l}).\n"
            ))?;
            return Ok(EXIT_OK);
        }
        Choice::Install(v) => v,
        Choice::Ask { latest, behind } => {
            if a.check || a.yes || !std::io::stdin().is_terminal() {
                latest
            } else {
                eprint!(
                    "You are {behind} releases behind. Install the latest ({latest}), or type another version [{latest}]: "
                );
                let mut line = String::new();
                std::io::stdin()
                    .read_line(&mut line)
                    .map_err(|e| e.to_string())?;
                let line = line.trim();
                if line.is_empty() || line.eq_ignore_ascii_case("latest") {
                    latest
                } else {
                    let v = Version::parse(line)
                        .ok_or_else(|| format!("{line:?} is not a version like 0.2.4"))?;
                    match choose(cur, &inst, Some(v))? {
                        Choice::Install(v) => v,
                        _ => unreachable!("an explicit version yields Install or an error"),
                    }
                }
            }
        }
    };
    if target == cur {
        out(&format!("headroom {cur} is already installed.\n"))?;
        return Ok(EXIT_OK);
    }
    let exe = current_binary()?;
    if a.check {
        out(&format!(
            "Would update {} from {cur} to {target}.\n",
            exe.display()
        ))?;
        return Ok(EXIT_OK);
    }
    // Refuse early what could not be completed anyway.
    let key = src
        .key
        .ok_or("this build has no release signing key, so it cannot verify updates; install the new release by hand")?;
    if let Some(pkg) = dpkg_owner(&exe) {
        return Err(format!(
            "{} belongs to the {pkg} package; update it with the package manager",
            exe.display()
        ));
    }
    let dir = exe.parent().ok_or("binary has no parent directory")?;
    if !can_modify(dir) {
        return Err(format!(
            "cannot replace {}: no write permission on {} (installed as root? run `sudo headroom update`)",
            exe.display(),
            dir.display()
        ));
    }
    let (_, rel) = inst
        .iter()
        .find(|(v, _)| *v == target)
        .expect("target is installable");
    let name = archive_name(&target);
    eprintln!("Downloading {name} …");
    let sums = asset(&src, &ag, rel, "SHA256SUMS", MAX_SUMS_BYTES)?;
    let sig = asset(&src, &ag, rel, "SHA256SUMS.sig", MAX_SIG_BYTES)?;
    let archive = asset(&src, &ag, rel, &name, MAX_ARCHIVE_BYTES)?;
    let digest = verify(&key, &sums, &sig, &name, &archive)?;
    let binary = extract_binary(&archive, &target)?;
    eprintln!("Verified: signature of SHA256SUMS, sha256 {digest}");
    let older = if target < cur {
        " (older than the installed version)"
    } else {
        ""
    };
    eprintln!("Replace {} ({cur}) with {target}{older}.", exe.display());
    if !a.yes && !ask("Update?")? {
        eprintln!("Aborted; nothing was changed.");
        return Ok(EXIT_ERROR);
    }
    replace_binary(&exe, &binary)?;
    out(&format!("headroom updated to {target}.\n"))?;
    let _ = record_latest(
        inst.iter()
            .map(|(v, _)| *v)
            .find(|v| !v.is_prerelease())
            .unwrap_or(target),
    );
    Ok(EXIT_OK)
}

// ---------------------------------------------------------------- notice

/// Where the last check is recorded: a single version line in the store
/// directory, only if that directory already exists.
fn cache_file() -> Option<PathBuf> {
    let dir = crate::store::default_dir(crate::cli::euid_root()).ok()?;
    dir.is_dir().then(|| dir.join("latest-release"))
}

fn record_latest(v: Version) -> std::io::Result<()> {
    if let Some(p) = cache_file() {
        fs::write(p, format!("{v}\n"))?;
    }
    Ok(())
}

/// Prints a one-line notice when a newer release exists. Checks at most
/// once a day, only for an interactive stderr, never with `--json`, and
/// silently gives up on any failure.
pub fn notice(json: bool) {
    if json || std::env::var_os("HEADROOM_NO_UPDATE_CHECK").is_some_and(|v| !v.is_empty()) {
        return;
    }
    if !std::io::stderr().is_terminal() {
        return;
    }
    let Some(cache) = cache_file() else { return };
    let fresh = fs::metadata(&cache)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age.as_secs() < NOTICE_INTERVAL_S);
    let latest = if fresh {
        fs::read_to_string(&cache)
            .ok()
            .and_then(|s| Version::parse(&s))
    } else {
        let src = source();
        let url = format!("https://api.github.com/repos/{}/releases/latest", src.repo);
        let found = get(
            &src,
            &agent(Duration::from_secs(2)),
            &url,
            "application/vnd.github+json",
            1 << 20,
        )
        .ok()
        .and_then(|b| serde_json::from_slice::<Release>(&b).ok())
        .and_then(|r| Version::parse(&r.tag_name));
        // Record the attempt either way, so an offline host is not retried
        // on every run.
        let _ = fs::write(&cache, found.map(|v| format!("{v}\n")).unwrap_or_default());
        found
    };
    let cur = current();
    if let Some(l) = latest.filter(|l| *l > cur && !l.is_prerelease()) {
        eprintln!("headroom {l} is available (you have {cur}). Run `headroom update`.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn version_parsing_and_order() {
        assert_eq!(v("v0.2.3").to_string(), "0.2.3");
        assert_eq!(v("0.1.0-rc.1").to_string(), "0.1.0-rc.1");
        assert!(v("0.1.0-rc.1") < v("0.1.0"));
        assert!(v("0.1.0-rc.2") > v("0.1.0-rc.1"));
        assert!(v("0.2.10") > v("0.2.9"));
        assert!(v("1.0.0") > v("0.99.99"));
        for bad in [
            "",
            "0.2",
            "0.2.3.4",
            "a.b.c",
            "0.2.3-beta.1",
            "0.2.3-rc",
            "v",
            "0.2.-1",
        ] {
            assert!(Version::parse(bad).is_none(), "{bad:?}");
        }
    }

    fn rel(tag: &str, signed: bool) -> Release {
        let mut assets = vec![
            Asset {
                name: format!("headroom-{}-{TARGET}.tar.gz", tag.trim_start_matches('v')),
                url: String::new(),
                size: 1,
            },
            Asset {
                name: "SHA256SUMS".into(),
                url: String::new(),
                size: 1,
            },
        ];
        if signed {
            assets.push(Asset {
                name: "SHA256SUMS.sig".into(),
                url: String::new(),
                size: 1,
            });
        }
        Release {
            tag_name: tag.into(),
            draft: false,
            prerelease: false,
            assets,
        }
    }

    #[test]
    fn choosing_the_target() {
        let rs = vec![
            rel("v0.2.3", true),
            rel("v0.2.2", true),
            rel("v0.2.1", true),
            rel("v0.3.0-rc.1", true),
            rel("v0.2.4", false),
        ];
        let list = installable(&rs);
        assert_eq!(
            list.iter().map(|(v, _)| v.to_string()).collect::<Vec<_>>(),
            ["0.3.0-rc.1", "0.2.3", "0.2.2", "0.2.1"],
            "unsigned 0.2.4 excluded"
        );
        assert_eq!(
            choose(v("0.2.3"), &list, None),
            Ok(Choice::UpToDate(v("0.2.3")))
        );
        assert_eq!(
            choose(v("0.2.2"), &list, None),
            Ok(Choice::Install(v("0.2.3"))),
            "1 behind installs"
        );
        assert_eq!(
            choose(v("0.2.1"), &list, None),
            Ok(Choice::Ask {
                latest: v("0.2.3"),
                behind: 2
            }),
            "2 behind asks"
        );
        assert_eq!(
            choose(v("0.2.1"), &list, Some(v("0.2.2"))),
            Ok(Choice::Install(v("0.2.2")))
        );
        assert_eq!(
            choose(v("0.2.3"), &list, Some(v("0.2.1"))),
            Ok(Choice::Install(v("0.2.1"))),
            "downgrade allowed"
        );
        assert_eq!(
            choose(v("0.2.3"), &list, Some(v("0.3.0-rc.1"))),
            Ok(Choice::Install(v("0.3.0-rc.1")))
        );
        assert!(
            choose(v("0.2.1"), &list, Some(v("0.2.4"))).is_err(),
            "unsigned release refused"
        );
        assert!(
            choose(v("0.2.1"), &list, Some(v("9.9.9"))).is_err(),
            "unknown version refused"
        );
        assert!(choose(v("0.2.1"), &[], None).is_err());
        // A release flagged pre-release on GitHub, even with a plain tag, is
        // never "latest" and never counts as a release behind.
        let mut flagged = rel("v0.9.1", true);
        flagged.prerelease = true;
        let rs2 = vec![flagged, rel("v0.2.3", true)];
        let list2 = installable(&rs2);
        assert_eq!(
            choose(v("0.2.2"), &list2, None),
            Ok(Choice::Install(v("0.2.3")))
        );
        assert_eq!(
            choose(v("0.2.2"), &list2, Some(v("0.9.1"))),
            Ok(Choice::Install(v("0.9.1")))
        );
    }

    fn tar_gz(top: &str, entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (n, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o755);
            h.set_cksum();
            b.append_data(&mut h, format!("{top}/{n}"), *data).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    const ELF: &[u8] = b"\x7fELF-not-really";

    fn good(ver: &str) -> Vec<u8> {
        tar_gz(
            &format!("headroom-{ver}-{TARGET}"),
            &[
                ("headroom", ELF),
                ("LICENSE", b"l"),
                ("NOTICE", b"n"),
                ("README.md", b"r"),
            ],
        )
    }

    #[test]
    fn archive_layout_is_enforced() {
        assert_eq!(extract_binary(&good("0.2.4"), &v("0.2.4")).unwrap(), ELF);
        // As produced by `tar -czf x.tar.gz dir`: the directory entry first.
        let top = format!("headroom-0.2.4-{TARGET}");
        let dir_entry = |b: &mut tar::Builder<flate2::write::GzEncoder<Vec<u8>>>, path: &str| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Directory);
            h.set_size(0);
            h.set_mode(0o755);
            h.set_cksum();
            b.append_data(&mut h, path, &[][..]).unwrap();
        };
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        dir_entry(&mut b, &format!("{top}/"));
        for (n, d) in [
            ("headroom", ELF),
            ("LICENSE", &b"l"[..]),
            ("NOTICE", b"n"),
            ("README.md", b"r"),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_size(d.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, format!("{top}/{n}"), d).unwrap();
        }
        let with_dir = b.into_inner().unwrap().finish().unwrap();
        assert_eq!(extract_binary(&with_dir, &v("0.2.4")).unwrap(), ELF);
        // Any other directory, even under the top one, is refused.
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        dir_entry(&mut b, &format!("{top}/sub/"));
        let sub = b.into_inner().unwrap().finish().unwrap();
        assert!(extract_binary(&sub, &v("0.2.4")).is_err());
        assert!(
            extract_binary(&good("0.2.4"), &v("0.2.5")).is_err(),
            "directory names another version"
        );
        let top = format!("headroom-0.2.4-{TARGET}");
        let extra = tar_gz(
            &top,
            &[
                ("headroom", ELF),
                ("LICENSE", b""),
                ("NOTICE", b""),
                ("README.md", b""),
                ("evil.sh", b"x"),
            ],
        );
        assert!(extract_binary(&extra, &v("0.2.4")).is_err());
        let missing = tar_gz(&top, &[("headroom", ELF), ("LICENSE", b"")]);
        assert!(extract_binary(&missing, &v("0.2.4")).is_err());
        let notelf = tar_gz(
            &top,
            &[
                ("headroom", b"#!/bin/sh"),
                ("LICENSE", b""),
                ("NOTICE", b""),
                ("README.md", b""),
            ],
        );
        assert!(extract_binary(&notelf, &v("0.2.4")).is_err());
        let dup = tar_gz(
            &top,
            &[
                ("headroom", ELF),
                ("headroom", ELF),
                ("NOTICE", b""),
                ("README.md", b""),
            ],
        );
        assert!(extract_binary(&dup, &v("0.2.4")).is_err());
        assert!(extract_binary(b"not a gzip", &v("0.2.4")).is_err());
        // A symlink named like an expected file.
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        h.set_cksum();
        b.append_link(&mut h, format!("{top}/headroom"), "/bin/sh")
            .unwrap();
        let link = b.into_inner().unwrap().finish().unwrap();
        assert!(extract_binary(&link, &v("0.2.4")).is_err());
    }

    #[test]
    fn signature_and_checksum_are_both_required() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let archive = good("0.2.4");
        let name = archive_name(&v("0.2.4"));
        let hex: String = Sha256::digest(&archive)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let sums = format!("{hex}  {name}\n");
        let sig = sk.sign(sums.as_bytes()).to_bytes();
        assert_eq!(
            verify(&pk, sums.as_bytes(), &sig, &name, &archive),
            Ok(hex.clone())
        );

        let mut tampered = archive.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(
            verify(&pk, sums.as_bytes(), &sig, &name, &tampered)
                .unwrap_err()
                .contains("does not match")
        );

        // An attacker who replaces the archive and recomputes SHA256SUMS
        // cannot produce a valid signature.
        let fake_hex: String = Sha256::digest(&tampered)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let fake_sums = format!("{fake_hex}  {name}\n");
        assert!(
            verify(&pk, fake_sums.as_bytes(), &sig, &name, &tampered)
                .unwrap_err()
                .contains("signature")
        );

        let other = SigningKey::from_bytes(&[9u8; 32]);
        let other_sig = other.sign(fake_sums.as_bytes()).to_bytes();
        assert!(
            verify(&pk, fake_sums.as_bytes(), &other_sig, &name, &tampered)
                .unwrap_err()
                .contains("signature"),
            "wrong key"
        );
        assert!(
            verify(&pk, sums.as_bytes(), &[0u8; 10], &name, &archive).is_err(),
            "malformed signature"
        );
        assert!(
            verify(&pk, sums.as_bytes(), &sig, "other.tar.gz", &archive)
                .unwrap_err()
                .contains("not listed")
        );
    }

    #[test]
    fn replace_is_atomic_and_keeps_the_mode() {
        let fx = crate::testutil::FixtureDir::new("update-replace");
        let target = fx.dir().join("headroom");
        fs::write(&target, b"old").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o751)).unwrap();
        replace_binary(&target, b"new").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
            0o751
        );
        let leftovers: Vec<_> = fs::read_dir(fx.dir())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".headroom-update")
            })
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn release_builds_ignore_test_overrides() {
        // SAFETY: test-local environment change, single-threaded section.
        unsafe { std::env::set_var("HEADROOM_UPDATE_REPO", "someone/else") };
        let s = source();
        unsafe { std::env::remove_var("HEADROOM_UPDATE_REPO") };
        assert_eq!(s.repo == "someone/else", cfg!(debug_assertions));
        assert_eq!(hex32(&"ab".repeat(32)), Some([0xab; 32]));
        assert_eq!(hex32("ab"), None);
        assert_eq!(hex32(&"zz".repeat(32)), None);
    }
}

//! systemd unit and manager configuration lineage, plus PAM limits.
//!
//! Resolves where a service's effective resource directives come from:
//! unit fragment, drop-ins (in systemd's filename order), and the manager's
//! `Default*` settings. The live value in `/proc/<pid>/limits` stays the
//! source of truth; lineage explains it and detects pending restarts.

use std::collections::BTreeMap;

use crate::sysroot::Sysroot;

/// Unit search path, highest precedence first.
pub const UNIT_DIRS: [&str; 5] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

const MANAGER_DROPIN_DIRS: [&str; 4] = [
    "/etc/systemd/system.conf.d",
    "/run/systemd/system.conf.d",
    "/usr/local/lib/systemd/system.conf.d",
    "/usr/lib/systemd/system.conf.d",
];

/// systemd's built-in `DefaultLimitNOFILE` since v240 (soft 1024, hard 512Ki).
pub const BUILTIN_DEFAULT_NOFILE: (Option<u64>, Option<u64>) = (Some(1024), Some(524_288));

pub const TRACKED_DIRECTIVES: [&str; 8] = [
    "LimitNOFILE",
    "LimitNPROC",
    "LimitMEMLOCK",
    "TasksMax",
    "MemoryMax",
    "MemoryHigh",
    "CPUQuota",
    "Restart",
];

/// A directive value and the file that set it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sourced {
    pub value: String,
    pub source: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct UnitLineage {
    pub unit: String,
    pub fragment: Option<String>,
    pub masked: bool,
    pub dropins: Vec<String>,
    pub directives: BTreeMap<String, Sourced>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ManagerDefaults {
    pub default_limit_nofile: Option<Sourced>,
    pub default_tasks_max: Option<Sourced>,
    pub files: Vec<String>,
}

/// Parses an INI-style unit file into `(section, key, value)` triples,
/// handling comments and backslash line continuations.
pub fn parse_ini(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut section = String::new();
    let mut pending = String::new();
    for raw in text.lines() {
        let line = if pending.is_empty() {
            raw.trim().to_string()
        } else {
            format!("{pending} {}", raw.trim())
        };
        if let Some(stripped) = line.strip_suffix('\\') {
            pending = stripped.trim_end().to_string();
            continue;
        }
        pending.clear();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            out.push((section.clone(), k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

/// Parses `LimitNOFILE=` style values: `N`, `soft:hard`, `infinity`.
/// Returns `(soft, hard)` with `None` meaning unlimited.
pub fn parse_limit(v: &str) -> Option<(Option<u64>, Option<u64>)> {
    let one = |s: &str| -> Option<Option<u64>> {
        let s = s.trim();
        if s == "infinity" {
            Some(None)
        } else {
            s.parse().ok().map(Some)
        }
    };
    match v.split_once(':') {
        Some((s, h)) => Some((one(s)?, one(h)?)),
        None => {
            let x = one(v)?;
            Some((x, x))
        }
    }
}

fn apply(directives: &mut BTreeMap<String, Sourced>, path: &str, text: &str, section: &str) {
    for (sec, k, v) in parse_ini(text) {
        if sec != section || !TRACKED_DIRECTIVES.contains(&k.as_str()) {
            continue;
        }
        if v.is_empty() {
            directives.remove(&k); // empty assignment resets
        } else {
            directives.insert(
                k,
                Sourced {
                    value: v,
                    source: path.to_string(),
                },
            );
        }
    }
}

/// Collects `*.conf` drop-ins from `dirs`, de-duplicated by filename with
/// earlier (higher-precedence) directories winning, sorted by filename.
fn collect_dropins(root: &Sysroot, dirs: &[String]) -> Vec<String> {
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for d in dirs {
        let Ok(names) = root.read_dir_names(d, 4096) else {
            continue;
        };
        for n in names.into_iter().filter(|n| n.ends_with(".conf")) {
            by_name
                .entry(n.clone())
                .or_insert_with(|| format!("{d}/{n}"));
        }
    }
    by_name.into_values().collect()
}

pub fn unit_lineage(root: &Sysroot, unit: &str) -> UnitLineage {
    let mut l = UnitLineage {
        unit: unit.to_string(),
        ..Default::default()
    };
    // Template instances (`app@1.service`) fall back to `app@.service`.
    let template = unit.split_once('@').and_then(|(pre, rest)| {
        let suffix = rest.rsplit_once('.')?.1;
        Some(format!("{pre}@.{suffix}"))
    });
    for d in UNIT_DIRS {
        for candidate in std::iter::once(unit.to_string()).chain(template.clone()) {
            let path = format!("{d}/{candidate}");
            if let Ok(target) = root.read_link(&path) {
                if target == "/dev/null" {
                    l.masked = true;
                    l.fragment = Some(path);
                    break;
                }
            }
            if root.exists(&path) {
                l.fragment = Some(path);
                break;
            }
        }
        if l.fragment.is_some() {
            break;
        }
    }
    let unit_type = unit.rsplit_once('.').map(|(_, t)| t).unwrap_or("service");
    let mut dirs: Vec<String> = Vec::new();
    for d in UNIT_DIRS {
        dirs.push(format!("{d}/{unit_type}.d"));
        if let Some(t) = &template {
            dirs.push(format!("{d}/{t}.d"));
        }
        dirs.push(format!("{d}/{unit}.d"));
    }
    l.dropins = collect_dropins(root, &dirs);
    if let Some(frag) = l.fragment.clone().filter(|_| !l.masked) {
        if let Ok(text) = root.read(&frag) {
            apply(&mut l.directives, &frag, &text, "Service");
        }
    }
    for d in l.dropins.clone() {
        if let Ok(text) = root.read(&d) {
            apply(&mut l.directives, &d, &text, "Service");
        }
    }
    l
}

pub fn manager_defaults(root: &Sysroot) -> ManagerDefaults {
    let mut m = ManagerDefaults::default();
    let mut files = vec!["/etc/systemd/system.conf".to_string()];
    files.extend(collect_dropins(
        root,
        &MANAGER_DROPIN_DIRS.map(String::from),
    ));
    for f in files {
        let Ok(text) = root.read(&f) else { continue };
        m.files.push(f.clone());
        for (sec, k, v) in parse_ini(&text) {
            if sec != "Manager" {
                continue;
            }
            let slot = match k.as_str() {
                "DefaultLimitNOFILE" => &mut m.default_limit_nofile,
                "DefaultTasksMax" => &mut m.default_tasks_max,
                _ => continue,
            };
            *slot = (!v.is_empty()).then(|| Sourced {
                value: v,
                source: f.clone(),
            });
        }
    }
    m
}

/// A `nofile` entry from `/etc/security/limits.conf` or `limits.d`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PamLimit {
    pub domain: String,
    pub kind: String,
    pub value: String,
    pub source: String,
}

pub fn pam_nofile_limits(root: &Sysroot) -> Vec<PamLimit> {
    let mut files = vec!["/etc/security/limits.conf".to_string()];
    if let Ok(names) = root.read_dir_names("/etc/security/limits.d", 1024) {
        files.extend(
            names
                .into_iter()
                .filter(|n| n.ends_with(".conf"))
                .map(|n| format!("/etc/security/limits.d/{n}")),
        );
    }
    let mut out = Vec::new();
    for f in files {
        let Ok(text) = root.read(&f) else { continue };
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let t: Vec<&str> = line.split_whitespace().collect();
            if t.len() == 4 && t[2] == "nofile" {
                out.push(PamLimit {
                    domain: t[0].into(),
                    kind: t[1].into(),
                    value: t[3].into(),
                    source: f.clone(),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FixtureDir;

    #[test]
    fn limit_values() {
        assert_eq!(parse_limit("65536"), Some((Some(65536), Some(65536))));
        assert_eq!(parse_limit("1024:524288"), Some((Some(1024), Some(524288))));
        assert_eq!(parse_limit("infinity"), Some((None, None)));
        assert_eq!(parse_limit("1k"), None);
        assert_eq!(parse_limit(""), None);
    }

    #[test]
    fn ini_continuations_and_comments() {
        let p = parse_ini("[Service]\n# c\nExecStart=/bin/a \\\n  --b\nLimitNOFILE=10\n");
        assert_eq!(p[0].2, "/bin/a --b");
        assert_eq!(p[1], ("Service".into(), "LimitNOFILE".into(), "10".into()));
    }

    #[test]
    fn dropins_override_in_filename_order_and_reset() {
        let fx = FixtureDir::new("systemd");
        fx.write(
            "lib/systemd/system/api.service",
            "[Service]\nLimitNOFILE=1024\nTasksMax=100\n",
        )
        .write(
            "etc/systemd/system/api.service.d/20-a.conf",
            "[Service]\nLimitNOFILE=65536\n",
        )
        .write(
            "lib/systemd/system/api.service.d/10-b.conf",
            "[Service]\nLimitNOFILE=4096\nTasksMax=\n",
        )
        // Same filename in /etc shadows /lib.
        .write(
            "lib/systemd/system/api.service.d/20-a.conf",
            "[Service]\nLimitNOFILE=1\n",
        );
        let l = unit_lineage(&fx.root(), "api.service");
        assert_eq!(
            l.fragment.as_deref(),
            Some("/lib/systemd/system/api.service")
        );
        assert_eq!(l.dropins.len(), 2);
        let n = &l.directives["LimitNOFILE"];
        assert_eq!(n.value, "65536");
        assert_eq!(n.source, "/etc/systemd/system/api.service.d/20-a.conf");
        assert!(!l.directives.contains_key("TasksMax"));
    }

    #[test]
    fn masked_unit() {
        let fx = FixtureDir::new("systemd-mask");
        fx.symlink("etc/systemd/system/x.service", "/dev/null");
        assert!(unit_lineage(&fx.root(), "x.service").masked);
    }

    #[test]
    fn manager_defaults_and_pam() {
        let fx = FixtureDir::new("systemd-mgr");
        fx.write(
            "etc/systemd/system.conf",
            "[Manager]\n#DefaultLimitNOFILE=1\n",
        )
        .write(
            "etc/systemd/system.conf.d/limits.conf",
            "[Manager]\nDefaultLimitNOFILE=8192:524288\n",
        )
        .write(
            "etc/security/limits.conf",
            "* soft nofile 100000 # comment\n* hard nproc 5\n",
        );
        let m = manager_defaults(&fx.root());
        assert_eq!(m.default_limit_nofile.unwrap().value, "8192:524288");
        let p = pam_nofile_limits(&fx.root());
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].value, "100000");
    }
}

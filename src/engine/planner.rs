//! Remediation blueprints.
//!
//! Turns the actionable findings of a review into a step-by-step plan a
//! developer can read, copy and revert. headroom never applies it: the plan
//! is text (and optionally files in an output directory), nothing in `/etc`
//! is touched.
//!
//! Sysctls from all findings are consolidated into one drop-in file;
//! systemd directives into one override per unit; module options into one
//! file per module. Conflicting recommendations for the same key are
//! resolved to the largest value and reported.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use crate::model::{Action, Finding, Outcome, Review};
use crate::util;

pub const SYSCTL_FILE: &str = "/etc/sysctl.d/95-headroom.conf";
pub const OVERRIDE_NAME: &str = "headroom.conf";
pub const LOGROTATE_FILE: &str = "/etc/logrotate.d/headroom";
pub const JOURNALD_FILE: &str = "/etc/systemd/journald.conf.d/headroom.conf";
/// Shown with every log-handling step.
const LOG_CAUTION: &str = "[RISK] Log changes delete data: check retention requirements (audit, \
compliance, incident history) before installing. `copytruncate` can lose the lines written while \
the file is copied. Dry-run first: `sudo logrotate -d /etc/logrotate.d/headroom` changes nothing.";

/// A setting's value and the rules that asked for it.
type Requested = (String, Vec<String>);

/// One consolidated change with the findings that asked for it.
#[derive(Debug, Default)]
pub struct Plan {
    /// key -> (value, current, requesting rules)
    pub sysctls: BTreeMap<String, (String, Option<String>, Vec<String>)>,
    /// unit -> section -> directive -> (value, rules)
    pub overrides: BTreeMap<String, BTreeMap<String, BTreeMap<String, Requested>>>,
    /// module -> option -> (value, rules)
    pub modprobe: BTreeMap<String, BTreeMap<String, Requested>>,
    /// Log file -> rules asking for a logrotate rule.
    pub logrotate: BTreeMap<String, Vec<String>>,
    /// `[Journal]` key -> (value, rules).
    pub journald: BTreeMap<String, Requested>,
    pub conflicts: Vec<String>,
    /// Findings with a remediation, in severity order.
    pub steps: Vec<Finding>,
    /// Actionable findings with no remediation attached.
    pub unplanned: Vec<Finding>,
}

fn numeric(v: &str) -> Option<Vec<u64>> {
    let parts: Option<Vec<u64>> = v.split_whitespace().map(|t| t.parse().ok()).collect();
    parts.filter(|p| !p.is_empty())
}

/// Picks between two recommendations for the same key: the larger numeric
/// value (element-wise for vectors like `tcp_rmem`), else the first one.
fn merge_value(a: &str, b: &str) -> String {
    match (numeric(a), numeric(b)) {
        (Some(x), Some(y)) if x.len() == y.len() => x
            .iter()
            .zip(&y)
            .map(|(p, q)| p.max(q).to_string())
            .collect::<Vec<_>>()
            .join(" "),
        _ => a.to_string(),
    }
}

pub fn build(review: &Review) -> Plan {
    let mut p = Plan::default();
    for f in review.findings.iter().filter(|f| f.outcome.is_actionable()) {
        let Some(r) = &f.remediation else {
            p.unplanned.push(f.clone());
            continue;
        };
        for a in &r.actions {
            match a {
                Action::Sysctl {
                    key,
                    value,
                    current,
                } => {
                    let e = p
                        .sysctls
                        .entry(key.clone())
                        .or_insert_with(|| (value.clone(), current.clone(), Vec::new()));
                    if &e.0 != value {
                        let merged = merge_value(&e.0, value);
                        p.conflicts.push(format!(
                            "{key}: {} vs {value} requested; using {merged}",
                            e.0
                        ));
                        e.0 = merged;
                    }
                    if !e.2.contains(&f.rule_id) {
                        e.2.push(f.rule_id.clone());
                    }
                }
                Action::SystemdOverride { unit, .. } if !crate::rules::overridable_unit(unit) => {
                    // Only long-running services take [Service] drop-ins
                    // and can be restarted; scopes (login sessions,
                    // containers) and slices cannot.
                    p.conflicts.push(format!(
                        "{}: no systemd override generated for {unit:?} (only *.service units accept one); see the step's guidance",
                        f.rule_id
                    ));
                }
                Action::SystemdOverride {
                    unit,
                    section,
                    directives,
                } => {
                    let sec = p
                        .overrides
                        .entry(unit.clone())
                        .or_default()
                        .entry(section.clone())
                        .or_default();
                    for (k, v) in directives {
                        let e = sec
                            .entry(k.clone())
                            .or_insert_with(|| (v.clone(), Vec::new()));
                        if &e.0 != v {
                            let merged = merge_value(&e.0, v);
                            p.conflicts.push(format!(
                                "{unit} {k}: {} vs {v} requested; using {merged}",
                                e.0
                            ));
                            e.0 = merged;
                        }
                        if !e.1.contains(&f.rule_id) {
                            e.1.push(f.rule_id.clone());
                        }
                    }
                }
                Action::ModprobeOption {
                    module,
                    option,
                    value,
                } => {
                    let e = p
                        .modprobe
                        .entry(module.clone())
                        .or_default()
                        .entry(option.clone())
                        .or_insert_with(|| (value.clone(), Vec::new()));
                    if &e.0 != value {
                        let merged = merge_value(&e.0, value);
                        p.conflicts.push(format!(
                            "{module} {option}: {} vs {value} requested; using {merged}",
                            e.0
                        ));
                        e.0 = merged;
                    }
                    if !e.1.contains(&f.rule_id) {
                        e.1.push(f.rule_id.clone());
                    }
                }
                Action::Logrotate { path } if !safe_log_path(path) => {
                    p.conflicts.push(format!(
                        "{}: {path:?} cannot be written safely into a logrotate rule; no rule generated",
                        f.rule_id
                    ));
                }
                Action::Logrotate { path } => {
                    let e = p.logrotate.entry(path.clone()).or_default();
                    if !e.contains(&f.rule_id) {
                        e.push(f.rule_id.clone());
                    }
                }
                Action::Journald { key, value } => {
                    let e = p
                        .journald
                        .entry(key.clone())
                        .or_insert_with(|| (value.clone(), Vec::new()));
                    if &e.0 != value {
                        p.conflicts.push(format!(
                            "journald {key}: {} vs {value} requested; keeping {}",
                            e.0, e.0
                        ));
                    }
                    if !e.1.contains(&f.rule_id) {
                        e.1.push(f.rule_id.clone());
                    }
                }
                Action::AppSetting { .. } | Action::External { .. } => {}
            }
        }
        p.steps.push(f.clone());
    }
    p
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty() && self.unplanned.is_empty()
    }

    pub fn sysctl_file(&self) -> String {
        let mut s =
            String::from("# Generated by headroom. Review every value before installing.\n");
        for (k, (v, cur, rules)) in &self.sysctls {
            let _ = writeln!(
                s,
                "# {} (was: {})",
                rules.join(", "),
                cur.as_deref().unwrap_or("unknown")
            );
            let _ = writeln!(s, "{k} = {v}");
        }
        s
    }

    pub fn override_file(&self, unit: &str) -> Option<String> {
        let secs = self.overrides.get(unit)?;
        let mut s =
            String::from("# Generated by headroom. Review every value before installing.\n");
        for (sec, dirs) in secs {
            let _ = writeln!(s, "[{sec}]");
            for (k, (v, rules)) in dirs {
                let _ = writeln!(s, "# {}", rules.join(", "));
                let _ = writeln!(s, "{k}={v}");
            }
        }
        Some(s)
    }

    pub fn modprobe_file(&self, module: &str) -> Option<String> {
        let opts = self.modprobe.get(module)?;
        let joined: Vec<String> = opts.iter().map(|(o, (v, _))| format!("{o}={v}")).collect();
        let rules: Vec<&str> = opts
            .values()
            .flat_map(|(_, r)| r.iter().map(String::as_str))
            .collect();
        Some(format!(
            "# Generated by headroom ({}). Applied when the module is next loaded.\noptions {module} {}\n",
            rules.join(", "),
            joined.join(" ")
        ))
    }

    pub fn logrotate_file(&self) -> Option<String> {
        if self.logrotate.is_empty() {
            return None;
        }
        let mut s = String::from(
            "# Generated by headroom. Review before installing: rotation deletes old log data.\n\
             # Keeps 7 daily copies, rotating early at 100M. copytruncate keeps writers working\n\
             # without a reload, but can lose lines written during the copy.\n",
        );
        for (path, rules) in &self.logrotate {
            let _ = writeln!(s, "# {}", rules.join(", "));
            let _ = writeln!(
                s,
                "\"{path}\" {{\n    daily\n    maxsize 100M\n    rotate 7\n    compress\n    delaycompress\n    missingok\n    notifempty\n    copytruncate\n}}"
            );
        }
        Some(s)
    }

    pub fn journald_file(&self) -> Option<String> {
        if self.journald.is_empty() {
            return None;
        }
        let mut s = String::from(
            "# Generated by headroom. Review before installing: lower limits delete old journal entries.\n[Journal]\n",
        );
        for (k, (v, rules)) in &self.journald {
            let _ = writeln!(s, "# {}\n{k}={v}", rules.join(", "));
        }
        Some(s)
    }

    /// Read-only script that reports whether each change is in effect.
    pub fn verify_script(&self) -> String {
        let mut s = String::from(
            "#!/bin/sh\n# Generated by headroom: read-only checks that the planned changes are in effect.\n# It changes nothing.\nstatus=0\n",
        );
        let check = |s: &mut String, label: &str, cmd: &str, want: &str| {
            let _ = writeln!(
                s,
                "got=$({cmd} 2>/dev/null | tr -s ' \\t' ' ')\nif [ \"$got\" = \"{want}\" ]; then echo \"OK   {label} = $got\"; else echo \"TODO {label}: have '$got', want '{want}'\"; status=1; fi"
            );
        };
        for (k, (v, _, _)) in &self.sysctls {
            check(
                &mut s,
                k,
                &format!("sysctl -n {k}"),
                &v.split_whitespace().collect::<Vec<_>>().join(" "),
            );
        }
        for (unit, secs) in &self.overrides {
            for dirs in secs.values() {
                for (k, (v, _)) in dirs {
                    if k == "LimitNOFILE" {
                        let want = v.split(':').next_back().unwrap_or(v);
                        let _ = writeln!(
                            s,
                            "pid=$(systemctl show -p MainPID --value {unit} 2>/dev/null)\nif [ -n \"$pid\" ] && [ \"$pid\" != 0 ]; then got=$(awk '/Max open files/ {{print $5}}' /proc/$pid/limits); if [ \"$got\" = \"{want}\" ]; then echo \"OK   {unit} running with hard nofile $got\"; else echo \"TODO {unit}: running process has hard nofile '$got', want {want} (restart needed?)\"; status=1; fi; else echo \"TODO {unit}: not running\"; status=1; fi"
                        );
                    } else {
                        check(
                            &mut s,
                            &format!("{unit} {k}"),
                            &format!("systemctl show -p {k} --value {unit}"),
                            v,
                        );
                    }
                }
            }
        }
        for (module, opts) in &self.modprobe {
            for (o, (v, _)) in opts {
                check(
                    &mut s,
                    &format!("{module}.{o}"),
                    &format!("cat /sys/module/{module}/parameters/{o}"),
                    v,
                );
            }
        }
        for path in self.logrotate.keys() {
            let q = util::shell_quote(path);
            let _ = writeln!(
                s,
                "if logrotate -d /etc/logrotate.d/headroom 2>&1 | grep -qF -- {q}; then echo \"OK   logrotate covers {}\"; else echo \"TODO logrotate does not cover {}\"; status=1; fi",
                path.replace(['"', '\\', '$', '`'], "_"),
                path.replace(['"', '\\', '$', '`'], "_")
            );
        }
        if !self.journald.is_empty() {
            let _ = writeln!(
                s,
                "if journalctl --disk-usage >/dev/null 2>&1; then echo \"OK   journald running; usage: $(journalctl --disk-usage 2>/dev/null)\"; else echo \"TODO journald not reachable\"; status=1; fi"
            );
        }
        s.push_str("exit $status\n");
        s
    }

    /// Writes the config snippets, the verification script and the plan text
    /// into `dir`, mirroring their target paths. Never writes outside `dir`.
    pub fn write_to(&self, dir: &Path, text: &str) -> Result<Vec<String>, String> {
        let mut written = Vec::new();
        let mut put = |rel: String, content: &str, mode: u32| -> Result<(), String> {
            let rel = rel.trim_start_matches('/');
            if rel
                .split('/')
                .any(|c| c.is_empty() || c == "." || c == "..")
            {
                return Err(format!("refusing to write unsafe path {rel:?}"));
            }
            let path = dir.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("{}: {e}", parent.display()))?;
            }
            std::fs::write(&path, content).map_err(|e| format!("{}: {e}", path.display()))?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .map_err(|e| e.to_string())?;
            written.push(path.display().to_string());
            Ok(())
        };
        put("PLAN.txt".into(), text, 0o644)?;
        if !self.sysctls.is_empty() {
            put(format!("rootfs{SYSCTL_FILE}"), &self.sysctl_file(), 0o644)?;
        }
        for unit in self.overrides.keys() {
            if !crate::rules::safe_unit_name(unit) {
                return Err(format!("refusing to write an override for unit {unit:?}"));
            }
            put(
                format!("rootfs/etc/systemd/system/{unit}.d/{OVERRIDE_NAME}"),
                &self.override_file(unit).unwrap_or_default(),
                0o644,
            )?;
        }
        for module in self.modprobe.keys() {
            if !module
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(format!("refusing to write options for module {module:?}"));
            }
            put(
                format!("rootfs/etc/modprobe.d/headroom-{module}.conf"),
                &self.modprobe_file(module).unwrap_or_default(),
                0o644,
            )?;
        }
        if let Some(f) = self.logrotate_file() {
            put(format!("rootfs{LOGROTATE_FILE}"), &f, 0o644)?;
        }
        if let Some(f) = self.journald_file() {
            put(format!("rootfs{JOURNALD_FILE}"), &f, 0o644)?;
        }
        put("verify.sh".into(), &self.verify_script(), 0o755)?;
        Ok(written)
    }
}

/// Whether a log path can be written verbatim inside a quoted logrotate
/// rule: absolute, printable, and free of characters logrotate or a shell
/// would interpret.
pub fn safe_log_path(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= 4096
        && !p.split('/').any(|c| c == "..")
        && p.chars().all(|c| {
            !c.is_control() && !matches!(c, '"' | '\\' | '{' | '}' | '\n' | '*' | '?' | '[')
        })
}

/// Renders the human-readable blueprint.
pub fn render(review: &Review, plan: &Plan) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "Remediation blueprint for review {}", review.id);
    let _ = writeln!(
        s,
        "Host: {} · generated from a {} review of {}",
        review.host.hostname,
        match review.window.as_ref() {
            Some(w) => format!("{} window", util::fmt_duration_ms(w.duration_ms)),
            None => "point-in-time".into(),
        },
        util::rfc3339_utc(review.created_unix_ms)
    );
    s.push_str(
        "\nheadroom does not apply anything. Read each step, apply what fits your system, and keep the\n\
         revert instructions. Values are starting points derived from what was observed, not universal\n\
         optima: a specialist should review them for critical production systems.\n",
    );
    if plan.is_empty() {
        s.push_str("\nNothing to plan: this review has no confirmed issues, probable issues or structural risks.\n");
        let blind = review
            .findings
            .iter()
            .filter(|f| f.outcome.is_blind_spot())
            .count();
        if blind > 0 {
            let _ = writeln!(
                s,
                "Note: {blind} check(s) could not reach a verdict (permissions or no observation window); \
                 a clean plan is not proof of a healthy host. See `headroom review show {}`.",
                review.id
            );
        }
        return s;
    }
    if review.window.is_none() {
        s.push_str(
            "\nNote: this review had no observation window, so rate-based problems (drops, throttling) could\n\
             not be measured. Run `headroom inspect` (default 3s window) or `headroom watch` under real traffic.\n",
        );
    }

    let mut n = 0;
    for f in &plan.steps {
        let Some(r) = &f.remediation else { continue };
        n += 1;
        let _ = writeln!(s, "\n━━ Step {n}. {} [{}]", r.summary, f.rule_id);
        let _ = writeln!(s, "Finding: {} ({})", f.title, outcome_word(f.outcome));
        let _ = writeln!(s, "\nWhy this matters:\n  {}", wrap(&r.why, 2));
        if !r.side_effects.is_empty() || r.restart.is_some() {
            s.push_str("\nSide effects & risks:\n");
            for e in &r.side_effects {
                let _ = writeln!(s, "  - {}", wrap(e, 4));
            }
            if let Some(rs) = &r.restart {
                let _ = writeln!(s, "  - Restart: {}", wrap(rs, 4));
            }
        }
        s.push_str("\nWhat to do:\n");
        for a in &r.actions {
            render_action(&mut s, a, plan);
        }
        if !r.verify.is_empty() {
            s.push_str("\nVerify:\n");
            for v in &r.verify {
                let _ = writeln!(s, "  $ {v}");
            }
        }
    }

    if !plan.sysctls.is_empty() {
        let _ = writeln!(s, "\n━━ Consolidated sysctl drop-in: {SYSCTL_FILE}");
        s.push_str("Install (persists across reboots, then applies all sysctl.d files now):\n");
        let _ = writeln!(s, "  $ sudo tee {SYSCTL_FILE} >/dev/null <<'EOF'");
        for l in plan.sysctl_file().lines() {
            let _ = writeln!(s, "  {l}");
        }
        s.push_str("  EOF\n  $ sudo sysctl --system\n");
        s.push_str("Check nothing later in the load order overrides these keys (files sort by name; a later file wins):\n");
        for k in plan.sysctls.keys() {
            let _ = writeln!(
                s,
                "  $ grep -rn '^[[:space:]]*{k}' /etc/sysctl.conf /etc/sysctl.d/ /run/sysctl.d/ /usr/lib/sysctl.d/ 2>/dev/null"
            );
        }
        s.push_str("Revert:\n");
        let _ = writeln!(s, "  $ sudo rm {SYSCTL_FILE} && sudo sysctl --system");
        for (k, (_, cur, _)) in &plan.sysctls {
            if let Some(c) = cur {
                let _ = writeln!(
                    s,
                    "  $ sudo sysctl -w {k}={}   # previous runtime value",
                    crate::util::shell_quote(c)
                );
            }
        }
    }
    for unit in plan.overrides.keys() {
        if !crate::rules::safe_unit_name(unit) {
            let _ = writeln!(
                s,
                "\n━━ systemd override for unit {unit:?}: not rendered (unexpected characters in the unit name)."
            );
            continue;
        }
        let path = format!("/etc/systemd/system/{unit}.d/{OVERRIDE_NAME}");
        let _ = writeln!(s, "\n━━ systemd override for {unit}: {path}");
        let _ = writeln!(s, "  $ sudo mkdir -p /etc/systemd/system/{unit}.d");
        let _ = writeln!(s, "  $ sudo tee {path} >/dev/null <<'EOF'");
        for l in plan.override_file(unit).unwrap_or_default().lines() {
            let _ = writeln!(s, "  {l}");
        }
        s.push_str("  EOF\n  $ sudo systemctl daemon-reload\n");
        let _ = writeln!(
            s,
            "  $ sudo systemctl restart {unit}   # drops in-flight connections; schedule it"
        );
        let _ = writeln!(
            s,
            "Revert:\n  $ sudo rm {path} && sudo systemctl daemon-reload && sudo systemctl restart {unit}"
        );
    }
    for module in plan.modprobe.keys() {
        let path = format!("/etc/modprobe.d/headroom-{module}.conf");
        let _ = writeln!(s, "\n━━ Module options for {module}: {path}");
        let _ = writeln!(s, "  $ sudo tee {path} >/dev/null <<'EOF'");
        for l in plan.modprobe_file(module).unwrap_or_default().lines() {
            let _ = writeln!(s, "  {l}");
        }
        s.push_str("  EOF\n");
        s.push_str("  Takes effect at the next module load (reboot); if the module is in your initramfs, rebuild it\n  (e.g. `sudo update-initramfs -u`). Some parameters can also be written live; see the step above.\n");
        let _ = writeln!(s, "Revert:\n  $ sudo rm {path}");
    }
    if let Some(f) = plan.logrotate_file() {
        let _ = writeln!(s, "\n━━ logrotate rules: {LOGROTATE_FILE}");
        let _ = writeln!(s, "{}", wrap(LOG_CAUTION, 2));
        let _ = writeln!(s, "  $ sudo tee {LOGROTATE_FILE} >/dev/null <<'EOF'");
        for l in f.lines() {
            let _ = writeln!(s, "  {l}");
        }
        s.push_str(
            "  EOF\n  $ sudo logrotate -d /etc/logrotate.d/headroom   # dry run, changes nothing\n",
        );
        s.push_str("  Rotation then runs with the system's logrotate schedule (logrotate.timer or cron).\n");
        let _ = writeln!(s, "Revert:\n  $ sudo rm {LOGROTATE_FILE}");
    }
    if let Some(f) = plan.journald_file() {
        let _ = writeln!(s, "\n━━ journald limits: {JOURNALD_FILE}");
        let _ = writeln!(
            s,
            "  [RISK] Lowering journal limits deletes the oldest entries at the next restart or rotation;\n  check how much history you must keep."
        );
        s.push_str("  $ sudo mkdir -p /etc/systemd/journald.conf.d\n");
        let _ = writeln!(s, "  $ sudo tee {JOURNALD_FILE} >/dev/null <<'EOF'");
        for l in f.lines() {
            let _ = writeln!(s, "  {l}");
        }
        s.push_str("  EOF\n  $ sudo systemctl restart systemd-journald\n");
        let _ = writeln!(
            s,
            "Revert:\n  $ sudo rm {JOURNALD_FILE} && sudo systemctl restart systemd-journald"
        );
    }
    if !plan.conflicts.is_empty() {
        s.push_str("\nConflicting recommendations (resolved to the larger value):\n");
        for c in &plan.conflicts {
            let _ = writeln!(s, "  - {c}");
        }
    }
    if !plan.unplanned.is_empty() {
        s.push_str("\nFindings without an automatic plan (investigate manually):\n");
        for f in &plan.unplanned {
            let _ = writeln!(s, "  - [{}] {}", f.rule_id, f.title);
        }
    }
    let _ = writeln!(
        s,
        "\nAfter applying, confirm the effect under comparable load:\n  $ sudo headroom inspect --window 10s\n  $ headroom review diff {} latest",
        review.id
    );
    s
}

fn render_action(s: &mut String, a: &Action, plan: &Plan) {
    match a {
        Action::Sysctl {
            key,
            value,
            current,
        } => {
            let effective = plan.sysctls.get(key).map(|e| e.0.as_str()).unwrap_or(value);
            let _ = writeln!(
                s,
                "  - Set {key} = {effective} (now {}). Included in {SYSCTL_FILE} below; to try it at runtime first:",
                current.as_deref().unwrap_or("unknown")
            );
            let _ = writeln!(
                s,
                "      $ sudo sysctl -w {key}={}",
                crate::util::shell_quote(effective)
            );
        }
        Action::SystemdOverride {
            unit,
            section,
            directives,
        } => {
            let d: Vec<String> = directives.iter().map(|(k, v)| format!("{k}={v}")).collect();
            let _ = writeln!(
                s,
                "  - [{section}] {} for {unit} (override file below).",
                d.join(" ")
            );
        }
        Action::ModprobeOption {
            module,
            option,
            value,
        } => {
            let _ = writeln!(
                s,
                "  - Module option {module} {option}={value} (file below)."
            );
        }
        Action::Logrotate { path } => {
            let _ = writeln!(
                s,
                "  - [RISK] Rotate {path} with logrotate (rule in {LOGROTATE_FILE} below). Retention and\n    data-loss caveats apply; read them before installing."
            );
        }
        Action::Journald { key, value } => {
            let _ = writeln!(
                s,
                "  - [RISK] Set journald {key}={value} ({JOURNALD_FILE} below); older entries are deleted."
            );
        }
        Action::AppSetting { description } => {
            let _ = writeln!(s, "  - Application: {}", wrap(description, 6));
        }
        Action::External { description } => {
            let _ = writeln!(s, "  - Outside this machine: {}", wrap(description, 6));
        }
    }
}

fn outcome_word(o: Outcome) -> &'static str {
    match o {
        Outcome::ConfirmedIssue => "confirmed",
        Outcome::ProbableIssue => "probable",
        Outcome::StructuralRisk => "structural risk",
        _ => "informational",
    }
}

/// Soft-wraps at ~96 columns with a hanging indent.
pub fn wrap(text: &str, indent: usize) -> String {
    let width = 96usize.saturating_sub(indent).max(40);
    let mut out = String::new();
    let mut line = 0;
    for word in text.split_whitespace() {
        if line > 0 && line + 1 + word.len() > width {
            out.push('\n');
            out.push_str(&" ".repeat(indent));
            line = 0;
        } else if line > 0 {
            out.push(' ');
            line += 1;
        }
        out.push_str(word);
        line += word.len();
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn planner_never_renders_overrides_for_scopes() {
        use crate::model::{Action, Finding, Outcome, Remediation, Scope};
        let f = Finding::new("FD-002", Outcome::StructuralRisk, Scope::Host, "t").remediation(
            Remediation {
                summary: "s".into(),
                why: "w".into(),
                actions: vec![Action::SystemdOverride {
                    unit: "session-672.scope".into(),
                    section: "Service".into(),
                    directives: vec![("LimitNOFILE".into(), "65536".into())],
                }],
                ..Default::default()
            },
        );
        let p = build(&review(vec![f]));
        assert!(p.overrides.is_empty());
        assert!(p.conflicts.iter().any(|c| c.contains("session-672.scope")));
    }

    use super::*;
    use crate::model::*;

    fn review(findings: Vec<Finding>) -> Review {
        Review {
            schema_version: REVIEW_SCHEMA_VERSION,
            id: "r1".into(),
            tool_version: "t".into(),
            created_unix_ms: 0,
            mode: ReviewMode::Inspect,
            tag: None,
            focus: Focus::default(),
            host: HostContext {
                hostname: "h".into(),
                ..Default::default()
            },
            privileges: PrivilegeState::default(),
            window: None,
            findings,
            coverage_gaps: vec![],
            overhead: SelfOverhead::default(),
            redacted: false,
        }
    }

    fn with(rule: &str, outcome: Outcome, actions: Vec<Action>) -> Finding {
        Finding::new(rule, outcome, Scope::Host, "t").remediation(Remediation {
            summary: "s".into(),
            why: "w".into(),
            actions,
            ..Default::default()
        })
    }

    fn sysctl(k: &str, v: &str) -> Action {
        Action::Sysctl {
            key: k.into(),
            value: v.into(),
            current: Some("1".into()),
        }
    }

    #[test]
    fn consolidates_and_resolves_conflicts_to_max() {
        let r = review(vec![
            with(
                "NET-001",
                Outcome::ConfirmedIssue,
                vec![sysctl("net.core.somaxconn", "4096")],
            ),
            with(
                "NET-002",
                Outcome::StructuralRisk,
                vec![
                    sysctl("net.core.somaxconn", "8192"),
                    sysctl("net.ipv4.tcp_rmem", "4096 131072 6291456"),
                ],
            ),
            with(
                "NET-009",
                Outcome::StructuralRisk,
                vec![sysctl("net.ipv4.tcp_rmem", "4096 87380 16777216")],
            ),
            // Healthy findings never contribute, even with a remediation.
            with(
                "NET-003",
                Outcome::Healthy,
                vec![sysctl("vm.swappiness", "1")],
            ),
        ]);
        let p = build(&r);
        assert_eq!(p.sysctls["net.core.somaxconn"].0, "8192");
        assert_eq!(
            p.sysctls["net.core.somaxconn"].2,
            vec!["NET-001", "NET-002"]
        );
        assert_eq!(p.sysctls["net.ipv4.tcp_rmem"].0, "4096 131072 16777216");
        assert!(!p.sysctls.contains_key("vm.swappiness"));
        assert_eq!(p.conflicts.len(), 2);
        let txt = render(&r, &p);
        assert!(txt.contains("sudo sysctl -w net.core.somaxconn='8192'"));
        assert!(txt.contains("Revert:"));
        assert!(p.verify_script().contains("sysctl -n net.core.somaxconn"));
        assert_eq!(crate::util::shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn empty_plan_mentions_blind_spots() {
        let r = review(vec![Finding::new(
            "FD-001",
            Outcome::PermissionDenied,
            Scope::Host,
            "x",
        )]);
        let p = build(&r);
        assert!(p.is_empty());
        assert!(render(&r, &p).contains("not proof of a healthy host"));
    }

    #[test]
    fn output_dir_rejects_unsafe_unit_names() {
        let fx = crate::testutil::FixtureDir::new("plan-out");
        let r = review(vec![with(
            "FD-002",
            Outcome::StructuralRisk,
            vec![Action::SystemdOverride {
                unit: "../../evil.service".into(),
                section: "Service".into(),
                directives: vec![("LimitNOFILE".into(), "65536".into())],
            }],
        )]);
        let mut p = build(&r);
        // Layer 1: the plan never admits the unit.
        assert!(p.overrides.is_empty());
        assert!(p.write_to(fx.dir(), "x").is_ok());
        assert!(!fx.dir().join("evil.service.d").exists());
        // Layer 2: even if one were inserted, writing refuses it.
        p.overrides.entry("../../evil.service".into()).or_default();
        assert!(p.write_to(fx.dir(), "x").is_err());
        let ok = review(vec![with(
            "FD-002",
            Outcome::StructuralRisk,
            vec![Action::SystemdOverride {
                unit: "api.service".into(),
                section: "Service".into(),
                directives: vec![("LimitNOFILE".into(), "65536".into())],
            }],
        )]);
        let files = build(&ok).write_to(fx.dir(), "x").unwrap();
        assert!(
            files
                .iter()
                .any(|f| f.ends_with("rootfs/etc/systemd/system/api.service.d/headroom.conf"))
        );
        let body = std::fs::read_to_string(
            fx.dir()
                .join("rootfs/etc/systemd/system/api.service.d/headroom.conf"),
        )
        .unwrap();
        assert!(body.contains("[Service]\n# FD-002\nLimitNOFILE=65536"));
    }

    #[test]
    fn unplanned_actionable_findings_are_listed() {
        let r = review(vec![Finding::new(
            "IO-001",
            Outcome::ConfirmedIssue,
            Scope::Host,
            "disk full",
        )]);
        let p = build(&r);
        assert_eq!(p.unplanned.len(), 1);
        assert!(render(&r, &p).contains("investigate manually"));
    }

    #[test]
    fn log_steps_are_merged_marked_risky_and_path_checked() {
        let mut f = Finding::new("LOG-001", Outcome::StructuralRisk, Scope::Host, "logs");
        f.remediation = Some(Remediation {
            summary: "bound logs".into(),
            actions: vec![
                Action::Logrotate {
                    path: "/var/log/app.log".into(),
                },
                Action::Logrotate {
                    path: "/var/log/app.log".into(),
                },
                Action::Logrotate {
                    path: "/var/log/x\"}; evil.log".into(),
                },
                Action::Journald {
                    key: "SystemMaxUse".into(),
                    value: "2G".into(),
                },
            ],
            ..Default::default()
        });
        let r = review(vec![f]);
        let p = build(&r);
        assert_eq!(
            p.logrotate.len(),
            1,
            "duplicates merged, unsafe path refused"
        );
        assert!(
            p.conflicts
                .iter()
                .any(|c| c.contains("cannot be written safely"))
        );
        let lr = p.logrotate_file().unwrap();
        assert!(
            lr.contains("\"/var/log/app.log\" {") && lr.contains("copytruncate"),
            "{lr}"
        );
        assert!(p.journald_file().unwrap().contains("SystemMaxUse=2G"));
        let text = render(&r, &p);
        assert!(text.contains("[RISK] Log changes delete data"), "{text}");
        assert!(text.contains("logrotate -d"), "{text}");
    }

    #[test]
    fn safe_log_path_boundaries() {
        assert!(safe_log_path("/var/log/app.log"));
        assert!(safe_log_path("/srv/a b/c.log"));
        assert!(!safe_log_path("var/log/app.log"));
        assert!(!safe_log_path("/var/log/../../etc/passwd"));
        for bad in ["\"", "\\", "{", "}", "\n", "*", "?", "["] {
            assert!(!safe_log_path(&format!("/var/log/a{bad}b.log")), "{bad:?}");
        }
        assert!(safe_log_path(&format!("/{}", "a".repeat(4095))));
        assert!(!safe_log_path(&format!("/{}", "a".repeat(4096))));
    }
}

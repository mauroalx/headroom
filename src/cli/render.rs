//! Human-readable rendering of reviews, review lists, diffs and the rule
//! catalogue.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::style::{Style, Tone, badge, clean, info_badge};
use crate::engine::diff::{Change, Diff};
use crate::engine::planner::wrap;
use crate::engine::registry::{self, RuleMeta};
use crate::model::{CgroupMode, Finding, Outcome, Review, ReviewMode, VirtKind};
use crate::store::ReviewHeader;
use crate::util;

/// Same-rule findings beyond this many are collapsed in the brief view.
const COLLAPSE_AFTER: usize = 3;
const BRIEF_EVIDENCE: usize = 6;

pub const DISCLAIMER: &str = "headroom reports what it measured. It does not replace capacity planning or a review by an \
SRE. Unobserved is not healthy: [PERM] and [LIMITED] lines are blind spots, not passes.";

fn domain_of(rule_id: &str) -> &str {
    rule_id.rsplit_once('-').map_or(rule_id, |(d, _)| d)
}

fn domain_order(d: &str) -> usize {
    [
        "FD",
        "NET",
        "NIC",
        "CPU",
        "MEM",
        "IO",
        "LOG",
        "VIRT",
        "CONTAINER",
    ]
    .iter()
    .position(|x| *x == d)
    .unwrap_or(usize::MAX)
}

fn rule_title(id: &str) -> &'static str {
    registry::find(id).map_or("", |r| r.meta().title)
}

pub fn host_line(r: &Review) -> String {
    let h = &r.host;
    let mut parts = vec![clean(&h.hostname)];
    if let Some(os) = &h.os_pretty_name {
        parts.push(clean(os));
    }
    if let Some(k) = &h.kernel_release {
        parts.push(format!("kernel {}", clean(k)));
    }
    parts.push(format!("{} CPU", h.cpu.online));
    if let Some(m) = h.mem_total_kb {
        parts.push(util::fmt_bytes(m.saturating_mul(1024)));
    }
    parts.push(match h.virtualization.kind {
        VirtKind::VirtualMachine => format!(
            "{} guest",
            h.virtualization.hypervisor.as_deref().unwrap_or("VM")
        ),
        VirtKind::Container => format!(
            "container ({})",
            h.virtualization.container.as_deref().unwrap_or("unknown")
        ),
        VirtKind::BareMetal => "bare metal".into(),
        VirtKind::Unknown => "platform unknown".into(),
    });
    parts.push(
        match h.cgroup_mode {
            CgroupMode::V2 => "cgroup v2",
            CgroupMode::V1 => "cgroup v1",
            _ => "cgroup unknown",
        }
        .into(),
    );
    parts.join(" · ")
}

fn privilege_line(r: &Review, st: &Style) -> String {
    let p = &r.privileges;
    if p.is_root() {
        st.paint(Tone::Green, "Running as root: full inspection")
    } else {
        let caps = if p.relevant_caps.is_empty() {
            "no relevant capabilities".to_string()
        } else {
            p.relevant_caps.join(", ")
        };
        st.paint(
            Tone::Orange,
            &format!(
                "Running unprivileged (euid {}, {caps}): checks marked [PERM] need sudo",
                p.euid.map_or("?".into(), |u| u.to_string())
            ),
        )
    }
}

fn window_line(r: &Review) -> String {
    match (&r.window, r.mode) {
        (Some(w), _) => {
            let mut s = format!(
                "{} observation window, {} samples",
                util::fmt_duration_ms(w.duration_ms),
                w.samples
            );
            if let Some(t) = &w.truncated {
                let _ = write!(s, " ({t})");
            }
            for d in &w.discontinuities {
                let _ = write!(s, "; {d}");
            }
            s
        }
        (None, ReviewMode::Instant) => {
            "point-in-time snapshot (--instant): rates and drops not measured".into()
        }
        (None, _) => "no observation window: rates and drops not measured".into(),
    }
}

pub fn counts_line(r: &Review, st: &Style) -> String {
    let c = |o| r.count(o);
    let mut parts = Vec::new();
    let mut push = |n: usize, label: &str, tone: Tone| {
        if n > 0 {
            parts.push(st.paint(tone, &format!("{n} {label}")));
        }
    };
    push(c(Outcome::ConfirmedIssue), "FAIL", Tone::Red);
    push(c(Outcome::ProbableIssue), "PROBABLE", Tone::Red);
    push(c(Outcome::StructuralRisk), "RISK", Tone::Amber);
    push(c(Outcome::PermissionDenied), "PERM", Tone::Orange);
    push(c(Outcome::InsufficientData), "LIMITED", Tone::Orange);
    push(c(Outcome::Healthy), "OK", Tone::Green);
    let na = c(Outcome::NotApplicable);
    if parts.is_empty() {
        parts.push("no findings".into());
    }
    let mut s = parts.join(" · ");
    if na > 0 {
        let _ = write!(
            s,
            "  {}",
            st.paint(Tone::Dim, &format!("({na} not applicable)"))
        );
    }
    s
}

fn finding_head(f: &Finding, st: &Style) -> String {
    let (sym, b, tone) = badge(f.outcome);
    format!(
        "{} {} {}",
        st.paint(tone, sym),
        st.paint(tone, b),
        clean(&f.title)
    )
}

fn render_finding(out: &mut String, f: &Finding, st: &Style, verbose: bool) {
    let _ = writeln!(
        out,
        "  {}  {}",
        finding_head(f, st),
        st.paint(Tone::Dim, &f.rule_id)
    );
    let actionable = f.outcome.is_actionable();
    let pad = "      ";
    if (verbose || actionable) && !f.detail.is_empty() {
        let _ = writeln!(out, "{pad}{}", wrap(&clean(&f.detail), pad.len()));
    }
    if verbose || actionable || f.outcome.is_blind_spot() {
        let limit = if verbose {
            usize::MAX
        } else if actionable {
            BRIEF_EVIDENCE
        } else {
            2
        };
        for e in f.evidence.iter().take(limit) {
            let _ = writeln!(
                out,
                "{pad}{} {}  {}",
                st.paint(Tone::Dim, &format!("{}:", clean(&e.label))),
                clean(&e.value),
                st.paint(Tone::Dim, &format!("[{}]", clean(&e.source)))
            );
        }
        if f.evidence.len() > limit {
            let _ = writeln!(
                out,
                "{pad}{}",
                st.paint(
                    Tone::Dim,
                    &format!("… {} more (use --verbose)", f.evidence.len() - limit)
                )
            );
        }
    }
    if verbose || f.outcome != Outcome::Healthy {
        let (sym, b, tone) = info_badge();
        for n in &f.notes {
            let _ = writeln!(
                out,
                "{pad}{} {} {}",
                st.paint(tone, sym),
                st.paint(tone, b),
                wrap(&clean(n), pad.len() + 9)
            );
        }
    }
    if let Some(u) = &f.unlock {
        let _ = writeln!(
            out,
            "{pad}{} {}",
            st.paint(Tone::Orange, "→ unlock:"),
            clean(u)
        );
    }
    if actionable && f.remediation.is_some() {
        let _ = writeln!(
            out,
            "{pad}{}",
            st.paint(Tone::Dim, "→ remediation steps: headroom plan <review>")
        );
    }
}

/// Collapses a run of same-rule, same-outcome findings in the brief view.
fn render_collapsed(out: &mut String, group: &[&Finding], st: &Style) {
    let f = group[0];
    let (sym, b, tone) = badge(f.outcome);
    let examples: Vec<String> = group
        .iter()
        .take(COLLAPSE_AFTER)
        .map(|f| clean(&f.scope.label()))
        .collect();
    let what = match f.outcome {
        Outcome::Healthy => "verified within bounds",
        Outcome::PermissionDenied => "not inspectable with current privileges",
        Outcome::InsufficientData => "without enough data for a verdict",
        _ => "affected",
    };
    let _ = writeln!(
        out,
        "  {} {} {}: {} subjects {what}  {}",
        st.paint(tone, sym),
        st.paint(tone, b),
        rule_title(&f.rule_id),
        group.len(),
        st.paint(Tone::Dim, &f.rule_id)
    );
    let _ = writeln!(
        out,
        "      {} {}, …",
        st.paint(Tone::Dim, "e.g."),
        examples.join(", ")
    );
    if let Some(u) = &f.unlock {
        let _ = writeln!(
            out,
            "      {} {}",
            st.paint(Tone::Orange, "→ unlock:"),
            clean(u)
        );
    }
}

pub fn review(r: &Review, st: &Style, verbose: bool) -> String {
    let mut out = String::new();
    let title = format!("headroom review {}", r.id);
    let _ = writeln!(out, "{}", st.paint(Tone::Bold, &title));
    let _ = writeln!(out, "{}", host_line(r));
    let _ = writeln!(
        out,
        "{} · {}",
        util::rfc3339_utc(r.created_unix_ms),
        window_line(r)
    );
    if let Some(t) = &r.tag {
        let _ = writeln!(out, "tag: {}", clean(t));
    }
    if r.focus.service.is_some() || r.focus.port.is_some() {
        let _ = writeln!(
            out,
            "focus: {}{}",
            r.focus
                .service
                .as_deref()
                .map(|s| format!("service {} ", clean(s)))
                .unwrap_or_default(),
            r.focus
                .port
                .map(|p| format!("port {p}"))
                .unwrap_or_default()
        );
    }
    let _ = writeln!(out, "{}", privilege_line(r, st));
    if r.redacted {
        let _ = writeln!(
            out,
            "{}",
            st.paint(
                Tone::Dim,
                "(redacted: hostnames, public IPs and secret-looking values removed)"
            )
        );
    }
    let _ = writeln!(out, "\nSummary: {}", counts_line(r, st));

    // Group by domain, keeping the review's severity order within each.
    let mut by_domain: BTreeMap<(usize, &str), Vec<&Finding>> = BTreeMap::new();
    for f in &r.findings {
        if !verbose && f.outcome == Outcome::NotApplicable {
            continue;
        }
        let d = domain_of(&f.rule_id);
        by_domain.entry((domain_order(d), d)).or_default().push(f);
    }
    for ((_, d), list) in &by_domain {
        let _ = writeln!(out, "\n{}", st.paint(Tone::Bold, &format!("── {d} ")));
        if verbose {
            for f in list {
                render_finding(&mut out, f, st, true);
            }
            continue;
        }
        // Brief view: collapse long same-rule, same-outcome runs of
        // non-actionable findings.
        let mut groups: Vec<Vec<&Finding>> = Vec::new();
        for f in list {
            match groups.last_mut() {
                Some(g)
                    if !f.outcome.is_actionable()
                        && g[0].rule_id == f.rule_id
                        && g[0].outcome == f.outcome =>
                {
                    g.push(f)
                }
                _ => groups.push(vec![f]),
            }
        }
        // Re-merge groups split by interleaving (severity sort keeps same
        // outcomes adjacent per rule, but different rules may interleave).
        let mut merged: Vec<Vec<&Finding>> = Vec::new();
        for g in groups {
            if let Some(m) = merged.iter_mut().find(|m| {
                !g[0].outcome.is_actionable()
                    && m[0].rule_id == g[0].rule_id
                    && m[0].outcome == g[0].outcome
            }) {
                m.extend(g);
            } else {
                merged.push(g);
            }
        }
        for g in merged {
            if g.len() > COLLAPSE_AFTER {
                render_collapsed(&mut out, &g, st);
            } else {
                for f in g {
                    render_finding(&mut out, f, st, false);
                }
            }
        }
    }

    if !r.coverage_gaps.is_empty() {
        let _ = writeln!(
            out,
            "\n{}",
            st.paint(
                Tone::Bold,
                "── Coverage gaps (data sources that could not be read)"
            )
        );
        let shown = if verbose { usize::MAX } else { 6 };
        for g in r.coverage_gaps.iter().take(shown) {
            let badge = if g.permission_denied {
                "[PERM]"
            } else {
                "[LIMITED]"
            };
            let _ = writeln!(
                out,
                "  {} {} {}: {}{}",
                st.paint(Tone::Orange, "⚠"),
                st.paint(Tone::Orange, badge),
                clean(&g.source),
                clean(&g.reason),
                g.unlock
                    .as_ref()
                    .map(|u| format!(" → {}", clean(u)))
                    .unwrap_or_default()
            );
        }
        if r.coverage_gaps.len() > shown {
            let _ = writeln!(
                out,
                "  … {} more (use --verbose)",
                r.coverage_gaps.len() - shown
            );
        }
    }

    let o = &r.overhead;
    let _ = writeln!(
        out,
        "\n{}",
        st.paint(
            Tone::Dim,
            &format!(
                "headroom overhead: {} CPU over {} wall ({:.2}% of one core), RSS {}, peak {}",
                util::fmt_duration_ms(o.cpu_time_ms),
                util::fmt_duration_ms(o.wall_ms),
                o.cpu_percent(),
                o.rss_kb.map_or("?".into(), |k| util::fmt_bytes(k * 1024)),
                o.peak_rss_kb
                    .map_or("?".into(), |k| util::fmt_bytes(k * 1024)),
            )
        )
    );
    out
}

pub fn footer(r: &Review, saved: bool, st: &Style) -> String {
    let mut out = String::new();
    if saved {
        let _ = writeln!(out, "Saved review {}.", st.paint(Tone::Bold, &r.id));
        if r.actionable().next().is_some() {
            let _ = writeln!(
                out,
                "Next: headroom plan {}   (copy-paste remediation blueprint)",
                r.id
            );
        }
        let _ = writeln!(
            out,
            "      headroom review show {} --verbose | --json [--redact]",
            r.id
        );
    }
    let _ = writeln!(out, "\n{}", st.paint(Tone::Dim, &wrap(DISCLAIMER, 0)));
    out
}

pub fn reviews(list: &[(String, Result<ReviewHeader, String>)], st: &Style) -> String {
    let mut out = String::new();
    if list.is_empty() {
        return "No reviews stored yet. Run `headroom inspect`.\n".into();
    }
    // Collision suffixes (`-2`, …) make some IDs longer than the base form.
    let w = list
        .iter()
        .map(|(id, _)| id.len())
        .max()
        .unwrap_or(0)
        .max(22);
    let _ = writeln!(
        out,
        "{:<w$} {:<20} {:<8} {:>8}  {:<20} {:>4} {:>4} {:>4} {:>4}  TAG",
        "ID", "CREATED (UTC)", "MODE", "WINDOW", "HOST", "FAIL", "RISK", "PERM", "OK"
    );
    for (id, h) in list {
        match h {
            Ok(h) => {
                let n = |pred: &dyn Fn(Outcome) -> bool| {
                    h.findings.iter().filter(|f| pred(f.outcome)).count()
                };
                let fail = n(&|o| matches!(o, Outcome::ConfirmedIssue | Outcome::ProbableIssue));
                let risk = n(&|o| o == Outcome::StructuralRisk);
                let perm = n(&|o| o.is_blind_spot());
                let ok = n(&|o| o == Outcome::Healthy);
                let mode = match h.mode {
                    ReviewMode::Instant => "instant",
                    ReviewMode::Inspect => "inspect",
                    ReviewMode::Watch => "watch",
                };
                let cell = |n: usize, tone: Tone| {
                    let s = format!("{n:>4}");
                    if n > 0 { st.paint(tone, &s) } else { s }
                };
                let mut host = clean(&h.host.hostname);
                host.truncate(20);
                let _ = writeln!(
                    out,
                    "{:<w$} {:<20} {:<8} {:>8}  {:<20} {} {} {} {}  {}",
                    id,
                    util::rfc3339_utc(h.created_unix_ms),
                    mode,
                    h.window
                        .as_ref()
                        .map_or("-".into(), |w| util::fmt_duration_ms(w.duration_ms)),
                    host,
                    cell(fail, Tone::Red),
                    cell(risk, Tone::Amber),
                    cell(perm, Tone::Orange),
                    cell(ok, Tone::Green),
                    h.tag.as_deref().map(clean).unwrap_or_default()
                );
            }
            Err(e) => {
                let _ = writeln!(
                    out,
                    "{:<w$} {}",
                    id,
                    st.paint(Tone::Red, &format!("unreadable: {}", clean(e)))
                );
            }
        }
    }
    out
}

pub fn diff(d: &Diff, st: &Style, verbose: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        st.paint(
            Tone::Bold,
            &format!("headroom review diff {} → {}", d.before, d.after)
        )
    );
    for w in &d.warnings {
        let _ = writeln!(out, "  {} {}", st.paint(Tone::Orange, "⚠ [WARN]"), w);
    }
    let label = |c: Change| -> (&'static str, Tone, &'static str) {
        match c {
            Change::Resolved => (
                "✓ RESOLVED",
                Tone::Green,
                "problem gone and actively verified",
            ),
            Change::Regressed => ("✗ REGRESSED", Tone::Red, "new or worse"),
            Change::Persisting => ("✗ PERSISTING", Tone::Red, "still a problem"),
            Change::Unverified => (
                "⚠ UNVERIFIED",
                Tone::Orange,
                "was a problem; later review could not check it",
            ),
            Change::NotReevaluated => (
                "⚠ NOT RE-EVALUATED",
                Tone::Orange,
                "was a problem; subject absent from the later review",
            ),
            Change::VisibilityChanged => (
                "ℹ VISIBILITY",
                Tone::Blue,
                "could look in one review but not the other",
            ),
            Change::Unchanged => ("✓ UNCHANGED", Tone::Dim, "healthy in both"),
        }
    };
    let mut current = None;
    let mut unchanged = 0;
    for e in &d.entries {
        if e.change == Change::Unchanged && !verbose {
            unchanged += 1;
            continue;
        }
        if current != Some(e.change) {
            current = Some(e.change);
            let (l, tone, desc) = label(e.change);
            let _ = writeln!(
                out,
                "\n{} {}",
                st.paint(tone, l),
                st.paint(Tone::Dim, &format!("({desc})"))
            );
        }
        let o = |x: Option<Outcome>| x.map_or("absent", Outcome::as_str);
        let _ = writeln!(
            out,
            "  {:<14} {}  {} → {}",
            e.rule_id,
            clean(&e.subject),
            o(e.before),
            o(e.after)
        );
        if let Some(t) = e.after_title.as_ref().or(e.before_title.as_ref()) {
            let _ = writeln!(out, "  {:<14} {}", "", st.paint(Tone::Dim, &clean(t)));
        }
    }
    if unchanged > 0 {
        let _ = writeln!(
            out,
            "\n{} healthy-in-both checks hidden (use --verbose)",
            unchanged
        );
    }
    out
}

pub fn rules_list(st: &Style) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{:<14} {:<6} {:<5} TITLE", "ID", "WINDOW", "PRIV");
    for r in registry::all() {
        let m = r.meta();
        let _ = writeln!(
            out,
            "{} {:<6} {:<5} {}",
            st.paint(Tone::Bold, &format!("{:<14}", m.id)),
            if m.needs_window { "yes" } else { "-" },
            if m.privileges.is_some() { "yes" } else { "-" },
            m.title
        );
    }
    let _ = writeln!(
        out,
        "\nWINDOW: needs an observation window for a verdict. PRIV: full coverage needs privileges."
    );
    let _ = writeln!(out, "Details: headroom rules explain <ID>");
    out
}

pub fn rule_explain(m: &RuleMeta, st: &Style) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{} — {}", st.paint(Tone::Bold, m.id), m.title);
    let _ = writeln!(out, "Domain: {}", m.domain.as_str());
    let _ = writeln!(out, "\n{}", wrap(m.description, 0));
    let _ = writeln!(out, "\nOutcomes:");
    for c in m.criteria {
        let _ = writeln!(out, "  - {}", wrap(c, 4));
    }
    let _ = writeln!(out, "\nReads:");
    for s in m.sources {
        let _ = writeln!(out, "  - {s}");
    }
    let _ = writeln!(
        out,
        "\nNeeds an observation window: {}",
        if m.needs_window { "yes" } else { "no" }
    );
    let _ = writeln!(
        out,
        "Privileges for full coverage: {}",
        m.privileges.unwrap_or("none")
    );
    let _ = writeln!(out, "\nReferences:");
    for r in m.references {
        let _ = writeln!(out, "  - {r}");
    }
    out
}

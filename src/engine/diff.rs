//! `review diff`: compares two reviews of the same host to check whether a
//! change actually removed a problem.
//!
//! Findings are matched by rule and subject identity (PIDs excluded, so a
//! restarted service still matches). A problem only counts as resolved when
//! the later review actively verified it as healthy; "no longer reported",
//! "could not look" or "no window to measure" are kept apart, because they
//! are not evidence of a fix.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::model::{Finding, Outcome, Review};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// Was a problem, is now actively verified healthy (or not applicable).
    Resolved,
    /// Was healthy or absent, is now a problem.
    Regressed,
    /// Problem in both; severity may differ.
    Persisting,
    /// Was a problem; the later review could not reach a verdict.
    Unverified,
    /// Was a problem; not evaluated at all in the later review.
    NotReevaluated,
    /// Verdict became possible or impossible (privileges, window).
    VisibilityChanged,
    /// Healthy (or n/a) in both.
    Unchanged,
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub change: Change,
    pub rule_id: String,
    pub subject: String,
    pub before: Option<Outcome>,
    pub after: Option<Outcome>,
    pub before_title: Option<String>,
    pub after_title: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Diff {
    pub before: String,
    pub after: String,
    pub same_host: bool,
    pub warnings: Vec<String>,
    pub entries: Vec<Entry>,
}

fn classify(before: Option<&Finding>, after: Option<&Finding>) -> Change {
    let b = before.map(|f| f.outcome);
    let a = after.map(|f| f.outcome);
    let problem = |o: Option<Outcome>| o.is_some_and(Outcome::is_actionable);
    let verified_ok =
        |o: Option<Outcome>| matches!(o, Some(Outcome::Healthy | Outcome::NotApplicable));
    let blind = |o: Option<Outcome>| o.is_some_and(Outcome::is_blind_spot);
    match (problem(b), problem(a)) {
        (true, true) => Change::Persisting,
        (true, false) if verified_ok(a) => Change::Resolved,
        (true, false) if blind(a) => Change::Unverified,
        (true, false) => Change::NotReevaluated,
        (false, true) => Change::Regressed,
        (false, false) if blind(b) != blind(a) && b.is_some() && a.is_some() => {
            Change::VisibilityChanged
        }
        (false, false) => Change::Unchanged,
    }
}

pub fn diff(before: &Review, after: &Review) -> Diff {
    let index = |r: &Review| -> BTreeMap<String, Vec<Finding>> {
        let mut m: BTreeMap<String, Vec<Finding>> = BTreeMap::new();
        for f in &r.findings {
            m.entry(f.match_key()).or_default().push(f.clone());
        }
        m
    };
    // Several processes can share one identity (same comm, no unit); compare
    // the worst outcome per identity.
    let worst =
        |v: Option<&Vec<Finding>>| v.and_then(|v| v.iter().min_by_key(|f| f.outcome).cloned());
    let bi = index(before);
    let ai = index(after);
    let mut keys: Vec<&String> = bi.keys().chain(ai.keys()).collect();
    keys.sort();
    keys.dedup();

    let mut entries = Vec::new();
    for k in keys {
        let b = worst(bi.get(k));
        let a = worst(ai.get(k));
        let change = classify(b.as_ref(), a.as_ref());
        let any = a.as_ref().or(b.as_ref()).expect("key comes from one side");
        entries.push(Entry {
            change,
            rule_id: any.rule_id.clone(),
            subject: any.scope.label(),
            before: b.as_ref().map(|f| f.outcome),
            after: a.as_ref().map(|f| f.outcome),
            before_title: b.map(|f| f.title),
            after_title: a.map(|f| f.title),
        });
    }
    entries.sort_by(|x, y| {
        (x.change, &x.rule_id, &x.subject).cmp(&(y.change, &y.rule_id, &y.subject))
    });

    let mut warnings = Vec::new();
    let same_host = match (&before.host.boot_id, &after.host.boot_id) {
        _ if before.host.hostname != after.host.hostname => {
            warnings.push(format!(
                "different hosts ({} vs {}): matching findings across hosts is not meaningful",
                before.host.hostname, after.host.hostname
            ));
            false
        }
        (Some(x), Some(y)) if x != y => {
            warnings.push("the host rebooted between the two reviews".into());
            true
        }
        _ => true,
    };
    if before.created_unix_ms > after.created_unix_ms {
        warnings.push(format!(
            "{} is newer than {}; arguments may be swapped",
            before.id, after.id
        ));
    }
    if before.window.is_some() && after.window.is_none() {
        warnings.push(format!(
            "{} has no observation window: drops and throttling seen in {} cannot be confirmed as gone",
            after.id, before.id
        ));
    }
    if before.privileges.is_root() && !after.privileges.is_root() {
        warnings.push(format!(
            "{} ran without root: some checks are blind spots there",
            after.id
        ));
    }
    if let (Some(bw), Some(aw)) = (&before.window, &after.window) {
        if aw.duration_ms * 4 < bw.duration_ms {
            warnings.push("the later window is much shorter; intermittent problems may simply not have recurred".into());
        }
    }
    Diff {
        before: before.id.clone(),
        after: after.id.clone(),
        same_host,
        warnings,
        entries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;

    fn f(rule: &str, o: Outcome, comm: &str, pid: u32) -> Finding {
        Finding::new(
            rule,
            o,
            Scope::Process {
                pid,
                comm: comm.into(),
                unit: Some("api.service".into()),
            },
            "t",
        )
    }

    fn r(id: &str, findings: Vec<Finding>, window: bool) -> Review {
        Review {
            schema_version: REVIEW_SCHEMA_VERSION,
            id: id.into(),
            tool_version: "t".into(),
            created_unix_ms: if id == "a" { 1 } else { 2 },
            mode: ReviewMode::Inspect,
            tag: None,
            focus: Focus::default(),
            host: HostContext {
                hostname: "h".into(),
                boot_id: Some("b".into()),
                ..Default::default()
            },
            privileges: PrivilegeState::default(),
            window: window.then(WindowSummary::default),
            findings,
            coverage_gaps: vec![],
            overhead: SelfOverhead::default(),
            redacted: false,
        }
    }

    #[test]
    fn classification_matrix() {
        use Outcome::*;
        let cases = [
            (Some(ConfirmedIssue), Some(Healthy), Change::Resolved),
            (Some(StructuralRisk), Some(NotApplicable), Change::Resolved),
            (
                Some(ConfirmedIssue),
                Some(InsufficientData),
                Change::Unverified,
            ),
            (
                Some(ConfirmedIssue),
                Some(PermissionDenied),
                Change::Unverified,
            ),
            (Some(ConfirmedIssue), None, Change::NotReevaluated),
            (
                Some(ConfirmedIssue),
                Some(StructuralRisk),
                Change::Persisting,
            ),
            (Some(Healthy), Some(ProbableIssue), Change::Regressed),
            (None, Some(ConfirmedIssue), Change::Regressed),
            (
                Some(PermissionDenied),
                Some(Healthy),
                Change::VisibilityChanged,
            ),
            (Some(Healthy), Some(Healthy), Change::Unchanged),
        ];
        for (b, a, want) in cases {
            let fb = b.map(|o| f("X-001", o, "x", 1));
            let fa = a.map(|o| f("X-001", o, "x", 1));
            assert_eq!(classify(fb.as_ref(), fa.as_ref()), want, "{b:?} -> {a:?}");
        }
    }

    #[test]
    fn restart_with_new_pid_still_matches_and_missing_window_warns() {
        let a = r(
            "a",
            vec![f("FD-002", Outcome::StructuralRisk, "uvicorn", 100)],
            true,
        );
        let b = r(
            "b",
            vec![f("FD-002", Outcome::Healthy, "uvicorn", 999)],
            false,
        );
        let d = diff(&a, &b);
        assert_eq!(d.entries.len(), 1);
        assert_eq!(d.entries[0].change, Change::Resolved);
        assert!(
            d.warnings
                .iter()
                .any(|w| w.contains("no observation window"))
        );
    }

    #[test]
    fn different_hosts_flagged() {
        let a = r("a", vec![], true);
        let mut b = r("b", vec![], true);
        b.host.hostname = "other".into();
        let d = diff(&a, &b);
        assert!(!d.same_host);
    }
}

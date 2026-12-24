//! The rule contract and registry.
//!
//! A rule is a stateless evaluator: given the evaluation [`Context`] it
//! returns findings. Rules must not perform I/O; everything they need is in
//! the context, which keeps them deterministic and fixture-testable.

use crate::collectors::Inventory;
use crate::engine::analysis::Observation;
use crate::model::{Finding, Focus, HostContext, PrivilegeState};
use crate::plugins::workloads::Workload;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Domain {
    Fd,
    Net,
    Nic,
    Cpu,
    Mem,
    Io,
    Log,
    Virt,
    Container,
}

impl Domain {
    pub fn as_str(self) -> &'static str {
        match self {
            Domain::Fd => "FD",
            Domain::Net => "NET",
            Domain::Nic => "NIC",
            Domain::Cpu => "CPU",
            Domain::Mem => "MEM",
            Domain::Io => "IO",
            Domain::Log => "LOG",
            Domain::Virt => "VIRT",
            Domain::Container => "CONTAINER",
        }
    }
}

/// Static, documented description of a rule.
#[derive(Debug, serde::Serialize)]
pub struct RuleMeta {
    /// Stable identifier (`NET-001`). Never reused for a different check.
    pub id: &'static str,
    pub domain: Domain,
    pub title: &'static str,
    /// What the rule checks and why it matters.
    pub description: &'static str,
    /// How each outcome is decided.
    pub criteria: &'static [&'static str],
    /// Kernel interfaces and files read.
    pub sources: &'static [&'static str],
    /// Privileges needed for full coverage, if any.
    pub privileges: Option<&'static str>,
    /// Whether an observation window is needed for a verdict.
    pub needs_window: bool,
    /// Documentation references (man pages, kernel.org).
    pub references: &'static [&'static str],
}

pub trait Rule: Sync {
    fn meta(&self) -> &'static RuleMeta;
    fn evaluate(&self, ctx: &Context) -> Vec<Finding>;
}

/// Everything a rule may look at.
pub struct Context<'a> {
    pub host: &'a HostContext,
    pub privileges: &'a PrivilegeState,
    pub inventory: &'a Inventory,
    pub observation: &'a Observation,
    pub workloads: &'a [Workload],
    pub focus: &'a Focus,
}

impl Context<'_> {
    pub fn windowed(&self) -> bool {
        self.observation.has_window()
    }

    /// `" in focus (--port 443)"` when the review is focused, else `""`.
    /// Used where "nothing found" would otherwise read as host-wide.
    pub fn in_focus_suffix(&self) -> String {
        let mut parts = Vec::new();
        if let Some(s) = &self.focus.service {
            parts.push(format!("--service {s}"));
        }
        if let Some(p) = self.focus.port {
            parts.push(format!("--port {p}"));
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!(" in focus ({})", parts.join(", "))
        }
    }
}

/// All built-in rules, in report order.
pub fn all() -> Vec<&'static dyn Rule> {
    let mut v: Vec<&'static dyn Rule> = Vec::new();
    v.extend(crate::rules::fd::RULES);
    v.extend(crate::rules::net::RULES);
    v.extend(crate::rules::nic::RULES);
    v.extend(crate::rules::cpu::RULES);
    v.extend(crate::rules::mem::RULES);
    v.extend(crate::rules::io::RULES);
    v.extend(crate::rules::log::RULES);
    v.extend(crate::rules::virt::RULES);
    v.extend(crate::rules::container::RULES);
    v
}

pub fn find(id: &str) -> Option<&'static dyn Rule> {
    all()
        .into_iter()
        .find(|r| r.meta().id.eq_ignore_ascii_case(id))
}

/// Evaluates every rule. A rule's findings are stamped with its ID so a
/// rule cannot emit findings under another rule's identity, and
/// permission hints are corrected centrally: telling root to "re-run with
/// sudo" would be wrong, so a denial under full privileges is reported as a
/// policy block instead.
pub fn evaluate_all(ctx: &Context) -> Vec<Finding> {
    let mut out = Vec::new();
    for r in all() {
        for mut f in r.evaluate(ctx) {
            f.rule_id = r.meta().id.to_string();
            fix_unlock_hint(ctx.privileges, &mut f);
            out.push(f);
        }
    }
    out
}

fn fix_unlock_hint(p: &PrivilegeState, f: &mut Finding) {
    if f.outcome == crate::model::Outcome::PermissionDenied
        && p.is_root()
        && p.can_inspect_foreign_fds()
    {
        f.unlock = Some(crate::privileges::BLOCKED_BY_POLICY.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn denial_under_full_privileges_is_a_policy_block() {
        use crate::model::{Outcome, Scope};
        let mut f = Finding::new("FD-001", Outcome::PermissionDenied, Scope::Host, "x")
            .unlock("re-run with sudo");
        let mut p = PrivilegeState {
            euid: Some(1000),
            cap_eff: Some(0),
            ..Default::default()
        };
        fix_unlock_hint(&p, &mut f);
        assert_eq!(
            f.unlock.as_deref(),
            Some("re-run with sudo"),
            "unprivileged: keep the hint"
        );
        p.euid = Some(0);
        fix_unlock_hint(&p, &mut f);
        assert_eq!(
            f.unlock.as_deref(),
            Some("re-run with sudo"),
            "root without CAP_SYS_PTRACE (user namespace): keep"
        );
        p.cap_eff = Some(u64::MAX);
        fix_unlock_hint(&p, &mut f);
        assert_eq!(
            f.unlock.as_deref(),
            Some(crate::privileges::BLOCKED_BY_POLICY)
        );
        let mut healthy = Finding::new("FD-001", Outcome::Healthy, Scope::Host, "x");
        fix_unlock_hint(&p, &mut healthy);
        assert_eq!(healthy.unlock, None, "only denials are touched");
    }

    #[test]
    fn rule_ids_unique_well_formed_and_domain_consistent() {
        let mut seen = BTreeSet::new();
        for r in all() {
            let m = r.meta();
            assert!(seen.insert(m.id), "duplicate rule id {}", m.id);
            let (prefix, num) = m.id.rsplit_once('-').expect("ID must be DOMAIN-NNN");
            assert_eq!(prefix, m.domain.as_str(), "{}", m.id);
            assert!(
                num.len() == 3 && num.bytes().all(|b| b.is_ascii_digit()),
                "{}",
                m.id
            );
            assert!(
                !m.description.is_empty() && !m.criteria.is_empty() && !m.sources.is_empty(),
                "{}",
                m.id
            );
            assert!(!m.references.is_empty(), "{} needs references", m.id);
        }
        assert!(seen.len() >= 20);
    }
}

use serde::{Deserialize, Serialize};

use super::{Finding, HostContext, Outcome, PrivilegeState, SelfOverhead, WindowSummary};

/// Version of the serialized review format. Bump on incompatible changes.
pub const REVIEW_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReviewMode {
    /// Single snapshot, no observation window.
    Instant,
    /// Short dual-sample observation (`inspect`).
    Inspect,
    /// Long passive campaign (`watch`).
    Watch,
}

/// Optional narrowing of a review to one service and/or port.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Focus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// A data source that could not be read during the review, so the checks
/// depending on it are blind spots rather than passes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CoverageGap {
    pub source: String,
    pub reason: String,
    /// True when the source exists but privileges were insufficient
    /// (rendered `[PERM]`); otherwise it is missing or unsupported
    /// (rendered `[LIMITED]`).
    #[serde(default)]
    pub permission_denied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlock: Option<String>,
}

/// The consolidated, persisted result of an `inspect` or `watch` run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Review {
    pub schema_version: u32,
    pub id: String,
    pub tool_version: String,
    pub created_unix_ms: u64,
    pub mode: ReviewMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default)]
    pub focus: Focus,
    pub host: HostContext,
    pub privileges: PrivilegeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<WindowSummary>,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub coverage_gaps: Vec<CoverageGap>,
    pub overhead: SelfOverhead,
    #[serde(default)]
    pub redacted: bool,
}

impl Review {
    pub fn count(&self, outcome: Outcome) -> usize {
        self.findings
            .iter()
            .filter(|f| f.outcome == outcome)
            .count()
    }

    pub fn actionable(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| f.outcome.is_actionable())
    }
}

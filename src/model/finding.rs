use serde::{Deserialize, Serialize};

/// The result of evaluating one check against one subject.
///
/// Diagnostics never collapse into a boolean: "could not look" and "nothing
/// to look at" are first-class results, distinct from "looked and it is fine".
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Direct empirical evidence of drops, saturation, throttling, OOM or exhaustion.
    ConfirmedIssue,
    /// Strong multi-signal correlation where one signal is masked or indirect.
    ProbableIssue,
    /// Not saturated now, but unsafe under load or inconsistent by construction.
    StructuralRisk,
    /// The subject could not be inspected with the current privileges.
    PermissionDenied,
    /// Needs an observation window, traffic, or data that was not available.
    InsufficientData,
    /// Actively verified and within safe bounds for the observed workload.
    Healthy,
    /// The check does not apply to this host (feature absent, module not loaded).
    NotApplicable,
}

impl Outcome {
    #[cfg(test)]
    pub const ALL: [Outcome; 7] = [
        Outcome::ConfirmedIssue,
        Outcome::ProbableIssue,
        Outcome::StructuralRisk,
        Outcome::PermissionDenied,
        Outcome::InsufficientData,
        Outcome::Healthy,
        Outcome::NotApplicable,
    ];

    /// Outcomes that call for remediation work.
    pub fn is_actionable(self) -> bool {
        matches!(
            self,
            Outcome::ConfirmedIssue | Outcome::ProbableIssue | Outcome::StructuralRisk
        )
    }

    /// Outcomes where headroom could not reach a verdict.
    pub fn is_blind_spot(self) -> bool {
        matches!(self, Outcome::PermissionDenied | Outcome::InsufficientData)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::ConfirmedIssue => "confirmed_issue",
            Outcome::ProbableIssue => "probable_issue",
            Outcome::StructuralRisk => "structural_risk",
            Outcome::PermissionDenied => "permission_denied",
            Outcome::InsufficientData => "insufficient_data",
            Outcome::Healthy => "healthy",
            Outcome::NotApplicable => "not_applicable",
        }
    }
}

/// What a finding is about.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Scope {
    Host,
    Process {
        pid: u32,
        comm: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unit: Option<String>,
    },
    Listener {
        proto: String,
        addr: String,
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<String>,
    },
    Cgroup {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unit: Option<String>,
    },
    Unit {
        name: String,
    },
    Container {
        name: String,
        id: String,
    },
    Device {
        name: String,
    },
    Interface {
        name: String,
    },
    Mount {
        path: String,
    },
}

impl Scope {
    /// Stable identity of the subject, used to match findings across reviews.
    /// PIDs are excluded because they change across restarts.
    pub fn identity(&self) -> String {
        match self {
            Scope::Host => "host".into(),
            Scope::Process { comm, unit, .. } => match unit {
                Some(u) => format!("unit:{u}"),
                None => format!("comm:{comm}"),
            },
            Scope::Listener {
                proto, addr, port, ..
            } => format!("listen:{proto}:{addr}:{port}"),
            Scope::Cgroup { path, .. } => format!("cgroup:{path}"),
            Scope::Unit { name } => format!("unit:{name}"),
            Scope::Container { name, .. } => format!("container:{name}"),
            Scope::Device { name } => format!("dev:{name}"),
            Scope::Interface { name } => format!("if:{name}"),
            Scope::Mount { path } => format!("mount:{path}"),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Scope::Host => "host".into(),
            Scope::Process { pid, comm, unit } => match unit {
                Some(u) => format!("pid {pid} ({comm}, {u})"),
                None => format!("pid {pid} ({comm})"),
            },
            Scope::Listener {
                proto,
                addr,
                port,
                owner,
            } => {
                let ep = if addr.contains(':') {
                    format!("{proto} [{addr}]:{port}")
                } else {
                    format!("{proto} {addr}:{port}")
                };
                match owner {
                    Some(o) => format!("{ep} ({o})"),
                    None => ep,
                }
            }
            Scope::Cgroup { path, unit } => match unit {
                Some(u) => u.clone(),
                None => format!("cgroup {path}"),
            },
            Scope::Unit { name } => name.clone(),
            Scope::Container { name, .. } => format!("container {name}"),
            Scope::Device { name } => format!("block {name}"),
            Scope::Interface { name } => format!("interface {name}"),
            Scope::Mount { path } => format!("mount {path}"),
        }
    }
}

/// One measured fact supporting a finding, with where it came from.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Evidence {
    pub label: String,
    pub value: String,
    /// The kernel interface or file the value was read from.
    pub source: String,
}

impl Evidence {
    pub fn new(
        label: impl Into<String>,
        value: impl Into<String>,
        source: impl Into<String>,
    ) -> Self {
        Evidence {
            label: label.into(),
            value: value.into(),
            source: source.into(),
        }
    }
}

/// A rule's verdict about one subject.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub rule_id: String,
    pub outcome: Outcome,
    pub scope: Scope,
    /// One-line headline.
    pub title: String,
    /// Plain-English explanation of what was observed and why it matters.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    /// Advisory facts rendered as INFO lines (e.g. checks that must be done
    /// outside the guest).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// For blind spots: what would make the check possible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlock: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
}

impl Finding {
    pub fn new(rule_id: &str, outcome: Outcome, scope: Scope, title: impl Into<String>) -> Self {
        Finding {
            rule_id: rule_id.to_string(),
            outcome,
            scope,
            title: title.into(),
            detail: String::new(),
            evidence: Vec::new(),
            notes: Vec::new(),
            unlock: None,
            remediation: None,
        }
    }

    pub fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = d.into();
        self
    }

    pub fn evidence(
        mut self,
        label: impl Into<String>,
        value: impl Into<String>,
        source: impl Into<String>,
    ) -> Self {
        self.evidence.push(Evidence::new(label, value, source));
        self
    }

    pub fn note(mut self, n: impl Into<String>) -> Self {
        self.notes.push(n.into());
        self
    }

    pub fn unlock(mut self, u: impl Into<String>) -> Self {
        self.unlock = Some(u.into());
        self
    }

    pub fn remediation(mut self, r: Remediation) -> Self {
        self.remediation = Some(r);
        self
    }

    /// Key used to match the same check on the same subject across reviews.
    pub fn match_key(&self) -> String {
        format!("{}|{}", self.rule_id, self.scope.identity())
    }
}

/// How to address an actionable finding. Rendered by the planner into a
/// step-by-step, reversible blueprint; headroom itself never applies it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Remediation {
    pub summary: String,
    /// Causal chain in plain English.
    pub why: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub side_effects: Vec<String>,
    /// What must be restarted for the change to take effect, if anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart: Option<String>,
    pub actions: Vec<Action>,
    /// Commands that confirm the change took effect.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verify: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Action {
    /// Persist a sysctl in a drop-in file and apply it at runtime.
    Sysctl {
        key: String,
        value: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        current: Option<String>,
    },
    /// Systemd drop-in override for a unit.
    SystemdOverride {
        unit: String,
        section: String,
        directives: Vec<(String, String)>,
    },
    /// Kernel module parameter that must be set at module load time.
    ModprobeOption {
        module: String,
        option: String,
        value: String,
    },
    /// A logrotate rule for one log file, installed in a shared drop-in.
    /// Changing log handling has retention and data-loss consequences; the
    /// plan always marks these steps as risky.
    Logrotate { path: String },
    /// A `[Journal]` setting in a journald drop-in.
    Journald { key: String, value: String },
    /// A change in the application's own configuration or command line.
    AppSetting { description: String },
    /// A change outside this guest (hypervisor, cloud provider, network).
    External { description: String },
}

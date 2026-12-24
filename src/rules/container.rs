//! Container engine rules: engine visibility and per-container limits that
//! silently cap the application (file descriptors, memory, CPU, PIDs).

use crate::collectors::containers::{ContainerEngine, ContainerInfo};
use crate::engine::registry::{Context, Domain, Rule, RuleMeta};
use crate::model::{Action, Finding, Outcome, Remediation, Scope};
use crate::rules::fd::LOW_NOFILE;
use crate::util::shell_quote;
use crate::util::{fmt_bytes, fmt_int};

pub static RULES: &[&dyn Rule] = &[&EngineAccess, &ContainerLimits];

fn scope(c: &ContainerInfo) -> Scope {
    Scope::Container {
        name: c.name.clone(),
        id: c.id.chars().take(12).collect(),
    }
}

struct EngineAccess;

static ACCESS: RuleMeta = RuleMeta {
    id: "CONTAINER-001",
    domain: Domain::Container,
    title: "Container engine visibility",
    description: "Reads container configuration (limits, ulimits, OOM state) read-only from the Docker or \
                  Podman API over its Unix socket. Access to that socket is root-equivalent, so headroom \
                  reports when it could not look rather than guessing.",
    criteria: &[
        "permission_denied: socket present but not accessible",
        "insufficient_data: socket present but the API call failed, or the container list was truncated",
        "healthy: inspected",
        "not_applicable: no engine socket",
    ],
    sources: &[
        "/var/run/docker.sock",
        "/run/podman/podman.sock",
        "GET /containers/json, GET /containers/<id>/json",
    ],
    privileges: Some("root or membership in the docker group"),
    needs_window: false,
    references: &["https://docs.docker.com/reference/api/engine/"],
};

impl Rule for EngineAccess {
    fn meta(&self) -> &'static RuleMeta {
        &ACCESS
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = ACCESS.id;
        vec![match &ctx.inventory.containers {
            ContainerEngine::Absent => Finding::new(
                id,
                Outcome::NotApplicable,
                Scope::Host,
                "No Docker/Podman socket found",
            ),
            ContainerEngine::Denied { socket } => Finding::new(
                id,
                Outcome::PermissionDenied,
                Scope::Host,
                format!("Container limits ({socket}): permission denied"),
            )
            .detail("Container memory/CPU limits, ulimits and OOM state were not inspected.")
            .unlock("re-run with sudo (or as a member of the docker group)"),
            ContainerEngine::Error { socket, error } => Finding::new(
                id,
                Outcome::InsufficientData,
                Scope::Host,
                format!("Container engine at {socket} did not answer: {error}"),
            ),
            ContainerEngine::Ok {
                socket,
                containers,
                truncated,
            } => {
                let mut f = Finding::new(
                    id,
                    Outcome::Healthy,
                    Scope::Host,
                    format!(
                        "{} running container(s) inspected via {socket}",
                        containers.len()
                    ),
                );
                if *truncated {
                    f.outcome = Outcome::InsufficientData;
                    f.title = format!(
                        "Only the first {} containers were inspected",
                        containers.len()
                    );
                }
                f
            }
        }]
    }
}

struct ContainerLimits;

static LIMITS: RuleMeta = RuleMeta {
    id: "CONTAINER-002",
    domain: Domain::Container,
    title: "Container ulimits and resource limits",
    description: "Per running container: an explicit nofile ulimit of 4096 or less (the FD-002 threshold), \
                  and containers running without any memory limit on a host that runs several of them \
                  (one runaway container can then push the whole host into OOM).",
    criteria: &[
        "confirmed_issue: the container's main process was OOM-killed (State.OOMKilled)",
        "structural_risk: nofile ulimit soft <= 4096 (same threshold as FD-002)",
        "structural_risk (one host-level finding): containers without a memory limit while >= 2 containers run",
        "healthy: otherwise",
    ],
    sources: &[
        "Docker Engine API HostConfig.{Ulimits,Memory,NanoCpus,CpuQuota,PidsLimit}, State.OOMKilled, RestartCount",
    ],
    privileges: Some("root or membership in the docker group"),
    needs_window: false,
    references: &[
        "https://docs.docker.com/reference/cli/docker/container/run/#ulimit",
        "https://docs.docker.com/engine/containers/resource_constraints/",
    ],
};

impl Rule for ContainerLimits {
    fn meta(&self) -> &'static RuleMeta {
        &LIMITS
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = LIMITS.id;
        let ContainerEngine::Ok { containers, .. } = &ctx.inventory.containers else {
            return Vec::new(); // CONTAINER-001 reports why
        };
        let mut out = Vec::new();
        for c in containers {
            let hc = &c.host_config;
            let nofile = c.nofile();
            let cpus = if hc.nano_cpus > 0 {
                format!("{:.2}", hc.nano_cpus as f64 / 1e9)
            } else if hc.cpu_quota > 0 && hc.cpu_period > 0 {
                format!("{:.2}", hc.cpu_quota as f64 / hc.cpu_period as f64)
            } else {
                "unlimited".into()
            };
            let mut f = Finding::new(
                id,
                Outcome::Healthy,
                scope(c),
                format!(
                    "container {}: no OOM kill, open-file limit adequate",
                    c.name
                ),
            )
            .evidence(
                "memory",
                c.memory_limit()
                    .map(fmt_bytes)
                    .unwrap_or_else(|| "unlimited".into()),
                "HostConfig.Memory",
            )
            .evidence("cpus", cpus, "HostConfig.NanoCpus/CpuQuota")
            .evidence(
                "nofile",
                nofile
                    .map(|(s, h)| format!("{s}:{h}"))
                    .unwrap_or_else(|| "engine default".into()),
                "HostConfig.Ulimits",
            )
            .evidence("restarts", c.restart_count.to_string(), "RestartCount");
            let mut risks = Vec::new();
            let mut actions = Vec::new();
            if let Some((soft, hard)) =
                nofile.filter(|(soft, _)| (0..=LOW_NOFILE as i64).contains(soft))
            {
                risks.push(format!("nofile ulimit {}", fmt_int(soft as u64)));
                actions.push(Action::AppSetting { description: format!("Run the container with `--ulimit nofile=65536:65536` (compose: `ulimits: {{ nofile: {{ soft: 65536, hard: 65536 }} }}`); now {soft}:{hard}.") });
            }
            if !risks.is_empty() || c.oom_killed {
                f.outcome = if c.oom_killed {
                    Outcome::ConfirmedIssue
                } else {
                    Outcome::StructuralRisk
                };
                if c.oom_killed {
                    risks.insert(0, "main process was OOM-killed".into());
                    f = f.evidence("OOMKilled", "true", "State.OOMKilled");
                    if actions.is_empty() {
                        actions.push(Action::AppSetting { description: "Size the container memory limit from its observed peak plus margin, or reduce the application's memory use; check `docker stats` and the application's cache settings.".into() });
                    }
                }
                f.title = format!("container {}: {}", c.name, risks.join(", "));
                f = f.remediation(Remediation {
                    summary: format!("Set explicit limits on container {}", c.name),
                    why: "Container limits override the host's: a low nofile ulimit caps connections regardless of host settings, and a memory limit below the working set turns into OOM kills.".into(),
                    side_effects: vec!["A memory limit that is too low turns into OOM kills inside the container (see MEM-002).".into()],
                    restart: Some("ulimits require re-creating the container; memory/CPU can be changed live with `docker update`".into()),
                    actions,
                    verify: vec![format!("docker inspect -f '{{{{json .HostConfig.Ulimits}}}} {{{{.HostConfig.Memory}}}}' {}", shell_quote(&c.name))],
                });
            }
            out.push(f);
        }
        if let Some(f) = unlimited_memory(id, containers) {
            out.push(f);
        }
        out
    }
}

/// One host-level finding for containers without a memory limit: the risk
/// is shared (any one of them can push the host into OOM), so listing it
/// once per container would only repeat the same fact.
fn unlimited_memory(id: &str, containers: &[ContainerInfo]) -> Option<Finding> {
    if containers.len() < 2 {
        return None;
    }
    let names: Vec<&str> = containers
        .iter()
        .filter(|c| c.memory_limit().is_none())
        .map(|c| c.name.as_str())
        .collect();
    if names.is_empty() {
        return None;
    }
    let shown = names
        .iter()
        .take(MAX_LISTED)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    let more = names.len().saturating_sub(MAX_LISTED);
    let list = if more > 0 {
        format!("{shown}, … (+{more})")
    } else {
        shown
    };
    Some(
        Finding::new(
            id,
            Outcome::StructuralRisk,
            Scope::Host,
            format!("{} of {} containers run without a memory limit", names.len(), containers.len()),
        )
        .detail("Any one of them can grow until the host runs out of memory, and the kernel OOM killer may then pick a different, healthy service.")
        .evidence("unlimited", list, "HostConfig.Memory")
        .remediation(Remediation {
            summary: "Give each container a memory limit".into(),
            why: "Without limits, one container's leak or cache growth consumes memory every other service on the host depends on.".into(),
            side_effects: vec!["A limit below the container's working set causes OOM kills inside it: size from the observed peak (`docker stats`) plus margin.".into()],
            restart: Some("`docker update --memory` applies live; compose files need `mem_limit` (or `deploy.resources.limits.memory`) for the next re-create".into()),
            actions: vec![Action::AppSetting {
                description: "Set `--memory` (compose: `mem_limit`) per container from its observed peak plus margin, keeping the sum of limits below RAM.".into(),
            }],
            verify: vec!["docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'".into()],
        }),
    )
}

const MAX_LISTED: usize = 8;

#[cfg(test)]
mod tests {
    #[test]
    fn hostile_container_name_is_quoted_in_verify() {
        let mut k = Kit::new();
        k.inv.containers = ContainerEngine::Ok {
            socket: "s".into(),
            containers: vec![c("x; rm -rf ~", 0, Some(1024))],
            truncated: false,
        };
        let f = k.run(&ContainerLimits);
        let v = &f[0].remediation.as_ref().unwrap().verify[0];
        assert!(v.ends_with(" 'x; rm -rf ~'"), "{v}");
    }

    use super::*;
    use crate::collectors::containers::{HostConfig, Ulimit};
    use crate::rules::testkit::Kit;

    fn c(name: &str, mem: i64, nofile: Option<i64>) -> ContainerInfo {
        ContainerInfo {
            id: "0123456789abcdef".into(),
            name: name.into(),
            pid: 1,
            oom_killed: false,
            restart_count: 0,
            host_config: HostConfig {
                memory: mem,
                ulimits: nofile.map(|n| {
                    vec![Ulimit {
                        name: "nofile".into(),
                        soft: n,
                        hard: n,
                    }]
                }),
                ..Default::default()
            },
            log_path: String::new(),
        }
    }

    #[test]
    fn access_states() {
        let mut k = Kit::new();
        k.inv.containers = ContainerEngine::Denied {
            socket: "/var/run/docker.sock".into(),
        };
        let f = k.run(&EngineAccess);
        assert_eq!(f[0].outcome, Outcome::PermissionDenied);
        assert!(f[0].unlock.is_some());
        assert!(k.run(&ContainerLimits).is_empty());
    }

    #[test]
    fn limits() {
        let mut k = Kit::new();
        k.inv.containers = ContainerEngine::Ok {
            socket: "s".into(),
            containers: vec![
                c("api", 1 << 30, Some(1024)),
                c("db", 0, None),
                c("cache", 0, None),
            ],
            truncated: false,
        };
        let f = k.run(&ContainerLimits);
        assert_eq!(f.len(), 4, "one per container plus one aggregate: {f:#?}");
        assert!(f[0].title.contains("nofile ulimit 1,024"));
        assert_eq!(
            f[1].outcome,
            Outcome::Healthy,
            "per-container finding no longer repeats the memory fact"
        );
        let agg = f
            .iter()
            .find(|f| f.scope == Scope::Host)
            .expect("aggregate");
        assert_eq!(agg.outcome, Outcome::StructuralRisk);
        assert_eq!(agg.title, "2 of 3 containers run without a memory limit");
        assert_eq!(agg.evidence[0].value, "db, cache");

        // A single unlimited container on its own is not flagged.
        k.inv.containers = ContainerEngine::Ok {
            socket: "s".into(),
            containers: vec![c("solo", 0, Some(65_536))],
            truncated: false,
        };
        let f = k.run(&ContainerLimits);
        assert_eq!((f.len(), f[0].outcome), (1, Outcome::Healthy));

        // Long lists are truncated with a count.
        let many: Vec<_> = (0..10).map(|i| c(&format!("c{i}"), 0, None)).collect();
        k.inv.containers = ContainerEngine::Ok {
            socket: "s".into(),
            containers: many,
            truncated: false,
        };
        let f = k.run(&ContainerLimits);
        let agg = f.iter().find(|f| f.scope == Scope::Host).unwrap();
        assert!(
            agg.evidence[0].value.ends_with("… (+2)"),
            "{}",
            agg.evidence[0].value
        );

        // Boundary shared with FD-002: 4096 is low, 4097 (and 64000) is not.
        for (soft, exp) in [
            (4096, Outcome::StructuralRisk),
            (4097, Outcome::Healthy),
            (64_000, Outcome::Healthy),
        ] {
            k.inv.containers = ContainerEngine::Ok {
                socket: "s".into(),
                containers: vec![c("edge", 1 << 30, Some(soft))],
                truncated: false,
            };
            assert_eq!(k.run(&ContainerLimits)[0].outcome, exp, "nofile {soft}");
        }
        let mut killed = c("oom", 1 << 30, None);
        killed.oom_killed = true;
        k.inv.containers = ContainerEngine::Ok {
            socket: "s".into(),
            containers: vec![killed],
            truncated: false,
        };
        let f = k.run(&ContainerLimits);
        assert_eq!(f[0].outcome, Outcome::ConfirmedIssue);
        assert!(f[0].remediation.is_some());
    }
}

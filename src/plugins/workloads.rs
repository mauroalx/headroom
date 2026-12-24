//! Built-in workload detection. Recognises well-known server processes from
//! their executable name and command line so rules can apply
//! workload-specific guidance (e.g. Redis fork/overcommit risk). Detection is
//! heuristic and always reported with the evidence it was based on.

use serde::Serialize;

use crate::collectors::processes::{ProcessInfo, ProcessTable};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadKind {
    Redis,
    Postgres,
    MongoDb,
    MySql,
    Elasticsearch,
    Nginx,
    HaProxy,
    Envoy,
    /// uvicorn / hypercorn / daphne / gunicorn with an ASGI worker class.
    PythonAsgi,
    /// gunicorn / uwsgi (WSGI).
    PythonWsgi,
    Node,
    Jvm,
}

impl WorkloadKind {
    pub fn name(self) -> &'static str {
        match self {
            WorkloadKind::Redis => "Redis",
            WorkloadKind::Postgres => "PostgreSQL",
            WorkloadKind::MongoDb => "MongoDB",
            WorkloadKind::MySql => "MySQL/MariaDB",
            WorkloadKind::Elasticsearch => "Elasticsearch/OpenSearch",
            WorkloadKind::Nginx => "nginx",
            WorkloadKind::HaProxy => "HAProxy",
            WorkloadKind::Envoy => "Envoy",
            WorkloadKind::PythonAsgi => "Python ASGI server",
            WorkloadKind::PythonWsgi => "Python WSGI server",
            WorkloadKind::Node => "Node.js",
            WorkloadKind::Jvm => "JVM",
        }
    }

    /// Workloads that fork a full copy-on-write child of a large heap.
    pub fn fork_snapshots(self) -> bool {
        matches!(self, WorkloadKind::Redis)
    }

    /// Workloads that map many memory regions (mmap-heavy storage engines).
    pub fn map_heavy(self) -> bool {
        matches!(self, WorkloadKind::MongoDb | WorkloadKind::Elasticsearch)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Workload {
    pub kind: WorkloadKind,
    pub pid: u32,
    pub comm: String,
    pub unit: Option<String>,
    pub container_id: Option<String>,
    /// Why it was classified this way.
    pub matched_on: String,
}

fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

/// Classifies one process. Returns the kind and the token that matched.
pub fn classify(p: &ProcessInfo) -> Option<(WorkloadKind, String)> {
    let exe = basename(p.exe_name()).to_string();
    let comm = p.comm.as_str();
    let by_name = |n: &str| -> Option<WorkloadKind> {
        Some(match n {
            "redis-server" | "valkey-server" | "keydb-server" => WorkloadKind::Redis,
            "postgres" | "postmaster" => WorkloadKind::Postgres,
            "mongod" => WorkloadKind::MongoDb,
            "mysqld" | "mariadbd" => WorkloadKind::MySql,
            "nginx" | "openresty" => WorkloadKind::Nginx,
            "haproxy" => WorkloadKind::HaProxy,
            "envoy" => WorkloadKind::Envoy,
            "node" | "nodejs" | "bun" | "deno" => WorkloadKind::Node,
            "uvicorn" | "hypercorn" | "daphne" | "granian" => WorkloadKind::PythonAsgi,
            "uwsgi" => WorkloadKind::PythonWsgi,
            _ => return None,
        })
    };
    if let Some(k) = by_name(&exe).or_else(|| by_name(comm)) {
        return Some((k, exe));
    }
    let args: Vec<&str> = p.cmdline.iter().map(String::as_str).collect();
    let is_python = exe.starts_with("python") || comm.starts_with("python");
    if exe == "java" || comm == "java" {
        if args
            .iter()
            .any(|a| a.contains("org.elasticsearch") || a.contains("org.opensearch"))
        {
            return Some((WorkloadKind::Elasticsearch, "java (elasticsearch)".into()));
        }
        return Some((WorkloadKind::Jvm, "java".into()));
    }
    let script = args
        .iter()
        .skip(1)
        .find(|a| !a.starts_with('-'))
        .map(|a| basename(a));
    let candidates = if is_python {
        args.iter().skip(1).map(|a| basename(a)).collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let gunicorn = exe == "gunicorn" || comm == "gunicorn" || candidates.contains(&"gunicorn");
    if gunicorn {
        let asgi = args
            .iter()
            .any(|a| a.contains("UvicornWorker") || a.contains("uvicorn.workers"));
        return Some((
            if asgi {
                WorkloadKind::PythonAsgi
            } else {
                WorkloadKind::PythonWsgi
            },
            "gunicorn".into(),
        ));
    }
    if is_python {
        // `python -m uvicorn app:app` or `python /venv/bin/uvicorn ...`
        for (i, a) in args.iter().enumerate() {
            let next_is_module = i > 0 && args[i - 1] == "-m";
            let b = basename(a);
            if (next_is_module || script == Some(b))
                && matches!(b, "uvicorn" | "hypercorn" | "daphne" | "granian")
            {
                return Some((WorkloadKind::PythonAsgi, b.to_string()));
            }
        }
    }
    None
}

/// Detects workloads, collapsing multi-process servers (pre-fork workers,
/// postgres backends) to their topmost matching ancestor.
pub fn detect(table: &ProcessTable) -> Vec<Workload> {
    let classified: Vec<(&ProcessInfo, WorkloadKind, String)> = table
        .processes
        .iter()
        .filter_map(|p| classify(p).map(|(k, m)| (p, k, m)))
        .collect();
    let kind_of = |pid: u32| {
        classified
            .iter()
            .find(|(p, _, _)| p.pid == pid)
            .map(|(_, k, _)| *k)
    };
    classified
        .iter()
        .filter(|(p, k, _)| kind_of(p.ppid) != Some(*k))
        .map(|(p, k, m)| Workload {
            kind: *k,
            pid: p.pid,
            comm: p.comm.clone(),
            unit: p.unit.clone(),
            container_id: p.container_id.clone(),
            matched_on: m.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::processes::FdState;

    pub fn proc(pid: u32, ppid: u32, comm: &str, cmd: &[&str]) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            comm: comm.into(),
            uid: Some(0),
            starttime: 1,
            threads: 1,
            rss_kb: 0,
            cmdline: cmd.iter().map(|s| s.to_string()).collect(),
            cgroup: None,
            unit: None,
            container_id: None,
            limits: Ok(Default::default()),
            fds: FdState::Denied,
        }
    }

    #[test]
    fn classification() {
        let c = |comm, cmd: &[&str]| classify(&proc(1, 0, comm, cmd)).map(|x| x.0);
        assert_eq!(
            c("redis-server", &["/usr/bin/redis-server *:6379"]),
            Some(WorkloadKind::Redis)
        );
        assert_eq!(
            c("python3", &["/usr/bin/python3", "-m", "uvicorn", "app:app"]),
            Some(WorkloadKind::PythonAsgi)
        );
        assert_eq!(
            c(
                "uvicorn",
                &["/venv/bin/python", "/venv/bin/uvicorn", "app:app"]
            ),
            Some(WorkloadKind::PythonAsgi)
        );
        assert_eq!(
            c(
                "gunicorn",
                &[
                    "/venv/bin/python",
                    "/venv/bin/gunicorn",
                    "-k",
                    "uvicorn.workers.UvicornWorker",
                    "app"
                ]
            ),
            Some(WorkloadKind::PythonAsgi)
        );
        assert_eq!(
            c(
                "gunicorn",
                &["/venv/bin/python", "/venv/bin/gunicorn", "app:wsgi"]
            ),
            Some(WorkloadKind::PythonWsgi)
        );
        assert_eq!(
            c(
                "java",
                &[
                    "java",
                    "-cp",
                    "x",
                    "org.elasticsearch.bootstrap.Elasticsearch"
                ]
            ),
            Some(WorkloadKind::Elasticsearch)
        );
        // A script merely *named* after a server argument is not a match.
        assert_eq!(
            c("python3", &["python3", "backup.py", "--target", "uvicorn"]),
            None
        );
        assert_eq!(c("bash", &["bash"]), None);
    }

    #[test]
    fn workers_collapse_to_master() {
        let t = ProcessTable {
            processes: vec![
                proc(10, 1, "postgres", &["/usr/lib/postgresql/16/bin/postgres"]),
                proc(11, 10, "postgres", &["postgres: checkpointer"]),
                proc(20, 1, "nginx", &["nginx: master process"]),
                proc(21, 20, "nginx", &["nginx: worker process"]),
            ],
            ..Default::default()
        };
        let w = detect(&t);
        assert_eq!(w.iter().map(|w| w.pid).collect::<Vec<_>>(), vec![10, 20]);
    }
}

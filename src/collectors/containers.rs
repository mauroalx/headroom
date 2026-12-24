//! Read-only container engine inspection over the Docker-compatible API on
//! a local Unix socket (Docker or Podman). Only `GET` requests are issued.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use serde::Deserialize;

use crate::sysroot::{ReadError, Sysroot};

pub const SOCKETS: [&str; 3] = [
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/podman/podman.sock",
];
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
const MAX_CONTAINERS: usize = 256;
const TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct Ulimit {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Soft")]
    pub soft: i64,
    #[serde(rename = "Hard")]
    pub hard: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct HostConfig {
    #[serde(rename = "Memory", default)]
    pub memory: i64,
    #[serde(rename = "NanoCpus", default)]
    pub nano_cpus: i64,
    #[serde(rename = "CpuQuota", default)]
    pub cpu_quota: i64,
    #[serde(rename = "CpuPeriod", default)]
    pub cpu_period: i64,
    #[serde(rename = "PidsLimit", default)]
    pub pids_limit: Option<i64>,
    #[serde(rename = "Ulimits", default)]
    pub ulimits: Option<Vec<Ulimit>>,
    #[serde(rename = "NetworkMode", default)]
    pub network_mode: String,
    #[serde(rename = "LogConfig", default)]
    pub log_config: LogConfig,
}

/// A container's effective log driver. The engine merges its daemon-wide
/// defaults into this at creation time, so it is authoritative for the
/// existing container.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct LogConfig {
    #[serde(rename = "Type", default)]
    pub driver: String,
    #[serde(rename = "Config", default)]
    pub config: Option<std::collections::BTreeMap<String, String>>,
    /// Podman's size limit for `k8s-file` (e.g. `"10MB"`, `"0B"` = none).
    #[serde(rename = "Size", default)]
    pub size: Option<String>,
}

impl LogConfig {
    fn opt(&self, k: &str) -> Option<&str> {
        self.config
            .as_ref()?
            .get(k)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// Whether the engine itself bounds this container's local log, with
    /// the reason. `None` when the driver keeps an unbounded local file.
    /// Drivers that ship logs off the host write no local file and count as
    /// bounded.
    pub fn bound(&self) -> Option<String> {
        match self.driver.as_str() {
            "json-file" | "k8s-file" => {
                if let Some(m) = self.opt("max-size") {
                    return Some(format!("{} max-size={m}", self.driver));
                }
                // Podman reports "0B" (or nothing) when no size limit is set.
                let sz = self.size.as_deref().map(str::trim).unwrap_or("");
                let digits: String = sz.chars().take_while(char::is_ascii_digit).collect();
                match digits.parse::<u64>() {
                    Ok(n) if n > 0 => Some(format!("{} size={sz}", self.driver)),
                    _ => None,
                }
            }
            "local" => Some("local driver (bounded by default)".into()),
            "journald" => Some("journald driver (bounded by the journal's limits)".into()),
            "none" => Some("logging disabled".into()),
            "" => None,
            other => Some(format!("{other} driver (no local file)")),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
struct InspectState {
    #[serde(rename = "Pid", default)]
    pid: u32,
    #[serde(rename = "OOMKilled", default)]
    oom_killed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
struct Inspect {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "HostConfig", default)]
    host_config: HostConfig,
    #[serde(rename = "State", default)]
    state: InspectState,
    #[serde(rename = "RestartCount", default)]
    restart_count: u64,
    #[serde(rename = "LogPath", default)]
    log_path: String,
}

#[derive(Debug, Deserialize)]
struct ListEntry {
    #[serde(rename = "Id")]
    id: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ContainerInfo {
    pub id: String,
    pub name: String,
    pub pid: u32,
    pub oom_killed: bool,
    pub restart_count: u64,
    pub host_config: HostConfig,
    /// Local log file, when the driver writes one (empty otherwise).
    pub log_path: String,
}

impl ContainerInfo {
    pub fn memory_limit(&self) -> Option<u64> {
        (self.host_config.memory > 0).then_some(self.host_config.memory as u64)
    }
    pub fn nofile(&self) -> Option<(i64, i64)> {
        self.host_config
            .ulimits
            .as_ref()?
            .iter()
            .find(|u| u.name == "nofile")
            .map(|u| (u.soft, u.hard))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ContainerEngine {
    /// No engine socket present.
    Absent,
    /// Socket present but not accessible.
    Denied {
        socket: String,
    },
    Error {
        socket: String,
        error: String,
    },
    Ok {
        socket: String,
        containers: Vec<ContainerInfo>,
        truncated: bool,
    },
}

/// Splits an HTTP/1.x response into status and body, decoding chunked
/// transfer encoding when present.
pub fn parse_http(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response: no header terminator")?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| "non-UTF-8 headers")?;
    let body = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("malformed status line")?;
    let chunked = lines.any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    if !chunked {
        return Ok((status, body.to_vec()));
    }
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let eol = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("truncated chunk header")?;
        let size_str = std::str::from_utf8(&rest[..eol]).map_err(|_| "bad chunk size")?;
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "bad chunk size")?;
        rest = &rest[eol + 2..];
        if size == 0 {
            return Ok((status, out));
        }
        if rest.len() < size + 2 {
            return Err("truncated chunk".into());
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

fn get(socket: &str, path: &str) -> Result<Vec<u8>, std::io::Error> {
    let mut s = UnixStream::connect(socket)?;
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
    )?;
    let mut buf = Vec::new();
    s.take(MAX_RESPONSE as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > MAX_RESPONSE {
        return Err(std::io::Error::other("response exceeds size limit"));
    }
    let (status, body) = parse_http(&buf).map_err(std::io::Error::other)?;
    if status != 200 {
        return Err(std::io::Error::other(format!("HTTP {status} for {path}")));
    }
    Ok(body)
}

fn from_json<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, String> {
    serde_json::from_slice(b).map_err(|e| format!("unexpected API response: {e}"))
}

fn convert(i: Inspect) -> ContainerInfo {
    ContainerInfo {
        id: i.id.chars().take(12).collect(),
        name: i.name.trim_start_matches('/').to_string(),
        pid: i.state.pid,
        oom_killed: i.state.oom_killed,
        restart_count: i.restart_count,
        host_config: i.host_config,
        log_path: i.log_path,
    }
}

pub fn inspect(root: &Sysroot) -> ContainerEngine {
    if !root.is_host() {
        // Fixture: `.headroom-fixture/containers.json` holds inspect objects.
        return match root.fixture_json::<Vec<Inspect>>("containers.json") {
            None | Some(Err(ReadError::NotFound)) => ContainerEngine::Absent,
            Some(Err(e)) => ContainerEngine::Error {
                socket: "fixture".into(),
                error: e.to_string(),
            },
            Some(Ok(v)) => ContainerEngine::Ok {
                socket: "/var/run/docker.sock".into(),
                containers: v.into_iter().map(convert).collect(),
                truncated: false,
            },
        };
    }
    let Some(socket) = SOCKETS.iter().find(|s| root.exists(s)) else {
        return ContainerEngine::Absent;
    };
    let socket = socket.to_string();
    let err = |e: std::io::Error| match ReadError::from_io(&e) {
        ReadError::PermissionDenied => ContainerEngine::Denied {
            socket: socket.clone(),
        },
        _ => ContainerEngine::Error {
            socket: socket.clone(),
            error: e.to_string(),
        },
    };
    let list: Vec<ListEntry> = match get(&socket, "/containers/json").map_err(err) {
        Ok(b) => match from_json(&b) {
            Ok(v) => v,
            Err(error) => return ContainerEngine::Error { socket, error },
        },
        Err(state) => return state,
    };
    let truncated = list.len() > MAX_CONTAINERS;
    let mut containers = Vec::new();
    for entry in list.into_iter().take(MAX_CONTAINERS) {
        if !entry.id.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        // A container may stop between list and inspect; skip those.
        if let Ok(b) = get(&socket, &format!("/containers/{}/json", entry.id)) {
            if let Ok(i) = from_json::<Inspect>(&b) {
                containers.push(convert(i));
            }
        }
    }
    ContainerEngine::Ok {
        socket,
        containers,
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_plain_and_chunked() {
        let (s, b) = parse_http(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]").unwrap();
        assert_eq!((s, b.as_slice()), (200, b"[]".as_slice()));
        let raw =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n[{}\r\n1\r\n]\r\n0\r\n\r\n";
        assert_eq!(parse_http(raw).unwrap().1, b"[{}]");
        assert!(
            parse_http(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\nab").is_err()
        );
        assert!(parse_http(b"garbage").is_err());
    }

    #[test]
    fn inspect_conversion() {
        let j = r#"{"Id":"0123456789abcdef","Name":"/redis","State":{"Pid":42,"OOMKilled":true},
            "HostConfig":{"Memory":1073741824,"Ulimits":[{"Name":"nofile","Soft":1024,"Hard":4096}]}}"#;
        let c = convert(serde_json::from_str(j).unwrap());
        assert_eq!(c.id, "0123456789ab");
        assert_eq!(c.name, "redis");
        assert_eq!(c.memory_limit(), Some(1 << 30));
        assert_eq!(c.nofile(), Some((1024, 4096)));
        assert!(c.oom_killed);
    }
}

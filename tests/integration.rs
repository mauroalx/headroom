//! End-to-end tests of the `headroom` binary.
//!
//! - Golden fixture tests run against `tests/fixtures/gateway-7547` through
//!   the hidden `--sysroot` option and are fully deterministic.
//! - Live tests (`live_*`) observe this machine's real kernel: a loopback
//!   listener with a known `listen()` backlog, and this test process's own
//!   RLIMIT_NOFILE. They read only; nothing on the host is changed except
//!   the test process's own soft limit.
//!
//! Every invocation gets its own empty `HEADROOM_HOME`, so no test reads or
//! writes the user's real review store.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/gateway-7547");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "headroom-it-{}-{}-{tag}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        assert!(p.starts_with(std::env::temp_dir()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn headroom(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_headroom"))
        .args(args)
        .env("HEADROOM_HOME", home)
        .env("NO_COLOR", "1")
        .env_remove("XDG_STATE_HOME")
        .output()
        .expect("run headroom")
}

fn json_of(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "exit {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("JSON output")
}

fn outcomes(review: &Value, rule: &str) -> Vec<(String, String)> {
    review["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == rule)
        .map(|f| {
            (
                f["outcome"].as_str().unwrap().to_string(),
                f["title"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn has(review: &Value, rule: &str, outcome: &str, title_part: &str) -> bool {
    outcomes(review, rule)
        .iter()
        .any(|(o, t)| o == outcome && t.contains(title_part))
}

/// Copies a fixture tree, preserving symlinks (the fd tables are symlinks).
fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for e in std::fs::read_dir(src).unwrap() {
        let e = e.unwrap();
        let (s, d) = (e.path(), dst.join(e.file_name()));
        let ft = e.file_type().unwrap();
        if ft.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(&s).unwrap(), &d).unwrap();
        } else if ft.is_dir() {
            copy_tree(&s, &d);
        } else {
            std::fs::copy(&s, &d).unwrap();
        }
    }
}

#[test]
fn golden_gateway_scenario() {
    let home = TempDir::new("golden");
    let r = json_of(&headroom(
        &home.0,
        &["--sysroot", FIXTURE, "inspect", "--no-save", "--json"],
    ));

    assert_eq!(r["host"]["hostname"], "gw-01");
    assert_eq!(r["window"]["duration_ms"], 5000);
    assert_eq!(r["window"]["samples"], 2);

    // The causal chain on :7547.
    assert!(
        has(&r, "NET-001", "confirmed_issue", "+14,200 (2,840/s)"),
        "{:?}",
        outcomes(&r, "NET-001")
    );
    assert!(has(&r, "NET-001", "confirmed_issue", ":7547"));
    assert!(
        has(
            &r,
            "NET-002",
            "probable_issue",
            ":7547 accept queue 100% full"
        ),
        "{:?}",
        outcomes(&r, "NET-002")
    );
    assert!(
        has(&r, "FD-001", "confirmed_issue", "uvicorn at 98%"),
        "{:?}",
        outcomes(&r, "FD-001")
    );
    assert!(has(&r, "FD-002", "structural_risk", "capped at 1,024"));
    assert!(
        has(&r, "NET-004", "structural_risk", "max/buckets = 32"),
        "{:?}",
        outcomes(&r, "NET-004")
    );
    assert!(has(&r, "NET-004", "structural_risk", "95% full"));

    // Healthy things stay healthy, absent things are not-applicable rather
    // than errors.
    assert!(has(&r, "NIC-001", "healthy", ""));
    assert!(has(&r, "MEM-002", "healthy", ""));
    assert!(
        has(&r, "CONTAINER-001", "not_applicable", ""),
        "{:?}",
        outcomes(&r, "CONTAINER-001")
    );
    // Root with full capabilities: nothing is a permission blind spot.
    assert!(
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["outcome"] != "permission_denied"),
        "root fixture must have no [PERM] findings"
    );

    // The FD remediation targets the service unit with a drop-in.
    let fd2 = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "FD-002")
        .unwrap();
    let action = &fd2["remediation"]["actions"][0];
    assert_eq!(action["kind"], "systemd_override");
    assert_eq!(action["unit"], "gateway.service");
}

#[test]
fn golden_text_badges_follow_the_color_contract() {
    let home = TempDir::new("badges");
    let out = headroom(&home.0, &["--sysroot", FIXTURE, "inspect", "--no-save"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("✗ [FAIL] TCP accept queue drops on :7547"),
        "{text}"
    );
    assert!(text.contains("▲ [RISK] uvicorn (pid 4192) capped at 1,024 open files"));
    assert!(text.contains("✓ [OK]"));
    // A missing source is LIMITED, never PERM.
    assert!(
        text.contains("[LIMITED] /proc/self/mountinfo: not found"),
        "{text}"
    );
    assert!(
        !text.contains("⚠ [PERM]"),
        "no permission badge when running as root: {text}"
    );
    assert!(!text.contains('\x1b'), "NO_COLOR must disable ANSI escapes");
}

#[test]
fn golden_unprivileged_fd_table_is_a_blind_spot_not_a_pass() {
    let home = TempDir::new("denied");
    let tree = TempDir::new("denied-tree");
    copy_tree(Path::new(FIXTURE), &tree.0);
    for t in ["t0", "t1"] {
        let base = tree.0.join(t);
        std::fs::write(base.join(".headroom-fixture/denied"), "/proc/4192/fd\n").unwrap();
        std::fs::write(
            base.join("proc/self/status"),
            "Name:\theadroom\nUid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\n",
        )
        .unwrap();
    }
    let sysroot = tree.0.to_str().unwrap();
    let r = json_of(&headroom(
        &home.0,
        &["--sysroot", sysroot, "inspect", "--no-save", "--json"],
    ));
    assert!(
        has(&r, "FD-001", "permission_denied", ""),
        "{:?}",
        outcomes(&r, "FD-001")
    );
    assert!(
        !has(&r, "FD-001", "healthy", "uvicorn"),
        "an unreadable fd table must not be reported healthy"
    );
    // The limit itself is still readable, so FD-002 still reaches a verdict.
    assert!(has(&r, "FD-002", "structural_risk", "capped at 1,024"));
    let gap = r["coverage_gaps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["source"] == "/proc/<pid>/fd")
        .expect("fd gap");
    assert_eq!(gap["permission_denied"], true);

    let text = String::from_utf8(
        headroom(&home.0, &["--sysroot", sysroot, "inspect", "--no-save"]).stdout,
    )
    .unwrap();
    assert!(
        text.contains("[PERM] /proc/<pid>/fd: permission denied for 1 process(es)"),
        "{text}"
    );
}

#[test]
fn review_lifecycle_show_diff_plan_and_redact() {
    let home = TempDir::new("lifecycle");
    let out = headroom(&home.0, &["--sysroot", FIXTURE, "inspect", "--tag", "it"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let list = String::from_utf8(headroom(&home.0, &["reviews"]).stdout).unwrap();
    assert!(list.contains("gw-01") && list.contains(" it"), "{list}");

    let shown = json_of(&headroom(
        &home.0,
        &["review", "show", "latest", "--json", "--redact"],
    ));
    assert_eq!(shown["redacted"], true);
    let raw = serde_json::to_string(&shown).unwrap();
    assert!(!raw.contains("gw-01"), "hostname must be redacted");

    // Same snapshot twice: the diff reports no regressions.
    assert!(
        headroom(&home.0, &["--sysroot", FIXTURE, "inspect"])
            .status
            .success()
    );
    let listed = json_of(&headroom(&home.0, &["reviews", "--json"]));
    let ids: Vec<String> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids.len(), 2, "{ids:?}");
    let d = headroom(&home.0, &["review", "diff", &ids[0], &ids[1]]);
    assert!(d.status.success(), "{}", String::from_utf8_lossy(&d.stderr));
    assert!(!String::from_utf8(d.stdout).unwrap().contains("REGRESSED"));

    let plan_dir = TempDir::new("plan");
    let out_dir = plan_dir.0.join("out");
    let p = headroom(
        &home.0,
        &["plan", "latest", "--output-dir", out_dir.to_str().unwrap()],
    );
    assert!(p.status.success(), "{}", String::from_utf8_lossy(&p.stderr));
    let text = String::from_utf8(p.stdout).unwrap();
    assert!(
        text.contains("/etc/systemd/system/gateway.service.d/headroom.conf"),
        "{text}"
    );
    assert!(text.contains("LimitNOFILE=65536"));
    assert!(text.contains("nothing was installed"));
    let dropin = out_dir.join("rootfs/etc/systemd/system/gateway.service.d/headroom.conf");
    assert!(
        std::fs::read_to_string(dropin)
            .unwrap()
            .contains("LimitNOFILE=65536")
    );
    let verify = out_dir.join("verify.sh");
    let sh = Command::new("sh").arg("-n").arg(&verify).status().unwrap();
    assert!(sh.success(), "verify.sh must be valid shell");
    // Refuses to overwrite a non-empty directory.
    assert!(
        !headroom(
            &home.0,
            &["plan", "latest", "--output-dir", out_dir.to_str().unwrap()]
        )
        .status
        .success()
    );
}

#[test]
fn cli_contract() {
    let home = TempDir::new("cli");
    let list = String::from_utf8(headroom(&home.0, &["rules", "list"]).stdout).unwrap();
    let ids = list
        .lines()
        .filter(|l| {
            l.split_whitespace().next().is_some_and(|w| {
                w.contains('-') && w.chars().last().is_some_and(|c| c.is_ascii_digit())
            })
        })
        .count();
    assert!(ids >= 20, "{list}");
    let ex = headroom(&home.0, &["rules", "explain", "net-001"]);
    assert!(ex.status.success());
    assert!(
        String::from_utf8(ex.stdout)
            .unwrap()
            .contains("ListenOverflows")
    );
    assert!(
        !headroom(&home.0, &["rules", "explain", "NOPE-999"])
            .status
            .success()
    );
    // Review IDs never reach the filesystem unvalidated.
    let bad = headroom(&home.0, &["review", "show", "../../etc/passwd"]);
    assert!(!bad.status.success());
    // Read-only commands do not create a store.
    assert!(!home.0.join("headroom.db").exists());
}

// ---------------------------------------------------------------------------
// Live kernel tests
// ---------------------------------------------------------------------------

/// Opens a TCP listener on 127.0.0.1 with an explicit backlog and returns
/// (fd, port). std's TcpListener does not expose the backlog.
fn listen_loopback(backlog: i32) -> (i32, u16) {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0);
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        assert_eq!(
            libc::bind(fd, &addr as *const _ as *const libc::sockaddr, len),
            0
        );
        assert_eq!(libc::listen(fd, backlog), 0);
        let mut got: libc::sockaddr_in = std::mem::zeroed();
        let mut glen = len;
        assert_eq!(
            libc::getsockname(fd, &mut got as *mut _ as *mut libc::sockaddr, &mut glen),
            0
        );
        (fd, u16::from_be(got.sin_port))
    }
}

#[test]
fn live_listener_backlog_and_process_rlimit() {
    let home = TempDir::new("live");
    // Lower this process's soft RLIMIT_NOFILE so headroom sees a capped
    // listener owner. Keep the hard limit; restore at the end.
    let mut old: libc::rlimit = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut old) }, 0);
    let soft = 1000.min(old.rlim_max);
    let new = libc::rlimit {
        rlim_cur: soft,
        rlim_max: old.rlim_max,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &new) }, 0);

    let (fd, port) = listen_loopback(7);
    let port_s = port.to_string();
    let out = headroom(
        &home.0,
        &[
            "inspect",
            "--instant",
            "--no-save",
            "--json",
            "--port",
            &port_s,
        ],
    );
    unsafe {
        libc::close(fd);
        libc::setrlimit(libc::RLIMIT_NOFILE, &old);
    }
    let r = json_of(&out);

    // inet_diag reports the backlog the application asked for (7), capped
    // by somaxconn, as max_ack_backlog.
    let net2: Vec<&Value> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "NET-002" && f["scope"]["port"] == port)
        .collect();
    assert_eq!(
        net2.len(),
        1,
        "exactly one NET-002 finding for :{port}: {net2:?}"
    );
    let backlog = net2[0]["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["label"] == "effective backlog (Send-Q)")
        .expect("Send-Q evidence");
    assert_eq!(backlog["value"], "7");

    // The listener's owner is this test process; its lowered soft limit is
    // read from /proc/<pid>/limits.
    let me = std::process::id();
    let fd2: Vec<&Value> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "FD-002" && f["scope"]["pid"] == me)
        .collect();
    assert_eq!(
        fd2.len(),
        1,
        "FD-002 must evaluate the listener owner (pid {me})"
    );
    assert_eq!(fd2[0]["outcome"], "structural_risk");
    assert!(
        fd2[0]["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["label"] == "soft limit" && e["value"] == "1,000")
    );
}

#[test]
fn live_inspect_without_window_reports_insufficient_data_not_healthy() {
    let home = TempDir::new("instant");
    let r = json_of(&headroom(
        &home.0,
        &["inspect", "--instant", "--no-save", "--json"],
    ));
    assert!(r["window"].is_null());
    // Rate-based checks cannot pass without a window.
    let net1 = outcomes(&r, "NET-001");
    assert!(!net1.is_empty());
    assert!(net1.iter().all(|(o, _)| o != "healthy"), "{net1:?}");
}

#[test]
fn live_watch_detach_survives_owner_crash() {
    let home = TempDir::new("crash");
    let started = headroom(
        &home.0,
        &[
            "watch",
            "--detach",
            "--duration",
            "10m",
            "--interval",
            "1s",
            "--tag",
            "crash",
        ],
    );
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    let text = String::from_utf8(started.stdout).unwrap();
    let pid: i32 = text
        .split("(pid ")
        .nth(1)
        .and_then(|r| r.split(')').next())
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("no pid in {text:?}"));
    std::thread::sleep(std::time::Duration::from_millis(3500));
    // SAFETY: signals the campaign process this test started.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    let gone = (0..50).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(100));
        std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |s| {
            s.rsplit_once(')')
                .is_some_and(|(_, r)| r.trim_start().starts_with('Z'))
        })
    });
    assert!(gone, "campaign process {pid} did not exit");

    let status = String::from_utf8(headroom(&home.0, &["watch", "status"]).stdout).unwrap();
    assert!(status.contains("stale"), "{status}");
    let stop = headroom(&home.0, &["watch", "stop"]);
    assert!(
        stop.status.success(),
        "{}",
        String::from_utf8_lossy(&stop.stderr)
    );
    assert!(String::from_utf8_lossy(&stop.stdout).contains("rebuilt from its stored samples"));

    let review = json_of(&headroom(&home.0, &["review", "show", "latest", "--json"]));
    assert_eq!(review["tag"], "crash");
    let samples = review["window"]["samples"].as_u64().unwrap();
    // Sampling starts immediately and repeats every second, so ~3 s of
    // runtime leaves at least three samples; all of them must be recovered.
    assert!(samples >= 3, "recovered {samples} samples");
    assert!(
        review["window"]["truncated"]
            .as_str()
            .unwrap()
            .contains("ended unexpectedly")
    );
    assert!(review["overhead"]["storage_bytes"].as_u64().unwrap() > 0);

    let after = String::from_utf8(headroom(&home.0, &["watch", "status"]).stdout).unwrap();
    assert!(after.contains("finished"), "{after}");
    assert!(
        after.contains(&format!("{samples:>8}")),
        "state reflects stored samples: {after}"
    );
}

/// The gateway scenario on a cgroup v1 host: gateway.service runs under a
/// CPU quota and a memory limit, and both bite during the window.
#[test]
fn golden_cgroup_v1_scenario() {
    let home = TempDir::new("cgv1-home");
    let fx = TempDir::new("cgv1-fixture");
    copy_tree(Path::new(FIXTURE), &fx.0);
    let mountinfo = "\
25 30 0:22 / /sys/fs/cgroup ro,nosuid,nodev,noexec shared:9 - tmpfs tmpfs ro,mode=755
27 25 0:24 / /sys/fs/cgroup/systemd rw,nosuid,nodev,noexec,relatime shared:11 - cgroup cgroup rw,xattr,name=systemd
31 25 0:28 / /sys/fs/cgroup/cpu,cpuacct rw,nosuid,nodev,noexec,relatime shared:15 - cgroup cgroup rw,cpu,cpuacct
32 25 0:29 / /sys/fs/cgroup/memory rw,nosuid,nodev,noexec,relatime shared:16 - cgroup cgroup rw,memory
";
    // (nr_periods, nr_throttled, failcnt, oom_kill) per snapshot.
    for (snap, (periods, throttled, failcnt, kills)) in
        [("t0", (1000, 10, 5, 0)), ("t1", (1050, 40, 25, 1))]
    {
        let t = fx.0.join(snap);
        std::fs::remove_file(t.join("sys/fs/cgroup/cgroup.controllers")).unwrap();
        let w = |rel: &str, body: &str| {
            let p = t.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        w("proc/self/mountinfo", mountinfo);
        let cpu = "sys/fs/cgroup/cpu,cpuacct/system.slice/gateway.service";
        let mem = "sys/fs/cgroup/memory/system.slice/gateway.service";
        w(&format!("{cpu}/cpu.cfs_quota_us"), "100000\n");
        w(&format!("{cpu}/cpu.cfs_period_us"), "100000\n");
        w(
            &format!("{cpu}/cpu.stat"),
            &format!(
                "nr_periods {periods}\nnr_throttled {throttled}\nthrottled_time {}\n",
                throttled * 1_000_000
            ),
        );
        w(&format!("{mem}/memory.limit_in_bytes"), "1073741824\n");
        w(&format!("{mem}/memory.usage_in_bytes"), "1073000000\n");
        w(&format!("{mem}/memory.failcnt"), &format!("{failcnt}\n"));
        w(
            &format!("{mem}/memory.oom_control"),
            &format!("oom_kill_disable 0\nunder_oom 0\noom_kill {kills}\n"),
        );
        w(&format!("{mem}/cgroup.procs"), "4192\n");
    }

    let r = json_of(&headroom(
        &home.0,
        &[
            "--sysroot",
            fx.0.to_str().unwrap(),
            "inspect",
            "--no-save",
            "--json",
        ],
    ));
    assert_eq!(r["host"]["cgroup_mode"], "v1");
    assert!(
        r["coverage_gaps"]
            .as_array()
            .unwrap()
            .iter()
            .all(|g| g["source"] != "/sys/fs/cgroup"),
        "{}",
        r["coverage_gaps"]
    );
    // 30 of 50 periods throttled.
    assert!(
        has(
            &r,
            "CPU-001",
            "confirmed_issue",
            "gateway.service CPU-throttled in 60% of periods"
        ),
        "{:?}",
        outcomes(&r, "CPU-001")
    );
    assert!(
        has(
            &r,
            "MEM-002",
            "confirmed_issue",
            "gateway.service: 1 OOM kill(s) at its memory limit"
        ),
        "{:?}",
        outcomes(&r, "MEM-002")
    );
    let text = r.to_string();
    assert!(text.contains("/sys/fs/cgroup/cpu,cpuacct/system.slice/gateway.service/cpu.stat"));
    assert!(text.contains("/sys/fs/cgroup/memory/system.slice/gateway.service/memory.failcnt"));
    assert!(text.contains("memory.limit_in_bytes"));
    assert!(
        !text.contains("/sys/fs/cgroup/system.slice/gateway.service"),
        "no v2 paths on a v1 host"
    );
}

/// RFC 0003 end to end: on one filesystem, a PM2 log and a Docker
/// `json-file` log grow without rotation while `/var/log/app.log` grows
/// but is covered by a scheduled logrotate rule.
#[test]
fn golden_log_growth_scenario() {
    let home = TempDir::new("logs-home");
    let fx = TempDir::new("logs-fixture");
    copy_tree(Path::new(FIXTURE), &fx.0);
    let gib: u64 = 1 << 30;
    // (pm2 size, docker size, app size, free blocks of 4 KiB) per snapshot.
    for (snap, (pm2, docker, app, free)) in [
        ("t0", (1_000_000u64, 2_000_000u64, 500_000u64, gib / 4096)),
        (
            "t1",
            (51_000_000, 22_000_000, 900_000, (gib - 70_400_000) / 4096),
        ),
    ] {
        let t = fx.0.join(snap);
        let w = |rel: &str, body: &str| {
            let p = t.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        w(
            "proc/self/mountinfo",
            "22 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n",
        );
        w(
            ".headroom-fixture/statvfs.json",
            &format!(
                r#"{{"/": {{"blocks": 26214400, "bfree": {free}, "bavail": {free}, "frsize": 4096, "files": 6553600, "ffree": 6000000}}}}"#
            ),
        );
        w(
            ".headroom-fixture/stat.json",
            &format!(
                r#"{{"/root/.pm2/logs/api-out.log": {{"size": {pm2}, "ino": 11}},
                    "/var/lib/docker/containers/abc/abc-json.log": {{"size": {docker}, "ino": 12}},
                    "/var/log/app.log": {{"size": {app}, "ino": 13}}}}"#
            ),
        );
        // PM2 daemon holding its log open for appending.
        w(
            "proc/5000/stat",
            "5000 (PM2 v5.3.0: God) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 11 0 90000 0 9000 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        );
        w(
            "proc/5000/status",
            "Name:\tPM2 v5.3.0: God\nUid:\t0\t0\t0\t0\n",
        );
        w("proc/5000/cgroup", "0::/system.slice/pm2-root.service\n");
        w("proc/5000/cmdline", "PM2 v5.3.0: God Daemon (/root/.pm2)\0");
        w(
            "proc/5000/limits",
            "Limit Soft Limit Hard Limit Units\nMax open files 1048576 1048576 files\n",
        );
        w(
            "proc/5000/fdinfo/3",
            "pos:\t0\nflags:\t02102001\nmnt_id:\t22\n",
        );
        let fd = t.join("proc/5000/fd");
        std::fs::create_dir_all(&fd).unwrap();
        let _ = std::fs::remove_file(fd.join("3"));
        std::os::unix::fs::symlink("/root/.pm2/logs/api-out.log", fd.join("3")).unwrap();
        w("root/.pm2/logs/api-out.log", "x");
        w("var/lib/docker/containers/abc/abc-json.log", "x");
        w("var/log/app.log", "x");
        w("etc/logrotate.conf", "include /etc/logrotate.d\n");
        w(
            "etc/logrotate.d/app",
            "/var/log/app.log {\n  daily\n  rotate 7\n}\n",
        );
        w(
            "etc/systemd/system/timers.target.wants/logrotate.timer",
            "[Timer]\nOnCalendar=daily\n",
        );
        w(
            ".headroom-fixture/containers.json",
            r#"[{"Id": "abc", "Name": "/web", "State": {"Pid": 0, "OOMKilled": false},
                 "RestartCount": 0, "LogPath": "/var/lib/docker/containers/abc/abc-json.log",
                 "HostConfig": {"Memory": 536870912, "LogConfig": {"Type": "json-file", "Config": {}}}}]"#,
        );
    }

    let r = json_of(&headroom(
        &home.0,
        &[
            "--sysroot",
            fx.0.to_str().unwrap(),
            "inspect",
            "--no-save",
            "--json",
        ],
    ));
    let log001: Vec<&Value> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "LOG-001")
        .collect();
    let fs = log001
        .iter()
        .find(|f| f["scope"]["kind"] == "mount")
        .unwrap_or_else(|| panic!("no per-filesystem LOG-001 finding: {log001:#?}"));
    // 5 s window, so at most probable; growth of 70 MB in 5 s on 1 GiB free.
    assert_eq!(fs["outcome"], "probable_issue", "{fs:#}");
    let ev = fs["evidence"].to_string();
    assert!(ev.contains("/root/.pm2/logs/api-out.log"), "{ev}");
    assert!(ev.contains("container web log (abc-json.log)"), "{ev}");
    assert!(
        !ev.contains("/var/log/app.log"),
        "rotated by logrotate: {ev}"
    );
    let plan = fs["remediation"].to_string();
    assert!(plan.contains("pm2-logrotate"), "{plan}");
    assert!(plan.contains("max-size"), "{plan}");
    // Docker's daemon-wide default leaves new containers unbounded too.
    assert!(
        log001
            .iter()
            .any(|f| f["title"] == "New containers get unlimited json-file logs"),
        "{log001:#?}"
    );
    assert!(
        has(&r, "IO-005", "probable_issue", "/ fills in about"),
        "{:?}",
        outcomes(&r, "IO-005")
    );
    assert!(
        has(&r, "LOG-002", "healthy", ""),
        "{:?}",
        outcomes(&r, "LOG-002")
    );
}

/// Runs headroom with a pseudo-terminal as stdin and `input` typed into it.
fn headroom_tty(home: &Path, args: &[&str], input: &[u8]) -> Output {
    bin_tty(Path::new(env!("CARGO_BIN_EXE_headroom")), home, args, input)
}

fn bin_tty(bin: &Path, home: &Path, args: &[&str], input: &[u8]) -> Output {
    use std::io::Write;
    use std::os::fd::{FromRawFd, OwnedFd};
    let (mut master, mut slave) = (0, 0);
    // SAFETY: openpty writes two descriptors we take ownership of below.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
    // SAFETY: fresh descriptors from openpty, owned exactly once.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    let mut w = std::fs::File::from(master);
    w.write_all(input).unwrap();
    output_retrying(
        Command::new(bin)
            .args(args)
            .env("HEADROOM_HOME", home)
            .env("NO_COLOR", "1")
            .env_remove("XDG_STATE_HOME")
            .stdin(std::process::Stdio::from(slave)),
    )
}

fn review_count(home: &Path) -> usize {
    json_of(&headroom(home, &["reviews", "--json"]))
        .as_array()
        .unwrap()
        .len()
}

#[test]
fn flush_asks_first_and_refuses_without_a_terminal() {
    let home = TempDir::new("flush");
    // No store at all: nothing to do, success.
    let none = headroom(&home.0, &["flush", "--yes"]);
    assert!(none.status.success());
    assert!(String::from_utf8_lossy(&none.stdout).contains("Nothing to delete"));

    let save = || {
        assert!(
            headroom(&home.0, &["--sysroot", FIXTURE, "inspect"])
                .status
                .success()
        );
    };
    save();
    save();
    assert_eq!(review_count(&home.0), 2);

    // Piped stdin without --yes: refused, nothing deleted.
    let piped = headroom(&home.0, &["flush"]);
    assert_eq!(piped.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&piped.stderr).contains("not a terminal"));
    assert_eq!(review_count(&home.0), 2);

    // Terminal answers: anything but y/yes aborts; end of input aborts.
    for input in [&b"n\n"[..], b"\n", b"yess\n", b"\x04"] {
        let o = headroom_tty(&home.0, &["flush"], input);
        assert_eq!(o.status.code(), Some(1), "{input:?}");
        assert!(String::from_utf8_lossy(&o.stderr).contains("[y/N]"));
        assert_eq!(review_count(&home.0), 2, "{input:?} must not delete");
    }
    let o = headroom_tty(&home.0, &["flush"], b"yes\n");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("Deleted 2 review(s)"));
    assert_eq!(review_count(&home.0), 0);

    // --yes works without a terminal; --all and --older-than conflict.
    save();
    assert!(
        headroom(&home.0, &["flush", "--yes", "--older-than", "3650d"])
            .status
            .success()
    );
    // The fixture review carries the fixture's fixed clock (2026-12-25) while
    // the cutoff uses the real clock, so the age must be large enough to stay
    // true for years: 3650 days is the largest --older-than accepts.
    assert_eq!(review_count(&home.0), 1);
    let both = headroom(&home.0, &["flush", "--all", "--older-than", "1d"]);
    assert_eq!(both.status.code(), Some(2));
}

#[test]
fn flush_keeps_running_campaigns_unless_all() {
    let home = TempDir::new("flush-all");
    let started = headroom(
        &home.0,
        &["watch", "--detach", "--duration", "10m", "--interval", "1s"],
    );
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    let text = String::from_utf8(started.stdout).unwrap();
    let pid: i32 = text
        .split("(pid ")
        .nth(1)
        .and_then(|r| r.split(')').next())
        .and_then(|p| p.parse().ok())
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let alive = || {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
            !s.rsplit_once(')')
                .is_some_and(|(_, r)| r.trim_start().starts_with('Z'))
        })
    };

    let o = headroom(&home.0, &["flush", "--yes"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("Nothing to delete"));
    assert!(alive(), "a plain flush must not stop a running campaign");

    let o = headroom(&home.0, &["flush", "--all", "--yes"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!alive(), "--all stops the campaign");
    let status = String::from_utf8(headroom(&home.0, &["watch", "status"]).stdout).unwrap();
    assert!(
        !status.contains("running") && !status.contains("finished"),
        "{status}"
    );
    assert_eq!(review_count(&home.0), 0, "its final review is deleted too");
    let leftovers: Vec<_> = std::fs::read_dir(home.0.join("campaigns"))
        .unwrap()
        .collect();
    assert!(leftovers.is_empty(), "campaign directories removed");
}

/// A copy of the binary in its own directory, so uninstall can remove it.
fn installed_copy(tag: &str) -> (TempDir, PathBuf) {
    let d = TempDir::new(tag);
    let bin = d.0.join("bin/headroom");
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_headroom"), &bin).unwrap();
    (d, bin)
}

/// Runs `cmd`, retrying while the binary is "text file busy". A copy we
/// just wrote can be briefly held open for writing by a child that another
/// test thread forked and has not yet exec'd; that is a property of the
/// test harness, not of headroom.
fn output_retrying(cmd: &mut Command) -> Output {
    for _ in 0..200 {
        match cmd.output() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            r => return r.expect("run headroom copy"),
        }
    }
    panic!("binary stayed busy for 2s");
}

fn run_bin(bin: &Path, home: &Path, args: &[&str]) -> Output {
    output_retrying(
        Command::new(bin)
            .args(args)
            .env("HEADROOM_HOME", home)
            .env("NO_COLOR", "1")
            .env_remove("XDG_STATE_HOME"),
    )
}

#[test]
fn uninstall_removes_the_binary_and_only_headroom_files_on_purge() {
    let (d, bin) = installed_copy("uninstall");
    let home = d.0.join("store");
    assert!(
        run_bin(&bin, &home, &["--sysroot", FIXTURE, "inspect"])
            .status
            .success()
    );
    std::fs::create_dir_all(home.join("campaigns/20261224T000000Z-abcd")).unwrap();
    std::fs::write(home.join("campaigns/20261224T000000Z-abcd/watch.log"), "x").unwrap();
    std::fs::write(home.join("notes.txt"), "mine").unwrap();

    // Without a terminal and without --yes: refused, nothing removed.
    let o = run_bin(&bin, &home, &["uninstall", "--purge"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(bin.exists() && home.join("headroom.db").exists());

    // "n" at the prompt: nothing removed.
    let o = bin_tty(&bin, &home, &["uninstall", "--purge"], b"n\n");
    assert_eq!(o.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("notes.txt"),
        "foreign file listed"
    );
    assert!(bin.exists() && home.join("headroom.db").exists());

    let o = bin_tty(&bin, &home, &["uninstall", "--purge"], b"y\n");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!bin.exists(), "binary removed");
    assert!(!home.join("headroom.db").exists());
    assert!(
        !home.join("campaigns").exists(),
        "campaign dirs removed once empty"
    );
    assert_eq!(
        std::fs::read_to_string(home.join("notes.txt")).unwrap(),
        "mine"
    );
    assert!(String::from_utf8_lossy(&o.stdout).contains("was kept because it holds other files"));
}

#[test]
fn uninstall_without_purge_keeps_the_store_and_refuses_unwritable_dirs() {
    let (d, bin) = installed_copy("uninstall-keep");
    let home = d.0.join("store");
    assert!(
        run_bin(&bin, &home, &["--sysroot", FIXTURE, "inspect"])
            .status
            .success()
    );

    // A directory this user cannot write (a root install, for a normal user).
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        use std::os::unix::fs::PermissionsExt;
        let dir = bin.parent().unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let o = run_bin(&bin, &home, &["uninstall", "--yes"]);
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(o.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&o.stderr).contains("sudo headroom uninstall"));
        assert!(bin.exists());
    }

    let o = run_bin(&bin, &home, &["uninstall", "--yes"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!bin.exists());
    assert!(
        home.join("headroom.db").exists(),
        "store kept without --purge"
    );
}

/// A /var/log filesystem filled by a log that logrotate "covers": the
/// Debian rsyslog rule (weekly, no maxsize) with rotation stalled.
#[test]
fn golden_full_varlog_despite_logrotate_rule() {
    let home = TempDir::new("varlog-home");
    let fx = TempDir::new("varlog-fixture");
    copy_tree(Path::new(FIXTURE), &fx.0);
    let gib: u64 = 1 << 30;
    for snap in ["t0", "t1"] {
        let t = fx.0.join(snap);
        let w = |rel: &str, body: &str| {
            let p = t.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        w(
            "proc/self/mountinfo",
            "22 1 252:1 / / rw,relatime - ext4 /dev/mapper/vg-root rw\n\
             23 22 252:2 / /var/log rw,relatime - ext4 /dev/mapper/vg-varlog rw\n",
        );
        w(
            ".headroom-fixture/statvfs.json",
            r#"{"/": {"blocks": 1000000, "bfree": 900000, "bavail": 900000, "frsize": 4096, "files": 100000, "ffree": 90000},
                "/var/log": {"blocks": 5242880, "bfree": 5, "bavail": 5, "frsize": 4096, "files": 2000, "ffree": 233}}"#,
        );
        w(
            ".headroom-fixture/stat.json",
            &format!(
                r#"{{"/var/log/syslog": {{"size": {}, "ino": 21}}, "/var/log/daemon.log": {{"size": {}, "ino": 22}},
                    "/var/log/lastlog": {{"size": 292000, "ino": 23}}}}"#,
                10 * gib - 100,
                10 * gib - 200
            ),
        );
        w("var/log/syslog", "x");
        w("var/log/daemon.log", "x");
        w("var/log/lastlog", "x");
        w(
            "etc/logrotate.conf",
            "weekly\nrotate 4\ninclude /etc/logrotate.d\n",
        );
        w(
            "etc/logrotate.d/rsyslog",
            "/var/log/syslog\n/var/log/daemon.log\n{\n\trotate 4\n\tmissingok\n\tpostrotate\n\t\t/usr/lib/rsyslog/rsyslog-rotate\n\tendscript\n}\n",
        );
        w(
            "etc/systemd/system/timers.target.wants/logrotate.timer",
            "[Timer]\nOnCalendar=daily\n",
        );
        w(
            "var/lib/logrotate/status",
            "logrotate state -- version 2\n\"/var/log/syslog\" 2026-11-1-0:0:0\n\"/var/log/daemon.log\" 2026-12-20-0:0:0\n",
        );
    }
    let r = json_of(&headroom(
        &home.0,
        &[
            "--sysroot",
            fx.0.to_str().unwrap(),
            "inspect",
            "--no-save",
            "--json",
        ],
    ));
    let io4: Vec<&Value> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "IO-004" && f["scope"]["path"] == "/var/log")
        .collect();
    assert_eq!(io4.len(), 1, "{io4:#?}");
    assert_eq!(io4[0]["outcome"], "confirmed_issue");
    let ev = io4[0]["evidence"].to_string();
    assert!(
        ev.contains("largest log: /var/log/syslog") && ev.contains("rotated (see LOG-005)"),
        "{ev}"
    );
    // One finding for the shared rsyslog rule names both logs; the plan
    // therefore has one step for them.
    let lag: Vec<&Value> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "LOG-005")
        .collect();
    assert_eq!(lag.len(), 1, "{lag:#?}");
    assert_eq!(lag[0]["outcome"], "confirmed_issue");
    let title = lag[0]["title"].as_str().unwrap();
    assert!(
        title.starts_with(
            "/var/log/syslog, /var/log/daemon.log: logrotate covers them, but syslog holds"
        ),
        "{title}"
    );
    let ev = lag[0]["evidence"].to_string();
    assert!(
        ev.contains("last rotated") && ev.contains("weekly"),
        "stalled rotation noted: {ev}"
    );
    assert!(
        ev.contains("since then ~") && ev.contains("/day"),
        "average growth since rotation: {ev}"
    );
    let notes = r["findings"].to_string();
    assert!(
        !notes.contains("/var/log/lastlog"),
        "lastlog is a database, not a log"
    );
    assert!(
        has(&r, "IO-005", "healthy", "already full, see IO-004"),
        "{:?}",
        outcomes(&r, "IO-005")
    );

    // The plan: one step for the shared rule, IO-004 has its own step with
    // the LVM hint, and nothing is left "without an automatic plan".
    let fxs = fx.0.to_str().unwrap();
    assert!(
        headroom(&home.0, &["--sysroot", fxs, "inspect"])
            .status
            .success()
    );
    let plan = String::from_utf8(headroom(&home.0, &["plan", "latest"]).stdout).unwrap();
    assert_eq!(plan.matches("[LOG-005]").count(), 1, "{plan}");
    assert!(plan.contains("Free space on /var/log [IO-004]"), "{plan}");
    assert!(plan.contains("lvextend -r"), "{plan}");
    let unplanned = plan.split("without an automatic plan").nth(1).unwrap_or("");
    assert!(!unplanned.contains("IO-004"), "{plan}");
}

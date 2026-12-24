//! Built-in diagnostic rules, grouped by domain. See `docs/writing-rules.md`.

pub mod container;
pub mod cpu;
pub mod fd;
pub mod io;
pub mod log;
pub mod mem;
pub mod net;
pub mod nic;
pub mod virt;

#[cfg(test)]
pub(crate) mod testkit;

use crate::collectors::netlink_diag::Listener;
use crate::collectors::processes::ProcessInfo;
use crate::engine::registry::Context;
use crate::model::{Finding, Outcome, Scope};
use crate::sysroot::ReadError;

/// Scope for a process, carrying its unit when known.
pub fn process_scope(p: &ProcessInfo) -> Scope {
    Scope::Process {
        pid: p.pid,
        comm: p.comm.clone(),
        unit: p.unit.clone(),
    }
}

/// Human label for the owners of a listener (`uvicorn pid 812`), if known.
pub fn owner_label(ctx: &Context, l: &Listener) -> Option<String> {
    let owners = ctx.inventory.listener_owners(l.inode);
    let first = owners.first()?;
    let extra = owners.len().saturating_sub(1);
    Some(if extra > 0 {
        format!("{} pid {} +{extra}", first.comm, first.pid)
    } else {
        format!("{} pid {}", first.comm, first.pid)
    })
}

pub fn listener_scope(ctx: &Context, l: &Listener) -> Scope {
    Scope::Listener {
        proto: l.proto().into(),
        addr: l.addr.clone(),
        port: l.port,
        owner: owner_label(ctx, l),
    }
}

/// Whether a process is within `--service`/`--port`: its unit matches, or
/// (with `--port` only) it owns a listener on that port. Owners are read
/// from the socket-inode map, so this needs no extra I/O.
pub fn process_in_focus(ctx: &Context, p: &ProcessInfo) -> bool {
    let f = ctx.focus;
    match (&f.service, f.port) {
        (None, None) => true,
        (Some(_), _) => in_focus(ctx, p.unit.as_deref(), None),
        (None, Some(port)) => owns_port(ctx, p.pid, port),
    }
}

fn owns_port(ctx: &Context, pid: u32, port: u16) -> bool {
    let (Ok(listeners), Some(t)) = (&ctx.inventory.listeners, ctx.inventory.process_table()) else {
        return false;
    };
    listeners.iter().filter(|l| l.port == port).any(|l| {
        t.inode_owners
            .get(&l.inode)
            .is_some_and(|o| o.contains(&pid))
    })
}

/// Whether a unit-scoped subject (cgroup, unit, workload) is in focus. With
/// `--port` only, the unit is in focus when a process of that unit owns
/// the port.
pub fn unit_in_focus(ctx: &Context, unit: Option<&str>) -> bool {
    let f = ctx.focus;
    match (&f.service, f.port) {
        (None, None) => true,
        (Some(_), _) => in_focus(ctx, unit, None),
        (None, Some(port)) => {
            let (Some(u), Some(t)) = (unit, ctx.inventory.process_table()) else {
                return false;
            };
            t.processes
                .iter()
                .any(|p| p.unit.as_deref() == Some(u) && owns_port(ctx, p.pid, port))
        }
    }
}

pub fn in_focus(ctx: &Context, unit: Option<&str>, port: Option<u16>) -> bool {
    let f = ctx.focus;
    let unit_ok = match (&f.service, unit) {
        (None, _) => true,
        (Some(want), Some(u)) => unit_matches(want, u),
        (Some(_), None) => false,
    };
    let port_ok = match (f.port, port) {
        (None, _) => true,
        (Some(want), Some(p)) => want == p,
        (Some(_), None) => f.service.is_some() && unit_ok,
    };
    unit_ok && port_ok
}

/// `api` matches `api.service`.
pub fn unit_matches(want: &str, unit: &str) -> bool {
    unit == want || unit.strip_suffix(".service") == Some(want)
}

/// Turns a read failure into the appropriate blind-spot finding.
pub fn unreadable(rule: &str, scope: Scope, what: &str, err: &ReadError) -> Finding {
    match err {
        ReadError::PermissionDenied => Finding::new(
            rule,
            Outcome::PermissionDenied,
            scope,
            format!("{what}: permission denied"),
        )
        .unlock("re-run with sudo"),
        ReadError::NotFound => Finding::new(
            rule,
            Outcome::NotApplicable,
            scope,
            format!("{what}: not present on this kernel"),
        ),
        other => Finding::new(
            rule,
            Outcome::InsufficientData,
            scope,
            format!("{what}: could not be read ({other})"),
        ),
    }
}

/// Standard "needs a window" finding.
pub fn needs_window(rule: &str, scope: Scope, what: &str) -> Finding {
    Finding::new(
        rule,
        Outcome::InsufficientData,
        scope,
        format!("{what}: needs an observation window"),
    )
    .unlock("run `headroom inspect` without --instant, or `headroom watch` under real traffic")
}

pub fn pct(num: f64, den: f64) -> f64 {
    if den <= 0.0 { 0.0 } else { num * 100.0 / den }
}

/// Unit names that are safe to embed in file paths and shell commands of a
/// generated plan: systemd's unit-name alphabet minus `\`, with a suffix,
/// no leading dot and no `..`. Names from the host (cgroup paths) that fail
/// this are reported but never rendered into commands.
pub fn safe_unit_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !name.contains("..")
        && name.contains('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_' | b'.' | b'@'))
}

/// Units that may receive a generated `[Service]` drop-in and restart:
/// regular services with a safe name. Scopes and slices cannot.
pub fn overridable_unit(name: &str) -> bool {
    safe_unit_name(name) && name.ends_with(".service")
}

#[cfg(test)]
mod name_tests {
    use super::safe_unit_name;

    #[test]
    fn unit_names() {
        for ok in ["api.service", "getty@tty1.service", "a-b_c:d.slice"] {
            assert!(safe_unit_name(ok), "{ok}");
        }
        for bad in [
            "",
            "noext",
            ".hidden.service",
            "../x.service",
            "a b.service",
            "x;rm.service",
            "a\\x2db.service",
            "a/b.service",
            "x$(id).service",
        ] {
            assert!(!safe_unit_name(bad), "{bad}");
        }
        assert!(!safe_unit_name(&format!("{}.service", "a".repeat(250))));
        assert!(super::overridable_unit("nginx.service"));
        for no in [
            "session-672.scope",
            "docker-abc.scope",
            "user.slice",
            "x;y.service",
        ] {
            assert!(!super::overridable_unit(no), "{no}");
        }
    }
}

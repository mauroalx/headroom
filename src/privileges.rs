//! Effective privilege detection from `/proc/self/status`.

use crate::model::{PrivilegeState, RELEVANT_CAPS};
use crate::sysroot::Sysroot;
use crate::util::status_field;

/// Reads real/effective UID and the effective capability mask. Missing or
/// malformed fields stay `None`; callers must not assume root on failure.
pub fn inspect(root: &Sysroot) -> PrivilegeState {
    let Ok(status) = root.read("/proc/self/status") else {
        return PrivilegeState::default();
    };
    let mut state = PrivilegeState::default();
    if let Some(uids) = status_field(&status, "Uid") {
        let mut it = uids.split_whitespace().map(|t| t.parse::<u32>().ok());
        state.uid = it.next().flatten();
        state.euid = it.next().flatten();
    }
    state.cap_eff = status_field(&status, "CapEff").and_then(|h| u64::from_str_radix(h, 16).ok());
    state.relevant_caps = RELEVANT_CAPS
        .iter()
        .filter(|(bit, _)| state.has_cap(*bit))
        .map(|(_, name)| name.to_string())
        .collect();
    state
}

/// Hint for a denial that persists although the process already holds the
/// privileges that normally grant access.
pub const BLOCKED_BY_POLICY: &str = "access was denied although headroom already has the needed privileges: \
     a security policy is blocking it (AppArmor/SELinux, /proc mounted with hidepid, \
     kernel.yama.ptrace_scope=3, or a container/user-namespace boundary)";

/// Human hint for unlocking checks that need to read other processes' file
/// descriptor tables.
pub const UNLOCK_FOREIGN_FDS: &str =
    "re-run with sudo, or grant CAP_SYS_PTRACE (fd tables are gated by ptrace read access)";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FixtureDir;

    fn priv_of(status: &str) -> PrivilegeState {
        let fx = FixtureDir::new("priv");
        fx.write("proc/self/status", status);
        inspect(&fx.root())
    }

    #[test]
    fn root_with_full_caps() {
        let p = priv_of("Name:\tx\nUid:\t0\t0\t0\t0\nCapEff:\t000001ffffffffff\n");
        assert!(p.is_root());
        assert!(p.can_inspect_foreign_fds());
        assert_eq!(p.relevant_caps.len(), 5);
    }

    #[test]
    fn unprivileged_user_and_malformed_mask() {
        let p = priv_of("Uid:\t1000\t1000\t1000\t1000\nCapEff:\tzz\n");
        assert!(!p.is_root());
        assert_eq!(p.cap_eff, None);
        assert!(!p.can_inspect_foreign_fds());
    }

    #[test]
    fn single_capability_bit() {
        // CAP_SYS_PTRACE only (bit 19).
        let p = priv_of("Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000080000\n");
        assert!(p.can_inspect_foreign_fds());
        assert_eq!(p.relevant_caps, vec!["CAP_SYS_PTRACE".to_string()]);
    }

    #[test]
    fn unreadable_status_yields_unknown_not_root() {
        let fx = FixtureDir::new("priv-missing");
        let p = inspect(&fx.root());
        assert!(!p.is_root());
        assert_eq!(p.euid, None);
    }
}

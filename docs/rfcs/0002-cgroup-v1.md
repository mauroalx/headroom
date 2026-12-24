# RFC 0002: Analyse cgroup v1 and hybrid hosts

- **Status:** Implemented
- **Author:** mauroalx
- **Created:** 2026-12-24
- **Discussion:** recorded after the fact. This decision predates the RFC
  process and is documented here so the history is complete.

## Summary

CPU quota throttling (CPU-001), OOM kills and limit hits (MEM-002), and the
co-located memory budget (MEM-003) are evaluated on hosts that use cgroup
v1. This covers legacy hosts and systemd's hybrid mode. Before, these hosts
were only detected and reported as a coverage gap.

## Motivation

Many production fleets still run distributions that use cgroup v1 by
default: RHEL/CentOS 7, Ubuntu 18.04 and 20.04, Debian 10. On those hosts,
the problems these rules exist to catch went unreported: a service
throttled by `CPUQuota=`, or a container killed at its memory limit.

## Proposal

- **Layout detection.** headroom uses the unified hierarchy when
  `/sys/fs/cgroup/cgroup.controllers` exists. Otherwise it finds the v1
  `cpu`, `cpuacct`, `memory` and `pids` hierarchies in
  `/proc/self/mountinfo`. A mounted `cgroup2` alongside them means hybrid
  mode. Host discovery uses the same detection, so the reported cgroup
  mode always matches what was analysed.
- **Discovery.** Each hierarchy is walked once, and co-mounted controllers
  (`cpu,cpuacct`) are walked together. All hierarchies share a single node
  budget, and running out of it is reported as a coverage gap. A group that
  appears in several hierarchies is merged into one entry. The same groups
  are tracked as on v2: groups with limits, and services and scopes that
  have member processes.
- **Normalisation.** v1 values are converted to the v2 model, so rules
  stay version-agnostic:

  | v2 | v1 source |
  |----|-----------|
  | CPU quota (`cpu.max`) | `cpu.cfs_quota_us` (`-1` = unlimited), `cpu.cfs_period_us` |
  | `cpu.stat` `nr_periods`, `nr_throttled` | `cpu.stat`, same names |
  | `cpu.stat` `throttled_usec` | `cpu.stat` `throttled_time`, ns → µs |
  | `cpu.stat` `usage_usec` | `cpuacct.usage`, ns → µs |
  | `memory.max` | `memory.limit_in_bytes`; ≥ 2^62 = unlimited |
  | `memory.current` | `memory.usage_in_bytes` |
  | `memory.events` `max` | `memory.failcnt` |
  | `memory.events` `oom_kill` | `memory.oom_control` `oom_kill` (Linux 4.13+) |
  | `pids.max`, `pids.current` | same files |

- **Findings name v1 files.** For v1 groups, findings and verify commands
  cite the v1 file names and the v1 hierarchy paths. They never show a v2
  path that does not exist on the host.

## Safety and privileges

The new reads are `/proc/self/mountinfo` and files under the v1
hierarchies. Both are world-readable on standard systems. Nothing new is
written.

## Compatibility

v2 hosts behave as before. Some signals have no v1 equivalent, and no value
is invented for them:
- `memory.high`;
- per-cgroup PSI;
- OOM kill counts on kernels before 4.13.

## Alternatives considered

- **Keep reporting v1 as unsupported.** This is honest but leaves a large
  part of the installed base without the CPU and memory rules.
- **Separate v1 rules.** This would duplicate thresholds and wording, and
  the two copies could drift apart.

## Testing

- Unit tests cover:
  - layout detection: unified, hybrid, pure v1, only unrelated
    controllers, missing mountinfo, denied mountinfo;
  - v1 parsing boundaries: `-1`, `0`, the unlimited value for 4 KiB and
    64 KiB pages, 2^62 ± 1;
  - normalisation and unit conversion;
  - missing and unreadable files;
  - the shared node budget at exactly enough nodes and one node short.
- Rule tests check that v1 groups produce v1 file names and paths.
- An end-to-end test runs the gateway scenario on a v1 layout. It fails if
  v1 discovery or v1 sampling is disabled.

## Unresolved questions

Validation on a real cgroup v1 host is still pending. Everything above has
only been exercised on fixtures.

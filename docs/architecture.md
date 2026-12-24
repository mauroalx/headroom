# Architecture

headroom is a single Rust binary with no runtime dependencies. This document
explains how data flows through it and which invariants each layer owns.

```text
             ┌───────────── Sysroot ("/" or a fixture tree) ─────────────┐
             │  /proc  /sys  /etc  +  NETLINK_SOCK_DIAG (host only)      │
             └─────────────┬─────────────────────────────┬───────────────┘
                           │                             │
                 discovery + inventory               samples (t0, t1, …)
                 (static facts, once)              (flat counters/gauges)
                           │                             │
                           │                    engine::analysis
                           │               deltas · rates · peaks · p95
                           │          (resets, reboots, PID reuse handled)
                           ▼                             ▼
                  ┌──────────────── rules::* (stateless) ────────────────┐
                  │  Context = host + privileges + inventory +           │
                  │            observation + workloads + focus           │
                  └───────────────────────────┬──────────────────────────┘
                                              ▼
                                Review (findings, coverage gaps,
                                 window summary, self-overhead)
                                              │
              ┌──────────────┬────────────────┼──────────────┬──────────────┐
           render         --json           store         planner          diff
          (badges)                     (0600 JSON)    (blueprint)     (before/after)
```

## Source layout

| Path | Responsibility |
|---|---|
| `src/sysroot.rs` | Every file read goes through `Sysroot`: the host root, or a fixture tree with `.headroom-fixture/meta.json` (clock, PID), optional `denied` list (simulated `EACCES`) and JSON stand-ins for non-file sources (sockets, statvfs, container API). Reads are size-bounded and classify errors (`NotFound`, `PermissionDenied`, `Unsupported`, `TooLarge`, `Io`). |
| `src/privileges.rs` | EUID and effective capabilities from `/proc/self/status`. |
| `src/discovery.rs` | Host context: OS, kernel, CPU/NUMA topology, virtualization (DMI, CPUID flags, container markers), cgroup mode, systemd presence. |
| `src/collectors/` | Zero-fork readers. `mod.rs` builds the one-time `Inventory` and the per-sample `Sample`. `netlink_diag.rs` speaks `INET_DIAG` directly for per-socket accept-queue length and backlog. `processes.rs` scans `/proc/<pid>` within an aggregate FD budget and records denials explicitly. `systemd.rs` resolves unit files and drop-in chains. `containers.rs` is a minimal read-only HTTP/1.1 client over the Docker/Podman Unix socket. `logs.rs` finds log files (container logs, files under `/var/log`, logs held open by processes), the rotation mechanisms that cover them (logrotate and whether it is scheduled, cron and timer jobs, engine limits, PM2's `pm2-logrotate`, recent rotated copies) and journald settings, within fixed budgets; their sizes and each filesystem's free space are sampled. `cgroups.rs` reads the unified (v2) hierarchy, or the v1 `cpu`, `cpuacct`, `memory` and `pids` hierarchies found through `/proc/self/mountinfo` (legacy and hybrid hosts), and normalises v1 values to the v2 vocabulary so rules see one model; a shared node budget bounds discovery across all hierarchies. |
| `src/engine/analysis.rs` | Streaming aggregator: per-key first/last/min/max, deltas, rates and a bounded reservoir for percentiles. A counter decrease is a reset; a `boot_id` change invalidates the interval. |
| `src/engine/registry.rs` | The `Rule` trait, `RuleMeta`, the rule list and central post-processing (rule-ID stamping, privilege-aware unlock hints). |
| `src/rules/` | One file per domain; each exports `RULES`. `testkit.rs` builds contexts in memory for unit tests. |
| `src/plugins/workloads.rs` | Classifies processes (Redis, PostgreSQL, MySQL, MongoDB, nginx, HAProxy, Python ASGI/WSGI, JVM, Node, ...) for workload-aware rules. |
| `src/engine/campaign.rs` | Runs `inspect` and `watch`: sampling loop, interruptible sleeps, self-overhead meter, review assembly and coverage gaps. |
| `src/engine/planner.rs` | Merges remediations across findings into one blueprint (consolidated sysctl drop-in, systemd overrides, modprobe options, logrotate and journald drop-ins marked as risky, application/external steps), with conflicts reported rather than silently resolved. |
| `src/engine/diff.rs` | Matches findings across reviews by rule and stable subject identity (unit, port, path; never PID). |
| `src/store.rs` | Local SQLite database (WAL, bundled, statically linked): reviews, campaign state and raw campaign samples. Strict ID validation, unique IDs claimed by primary key, bounded reads, schema-version check, sample storage budget charged before each write. |
| `src/redact.rs` | Walks the serialized review and scrubs hostnames, public IPs and secret-looking values. |
| `src/cli/` | Argument parsing, rendering, watch campaign management. |

## Invariants

- **Read-only.** No code path writes outside the review store or a
  user-supplied `--output-dir`. Plans are text.
- **No external programs.** Nothing executes another binary outside tests;
  `watch --detach` only `fork()`s headroom itself.
- **Absence is never zero.** A metric that could not be read is recorded in
  `Sample::unavailable` with its reason; rules turn that into
  `PermissionDenied`, `InsufficientData` or `NotApplicable`, never `Healthy`.
- **Bounded work.** File reads have a byte budget, directory listings an entry
  budget, the process scan an aggregate FD budget, netlink dumps a socket
  budget, stored campaign samples a storage budget, percentile reservoirs a
  fixed size. Hitting a budget is reported as a coverage gap.
- **Rules are pure.** They receive a `Context` and return findings; no I/O.
  Identical input yields identical output.
- **Host data is untrusted.** Process, unit, container and mount names are
  stripped of control characters before printing and shell-quoted before being
  placed in any copy-paste command; unit names must pass a strict allow-list
  before a drop-in path is generated.

## Outcomes

Every evaluated subject gets exactly one of: `ConfirmedIssue`,
`ProbableIssue`, `StructuralRisk`, `PermissionDenied`, `InsufficientData`,
`Healthy`, `NotApplicable`. The renderer maps them to `[FAIL]`,
`[PROBABLE]`, `[RISK]`, `[PERM]`, `[LIMITED]`, `[OK]` and (hidden by default)
not-applicable lines.

## Observation windows

`inspect` takes two samples 3 s apart by default (`--window`), enough to turn
monotonically increasing kernel counters (listen overflows, throttled
periods, softnet drops, swap I/O) into rates. `--instant` takes one sample:
rules that need a window report `InsufficientData` instead of guessing.
`watch` samples at an interval for hours or days and stores raw samples in
the local database (up to `--max-storage`); a campaign whose process dies
can be concluded from those samples with `watch stop`.

## Testing

- Unit tests per collector (parsers, malformed input, boundaries) and per rule
  (via `rules::testkit::Kit`: every outcome, threshold ±1).
- Golden fixtures under `tests/fixtures/` are generated by scripts in the same
  directory and must be reproducible (CI regenerates and diffs them).
- `tests/integration.rs` runs the real binary against fixtures (including
  the same scenario on a cgroup v1 layout) and against the live kernel: an
  unprivileged loopback listener with a known backlog and a lowered
  `RLIMIT_NOFILE`, and a detached `watch` campaign killed with `SIGKILL`
  and then recovered.

## Not implemented yet

- External collectors over a JSON `stdin`/`stdout` protocol (extension in
  any language). The flat metric model was designed for it, but no protocol
  or loader exists yet.

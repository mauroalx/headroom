# Extending headroom: new workloads and new checks

There are two kinds of contribution:

- **Improving what exists.** Fixing a wrong finding, tuning a threshold
  with evidence, or adding a rule to an existing domain that uses data
  headroom already collects. This goes straight to a pull request; see
  [CONTRIBUTING.md](../CONTRIBUTING.md) and
  [writing-rules.md](writing-rules.md).
- **Adding something new.** Support for a new workload (Apache, MySQL
  tuning, Kafka, ...), a new rule domain, or a new source of host data.
  This starts with an [RFC](rfcs/README.md). This guide covers it.

Everything a contributor adds is compiled into the one binary. There is
no runtime plugin loading. Adding support means adding Rust code in the
places described below.

## 1. Write the RFC first

Open a pull request that adds `docs/rfcs/NNNN-title.md` from
[the template](rfcs/TEMPLATE.md). For a new workload, the RFC must
answer:

- **Failure modes.** What goes wrong with this workload in production, in
  terms users recognise: dropped connections, worker exhaustion, OOM
  kills, a full disk.
- **Signals.** Which kernel values or files show each failure, and how
  they tell a real problem from a healthy host. Name the files exactly.
- **Detection.** How headroom recognises the workload: executable name,
  command line, unit name. Say how a false match is avoided.
- **New data.** Anything headroom would read that it does not read today,
  such as the workload's own configuration file. Say how large it can be,
  whether it needs root, and whether it may contain secrets. Configuration
  that may contain secrets is read for the specific settings needed and
  never stored whole.
- **Thresholds and sources.** For every threshold, the documentation or
  measurement behind it.
- **Outcomes.** What each of the seven outcomes means for each check,
  including what happens without root and without a window.

The RFC is reviewed and accepted before code is written. The
[log growth RFC](rfcs/0003-log-growth.md) is a complete example,
including an amendment made during implementation.

## 2. Teach headroom to recognise the workload

Workloads are recognised in
[`src/plugins/workloads.rs`](../src/plugins/workloads.rs):

1. Add a variant to `WorkloadKind` and its display name in `name()`.
2. Add the match in `classify()`. Matching is done on the executable
   name first, then on the command line. Keep it specific: `apache2` and
   `httpd` are safe; a bare `server` is not.
3. If the workload has a property rules need to know, add a method next
   to `fork_snapshots()` and `map_heavy()` rather than matching on the
   kind inside each rule.
4. Add the classification to the tests in that file, including a process
   that must **not** match.

Detection is heuristic. Every `Workload` records `matched_on` so findings
can say why a process was classified.

## 3. Collect any new data

If the RFC adds a data source, it goes in a collector under
`src/collectors/` and into the `Inventory` (read once) or the `Sample`
(read every interval).

- Read only through `Sysroot`, never `std::fs` directly. This keeps
  fixtures working and makes permission denials visible.
- Bound everything: file size (`read_limited`), directory entries,
  number of files, total work. Running out of budget is reported as a
  coverage gap, never silently ignored.
- Distinguish "not present" (`NotFound`), "not allowed"
  (`PermissionDenied`) and "broken" (`Io`). Rules turn these into
  not-applicable, `[PERM]` and `[LIMITED]`.
- Never start other programs, never write, never open network
  connections beyond the local container engine socket.
- Sample keys are flat strings (`area.subject.metric`). Counters must only
  go up; anything else is a gauge.

## 4. Write the rules

Rules for a workload usually belong in the domain of the resource they
protect, such as `NET` for a backlog or `MEM` for a heap. Only a set of
checks that fits no existing domain justifies a new domain, and that
decision belongs in the RFC. Follow
[writing-rules.md](writing-rules.md):

- Use `ctx.workloads` to find the processes and their units.
- Respect `--service` and `--port` with the focus helpers.
- Without a window, rate-based checks return `needs_window`.
- Every finding carries its evidence and where each value was read.
- Remediation uses the planner's actions. An application setting is an
  `AppSetting` with concrete values. Anything that can lose data is
  marked as a risk in the text.

## 5. Prove it

- **Unit tests** for each rule through `rules::testkit::Kit`, at the
  boundaries: zero, one, the threshold, the threshold ± 1, and no data.
- **A fixture scenario** in `tests/integration.rs` that runs the real
  binary against a fixture tree containing the workload. A generator
  script is preferred when the scenario is large.
- **A mutation check.** Disable the new logic and confirm the tests fail
  for the right reason.
- **A real host.** Run `headroom inspect` on a host running the
  workload, with and without `sudo`. Include the redacted output in the
  pull request.

## 6. Document it

Update, in the same pull request:

- the rule table in the README and the catalogue in the
  [user guide](user-guide.md);
- the RFC's status (`Implemented`), noting any change made while
  implementing as an amendment.

`headroom rules explain <ID>` reads the rule's metadata, so its
description, criteria, sources and references are part of the
documentation too.

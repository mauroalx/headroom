# RFCs

An RFC is a written proposal for a change that is hard to undo or that
users will notice. It is discussed and approved **before** the change is
implemented. Once merged, the RFC is also the permanent record of the
decision and its reasons. headroom has no separate ADR series.

## When an RFC is required

- a new command, subcommand or flag, or a change to an existing one;
- a change to anything headroom persists or prints for machines: the
  review JSON schema, the local database layout, `--json` output, exit
  codes;
- a new rule domain, or a change to what an outcome means;
- a new kind of data collected from the host (a new `/proc`, `/sys`,
  netlink or socket source), or anything that widens what headroom reads
  or the privileges it benefits from;
- a new dependency, or a change to how the binary is built or shipped;
- a change to the safety contract: read-only, no subprocesses, the
  plan-only remediation model, redaction.

No RFC is needed for bug fixes, a new rule inside an existing domain that
uses data headroom already collects, threshold corrections backed by
evidence, tests, documentation, and refactors that keep behaviour. Those
go through an ordinary pull request. If unsure, open an issue and ask.

## Process

1. **Optional pre-discussion.** Open an issue with the *RFC proposal*
   template to test the idea before writing it up.
2. **Write.** Copy [`TEMPLATE.md`](TEMPLATE.md) to
   `docs/rfcs/NNNN-short-title.md`, using the next free number, with status
   `Draft`.
3. **Open a pull request** containing only the RFC. Discussion happens on
   the pull request and the text is revised there.
4. **Decide.** A maintainer approves the pull request and sets the status
   to `Accepted`, or sets it to `Rejected` with the reason. The pull request
   is then merged either way, so rejected ideas stay on record. Silence is
   not approval.
5. **Implement** in separate pull requests that link the RFC. Mark the RFC
   `Implemented` in the pull request that completes it.

Accepted RFCs are not rewritten afterwards. A later change of direction is
a new RFC that marks the old one `Superseded`.

Statuses: `Draft` · `Accepted` · `Rejected` · `Implemented` · `Superseded`.

## Index

| RFC | Title | Status |
|-----|-------|--------|
| [0001](0001-sqlite-storage.md) | Store reviews and watch campaigns in SQLite | Implemented |
| [0002](0002-cgroup-v1.md) | Analyse cgroup v1 and hybrid hosts | Implemented |
| [0003](0003-log-growth.md) | Detect logs that grow without rotation | Implemented |
| [0004](0004-release-automation.md) | Automated releases with binaries, checksums and provenance | Implemented |
| [0005](0005-flush.md) | `headroom flush` to delete stored reviews and campaign data | Implemented |
| [0006](0006-uninstall.md) | `headroom uninstall` | Implemented |
| [0007](0007-update.md) | Update notice and `headroom update` | Implemented |

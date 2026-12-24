# Contributing to headroom

Thank you for helping. headroom's value is that its verdicts can be trusted,
so every contribution is held to one standard: **each claim the tool makes
must be backed by evidence from the kernel, and each rule must be backed by
tests that prove both its positive and negative cases.**

## Ground rules

- **Read-only.** headroom never modifies the host. Collectors read; rules
  evaluate; the planner prints. Patches that write to `/etc`, `/proc/sys`,
  `/sys` or restart services will not be accepted.
- **No subprocesses.** Data comes from `/proc`, `/sys`, `/etc` and netlink,
  read through `Sysroot`. No `Command::new` in collectors or rules.
- **No blind tuning.** A rule recommends a change only when it has observed a
  reason for it on this host. "The internet says set X to Y" is not a reason.
- **Honest outcomes.** Could-not-look is `PermissionDenied` or
  `InsufficientData`, never `Healthy`. Absent features are `NotApplicable`.
- **English** for code, comments, CLI output, docs and commit messages.
- **Dependencies** are added only when they clearly reduce total complexity.
  The binary must keep building statically for `x86_64-unknown-linux-musl`.

## Changes that need an RFC

Some changes need a written proposal that is discussed and approved before
any code is written:

- new commands or flags;
- changes to stored or machine-readable output;
- new kinds of host data;
- new dependencies;
- changes to the safety contract.

The full list, the process and the template are in
[`docs/rfcs/`](docs/rfcs/README.md). An accepted RFC is also the permanent
record of the decision.

Adding support for a new workload or a new kind of check is covered step
by step in [docs/extending.md](docs/extending.md).

Bug fixes, new rules in an existing domain that use data headroom already
collects, evidence-backed threshold corrections, tests, documentation and
behaviour-preserving refactors go straight to a pull request.

## Workflow

1. For anything that needs an RFC, get it accepted first. For other new
   rules or behaviour changes, open an issue describing the failure mode in
   production terms and the kernel interfaces involved.
2. Branch, implement, and run `make check` (format, clippy with `-D
   warnings`, all tests).
3. Use [Conventional Commits](https://www.conventionalcommits.org/):
   `feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `ci:`, `chore:`. Keep
   commits atomic and compilable.
4. In the pull request, include **evidence**: the `headroom inspect` output
   (use `--redact`) from a real or virtualized Linux host where the change was
   exercised, plus the kernel version and distribution.

Adding a rule: follow [`docs/writing-rules.md`](docs/writing-rules.md).

## AI-assisted contributions

AI-assisted code is permitted, **provided that** a human engineer has:

- reviewed and understood every line of the submission,
- tested it on a real or virtualized Linux environment,
- attached concrete test evidence (command output, kernel version) to the
  pull request, and
- takes full accountability for the change as its author.

Kernel heuristics are easy to state plausibly and hard to get right. Thresholds
must cite a source (kernel documentation, man page, vendor guidance) or
measured data. Unreviewed generated code, or rules built on unverified
claims about kernel behavior, will be closed.

## Reporting bugs

A wrong or missing finding is a bug. Use the *Wrong or missing finding*
form at <https://github.com/mauroalx/headroom/issues/new/choose> and
attach:

- `headroom review show <ID> --redact --json`, trimmed to the relevant part
  (read it before posting);
- `headroom --version`;
- the distribution, kernel version and environment (bare metal, VM,
  container host), and whether headroom ran as root;
- what is actually true on the host, and how you know.

## Reporting security issues

Do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).

## Releasing

Maintainers: bump `version` in `Cargo.toml` (`0.2.0`, or `0.2.0-rc.1` for a
candidate) in a pull request, merge it, then tag that commit on `main` and
push the tag. Signed tags are recommended:

```sh
git tag -s v0.2.0 -m v0.2.0
git push origin v0.2.0
```

The release workflow checks the tag against `Cargo.toml` and `main`, runs
the full CI gate, and publishes the static binary, `SHA256SUMS` and a
provenance attestation with generated release notes
([RFC 0004](docs/rfcs/0004-release-automation.md)). It also signs
`SHA256SUMS` with the Ed25519 key in the `HEADROOM_SIGNING_KEY` Actions
secret; `headroom update` refuses releases without a valid signature
([RFC 0007](docs/rfcs/0007-update.md)). A release cannot be published
without that secret.

## License

By contributing, you agree that your contributions are licensed under the
Apache License 2.0.

<!-- Keep it proportionate: small changes only need the relevant sections. -->

## What and why
<!-- The problem this solves. Link the issue, and the RFC if one was required (docs/rfcs/README.md). -->

## Evidence
<!-- For rules and collectors: `headroom inspect --redact` (or review JSON) from a real or
virtualized host where the change was exercised, with distribution and kernel version. -->

## Tests
<!-- What proves the change, including the negative and boundary cases. -->

## Checklist
- [ ] `make check` passes (fmt, clippy `-D warnings`, tests).
- [ ] Conventional Commit messages.
- [ ] RFC accepted first, if the change needs one.
- [ ] Docs updated where behaviour changed (README, user guide, `rules explain` text).
- [ ] No host writes, no subprocesses in collectors or rules.
- [ ] Nothing in the evidence identifies a real host or person (`--redact` checked by eye).

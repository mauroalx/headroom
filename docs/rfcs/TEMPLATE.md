# RFC NNNN: <title>

- **Status:** Draft
- **Author:** <name or GitHub handle>
- **Created:** YYYY-MM-DD
- **Discussion:** <pull request link>
- **Supersedes:** <RFC number, if any>

## Summary

One paragraph: what changes, for whom.

## Motivation

The production problem this solves. Concrete failure modes beat general
statements.

## Proposal

What headroom will do differently, precisely enough to review: commands
and flags, output, data read, files written, rules affected.

## Safety and privileges

Does this read anything new, need new privileges, write anything, or change
what `--redact` must hide? State it even when the answer is "no".

## Compatibility

Effect on stored reviews, `--json` consumers, scripts using the CLI, and
supported kernels and distributions.

## Alternatives considered

Including doing nothing. Say why each was not chosen.

## Testing

How the change is proven: fixtures, boundary cases, real-host validation.

## Unresolved questions

What still needs a decision before or during implementation.

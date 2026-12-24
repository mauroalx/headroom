# RFC 0005: `headroom flush` to delete stored reviews and campaign data

- **Status:** Implemented
- **Author:** mauroalx
- **Created:** 2026-12-24
- **Discussion:** this pull request

## Summary

A new command, `headroom flush`, deletes stored reviews and the data of
finished `watch` campaigns. It asks for confirmation first, and the
database file shrinks afterwards.

## Motivation

`watch` stores every raw sample, up to `--max-storage` (100 MB by default)
per campaign. Developers who run long or frequent campaigns accumulate
hundreds of megabytes in the store. Today the only way to reclaim it is
to delete the store directory by hand. That means knowing where it is
(`/var/lib/headroom` for root, `~/.local/state/headroom` otherwise, or
`$HEADROOM_HOME`), and it also deletes a running campaign's data.

## Proposal

```text
headroom flush [--older-than DURATION] [--all] [--yes]
```

- **What it deletes:** all stored reviews, and the state and samples of
  every campaign that is not running. With `--older-than 30d`, only
  reviews and campaigns created before that age are deleted. Durations use
  the same syntax as `--duration`.
- **What it keeps:** campaigns whose process is alive, so a flush never
  breaks a running `watch`. A campaign whose process died (`stale`) is
  deleted only after it has been concluded with `watch stop`; until then
  it is kept and listed.
- **Confirmation:** before deleting, it prints the store path and what
  will be removed: the number of reviews and campaigns, and the bytes
  freed. Then it asks `Delete? [y/N]`. Only `y` or `yes` proceeds; any
  other answer, or end of input, aborts with exit code 1.
- **Scripts:** `--yes` skips the question. Without a terminal on standard
  input and without `--yes`, flush refuses and changes nothing. It never
  deletes because a prompt could not be shown.
- **Reclaiming space:** after deleting, the database is compacted
  (`VACUUM`) so the file actually shrinks. A store that does not exist is
  not an error: flush reports "nothing to delete".
- **Scope:** only the store this invocation uses, the same one `reviews`
  shows. Reviews saved with `sudo` live in a different store and need
  `sudo headroom flush`.
- **`--all`:** also stops running campaigns, then deletes everything.
  Each campaign process is asked to stop, as `watch stop` does, and flush
  waits for it to exit before deleting anything. If a process does not
  exit in time, flush aborts and deletes nothing. `--all` cannot be
  combined with `--older-than`.
- **`watch.log`:** a campaign's `campaigns/<id>/` directory, including
  its `watch.log`, is deleted together with the campaign.
- **Not touched:** plan output directories, and the directories of
  campaigns that are kept.

## Safety and privileges

This is the first command that deletes data, so the confirmation and
the refusal without a terminal are part of the contract. It deletes only
inside the store directory and needs no privileges beyond owning it. No
host data is read.

## Compatibility

This is a new command; nothing existing changes. The store layout is
unchanged.

## Alternatives considered

- **`reviews delete <ID>` for single reviews.** This is more precise, but
  it does not solve the space problem, which comes from campaign samples.
  It can be added later.
- **Automatic retention** (for example, keep 30 days). This deletes data
  without anyone asking, which goes against headroom's habit of doing
  nothing unrequested.
- **Telling users to `rm -rf` the store.** This breaks running campaigns
  and requires knowing which of three locations is in use.

## Testing

- Store tests cover:
  - deleting everything;
  - `--older-than` at the boundary (exactly the age, one second younger);
  - running and stale campaigns kept;
  - the file shrinking after `VACUUM`;
  - an absent store.
- CLI tests cover:
  - `y`, `yes`, `n`, an empty answer and end of input;
  - refusal without a terminal and without `--yes`;
  - `--yes` with no terminal.
- A real host check after a `watch` campaign.

## Resolved questions

1. **Running campaigns.** Kept by default. `--all` stops them and deletes
   everything.
2. **`watch.log`.** Deleted together with its campaign.

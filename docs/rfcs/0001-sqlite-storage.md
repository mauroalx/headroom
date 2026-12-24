# RFC 0001: Store reviews and watch campaigns in SQLite

- **Status:** Implemented
- **Author:** mauroalx
- **Created:** 2026-12-24
- **Discussion:** recorded after the fact. This decision predates the RFC
  process and is documented here so the history is complete.

## Summary

Reviews, `watch` campaign state and raw campaign samples are stored in one
SQLite database, `headroom.db`, inside the store directory. They used to be
one JSON file per review, one JSON state file per campaign, and an
append-only JSON Lines file of samples.

## Motivation

- **Atomic ID allocation.** Review IDs must be unique even when two
  processes save at the same moment. A primary key does this directly.
  Exclusive file creation did too, but only for reviews.
- **One consistency model.** A crash between writing a sample and updating
  the campaign state could leave the two files disagreeing. Transactions
  and the WAL make every write all-or-nothing.
- **Queryable history.** Listing, resolving ID prefixes and replaying a
  campaign's samples become queries instead of directory scans, and the
  same storage can support time-range queries later.

## Proposal

- The store directory keeps its location: `$HEADROOM_HOME`, else
  `/var/lib/headroom` for root, else the XDG state directory. It is mode
  0700, and the database is created 0600. The `-wal` and `-shm` files
  inherit the database's mode.
- There are three tables:
  - `reviews`: the full review plus a small header for listing;
  - `campaigns`: state of each `watch` campaign;
  - `samples`: raw samples, keyed by campaign.

  A `user_version` records the layout, and a database with an unknown
  layout is refused.
- `--max-storage` limits the samples a campaign stores. The size of each
  sample is checked against the budget before it is written. Once the
  budget is reached, later samples are still analysed but not stored, and
  the review says so.
- Every read is size-bounded, including oversized rows, which are counted
  but never loaded. A review is rejected unless its schema version and ID
  match.
- Each operation opens and closes its own connection. No database handle
  is ever open across the `fork()` performed by `watch --detach`.
- `watch stop` on a campaign whose process died rebuilds the review from
  the stored samples. It takes the sample count and storage size from those
  samples, not from the last periodic state update.

## Safety and privileges

No new host data is read. The only files written are inside the store
directory, as before.

## Compatibility

Stores written by development builds before this change are not read. No
release had shipped, so no migration is provided. Review JSON (`--json`,
`review show`) is unchanged.

The SQLite library is compiled into the binary (rusqlite with the `bundled`
feature). The binary is still static and dependency-free on
`x86_64-unknown-linux-musl`. Building it now requires a musl C compiler
(Debian/Ubuntu `musl-tools`), and the binary grew from about 1.7 MB to
about 3 MB.

## Alternatives considered

- **Keep JSON Lines.** This is smaller and needs no C compiler, but it has
  no atomic link between samples and state, and every listing is a
  directory scan.
- **A pure-Rust embedded store** (sled, redb). This would avoid the C
  toolchain, but these stores are less mature and less widely understood
  than SQLite, and their files cannot be inspected with standard tools.

## Testing

- Unit tests cover:
  - ID allocation and collisions;
  - permissions of the database, `-wal` and `-shm` files;
  - schema and ID mismatches;
  - oversized and corrupt rows;
  - storage budget boundaries;
  - isolation between campaigns.
- An integration test starts a detached campaign, kills it with `SIGKILL`,
  and checks that `watch stop` recovers every stored sample.

## Unresolved questions

None.

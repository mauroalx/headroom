# RFC 0006: `headroom uninstall`

- **Status:** Implemented
- **Author:** mauroalx
- **Created:** 2026-12-24
- **Discussion:** this pull request

## Summary

`headroom uninstall` removes the headroom binary that is running it.
With `--purge` it also removes the data headroom stored. It asks first,
like `flush`.

## Motivation

headroom is installed by copying a binary; there is no package, so
`apt remove` cannot remove it. Users have to remember where they put the
binary and where each privilege level keeps its store. Leftover stores in
`/var/lib/headroom` or `~/.local/state/headroom` are easy to forget.

## Proposal

```text
headroom uninstall [--purge] [--yes]
```

- **Binary.** The file the running process was started from
  (`/proc/self/exe`), for example `/usr/local/bin/headroom` or
  `~/.local/bin/headroom`. Removing a binary in a system directory needs
  root; without it, the command says so and removes nothing.
- **Installed by a package.** If a package manager owns the file (dpkg
  lists it in `/var/lib/dpkg/info/*.list`), uninstall refuses and points
  to the package manager.
- **`--purge`.** Also removes the store this invocation uses, the same
  one `flush` and `reviews` use. Running campaigns are stopped first, as
  `flush --all` does; if any is still alive, nothing is removed. Only
  files headroom creates are deleted:
  - `headroom.db` and its `-wal` and `-shm` files;
  - `campaigns/<id>/watch.log` and the campaign directories;
  - the store directory itself, if it is then empty.

  Anything else in the directory is left in place and listed. A
  misconfigured `HEADROOM_HOME`, such as a home directory, therefore
  never loses unrelated files.
- **Other stores.** Without root, uninstall cannot remove root's store.
  It lists the other privilege level's store when it exists and gives
  the command that removes it.
- **Confirmation.** It prints exactly what will be removed and asks
  `Remove? [y/N]`. As with `flush`, it refuses without a terminal unless
  `--yes` is given.

## Safety and privileges

uninstall deletes only:
- the resolved executable, after checking that it is a regular file;
- with `--purge`, the files listed above.

It never removes directories recursively, and it never follows
`HEADROOM_HOME` outside the files headroom itself creates.

## Compatibility

This is a new command. Nothing existing changes.

## Alternatives considered

- **Documenting `rm` commands only.** The docs keep a manual section,
  but the command also stops campaigns and finds both stores.
- **Shipping .deb/.rpm packages.** These are the long-term answer for
  package-managed installs. They are independent of this change, and the
  package check above keeps the two from conflicting.

## Testing

- Integration tests run a copy of the binary from a temporary directory
  and check the following:
  - the copy is removed;
  - with `--purge`, the store is removed;
  - an unrelated file in the store directory survives, and so does the
    directory;
  - refusal without a terminal;
  - y/N handling.
- A unit test covers detecting dpkg ownership.
- A real-host check covers a non-root install in `~/.local/bin`.

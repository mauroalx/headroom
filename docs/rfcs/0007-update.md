# RFC 0007: Update notice and `headroom update`

- **Status:** Implemented
- **Author:** mauroalx
- **Created:** 2026-12-24
- **Discussion:** this pull request

## Summary

headroom tells interactive users when a newer release exists, and
`headroom update` installs it. Every download is verified before it
replaces the running binary.

## Motivation

headroom is installed by copying a binary, so nothing tells users that a
fix exists. Recent releases fixed findings that were wrong on real hosts;
users on old versions keep getting them. Updating by hand means repeating
the download, checksum and install steps.

## Proposal

### Update notice

After a command finishes, headroom may print one line to stderr:

```text
headroom 0.2.4 is available (you have 0.2.1). Run `headroom update`.
```

- It is shown only when stderr is a terminal. Scripts, pipes, `--json`
  and detached campaigns never trigger it and never make network
  requests.
- The latest version is checked at most once every 24 hours. The answer
  is cached in the store, and the cache records only the version number.
- One HTTPS request to `api.github.com` (`/repos/mauroalx/headroom/releases/latest`),
  with a 2-second timeout. If it fails (offline, firewalled, rate-limited),
  headroom shows nothing and retries after 24 hours.
- `HEADROOM_NO_UPDATE_CHECK=1` disables the check.
- The "Local and deterministic" principle is reworded to match: headroom
  makes no network requests while inspecting. Its only request is this
  optional version check, which sends no host data.

### `headroom update`

```text
headroom update [--to X.Y.Z] [--check] [--yes]
```

1. Fetch the release list (the same API, plus `/releases`).
2. Choose the version:
   - It is the latest by default.
   - If the running version is 2 or more releases behind, ask:
     `Install the latest (0.2.4) or another version? [latest/version]`.
     A typed version must exist as a published, non-draft release with
     the expected assets; otherwise the answer is refused and nothing is
     changed.
   - `--to X.Y.Z` picks the version directly, under the same check.
   - Installing an older version is allowed, after a warning.
   - `--check` only reports what would be installed.
3. Download `headroom-X.Y.Z-x86_64-linux-musl.tar.gz`, `SHA256SUMS`
   and `SHA256SUMS.sig` over HTTPS, with size limits.
4. **Verify before anything changes on disk.** All of these must pass:
   - The signature of `SHA256SUMS` matches a public key **built into the
     running binary** (Ed25519, see below).
   - The SHA-256 of the archive matches its line in `SHA256SUMS`.
   - The archive contains exactly the expected files, with no paths
     that leave the archive directory.
   - The archive's top directory names the expected version. The
     directory is covered by the signed checksum, so this binds the
     archive to the version without running the downloaded binary.

   If any check fails, nothing is installed and the reason is printed.
5. **Replace the binary atomically.** Write the new binary next to the
   running one, set the same mode, and `rename(2)` it over the old file.
   A crash leaves either the old binary or the new one in place, never a
   partial file. As with `uninstall`:
   - a binary in a directory the user cannot write needs `sudo`;
   - a binary owned by a package manager is refused.
6. Show the version change and ask for confirmation (`[y/N]`). `--yes`
   skips the question; without a terminal, `--yes` is required.

### Why a signature and not only SHA-256

A `SHA256SUMS` file downloaded next to the archive only proves that the
download was not corrupted. Anyone who can replace the archive can also
replace the checksum file, whether on a mirror, a copied link, or the
release itself.

The release workflow signs `SHA256SUMS` with an Ed25519 key held as a
GitHub Actions secret. The matching public key is compiled into
headroom. An updater that verifies against that key rejects a modified
archive, whatever site it came from, unless the attacker also has the
private key.

The existing provenance attestation stays as an additional check for
people who verify releases by hand.

### Release workflow changes

- Sign `SHA256SUMS` and publish `SHA256SUMS.sig`. The key is a
  repository secret, used only in the publish job.
- The tag check also fails if the signing key is missing, so no release
  can ship without a signature.

## Safety and privileges

New network traffic:
- the version check described above, which can be disabled;
- downloads, only on `headroom update`.

No host data is sent. The only identifying information GitHub receives
is the request's IP address and a `headroom/X.Y.Z` user agent.

New writes: `update` replaces its own binary, with the same permission
checks as `uninstall`.

## Compatibility

Versions up to 0.2.3 have no update command; their users install the
first version that has one by hand. Releases from then on carry
`SHA256SUMS.sig`. An updater refuses a release without one.

## Dependencies

HTTPS needs a TLS client:
- `ureq` with `rustls`, pure Rust except the crypto primitives;
- `ed25519-dalek` for signatures;
- `sha2` and `flate2`/`tar` for the archive.

These add roughly 1.5–2 MB to the binary, from about 3 MB to about 5 MB.
The binary stays static. Shelling out to `curl` was rejected: headroom
promises not to start other programs, and `curl` is not always
installed.

## Alternatives considered

- **No automatic check, only `headroom update`.** This is the smallest
  change to the no-network promise, but users still never learn about
  fixes.
- **SHA-256 only.** Simpler, with no key to manage, but it does not stop
  a replaced release asset (see above).
- **Verifying GitHub's Sigstore attestation inside the binary.** This
  needs no extra key, but it means implementing Sigstore certificate and
  transparency-log verification. Much more code, and much more to get
  wrong.

## Testing

- **Unit tests:**
  - version comparison, including pre-releases;
  - version selection rules: 0, 1 and 2 releases behind, typed versions
    that exist and that do not, downgrade;
  - archive validation: extra files, `../` paths, symlinks, oversized
    entries;
  - signature and checksum failures: a modified archive, a modified
    `SHA256SUMS`, a wrong key, a missing signature.
- **End to end against a fake release in the development repository.**
  An older build points at that repository through a test-only setting
  and updates itself. Then the same run is repeated with a tampered
  archive, and must refuse.
- **On a real host:** updating from the previous release.

## Resolved questions

1. **Automatic notice:** on by default, with the limits above.
2. **Signature:** Ed25519, as proposed. The maintainer generates the key
   pair; the private key exists only as an Actions secret.
3. **Testing against the private repository:** `GH_TOKEN`, as proposed.
   The repository override and token are honoured only in development
   (debug) builds; release binaries ignore both and never send a token.

## Implementation notes

- The option is `--to X.Y.Z`; `--version` is headroom's global version
  flag.
- Releases that GitHub marks as pre-release count as pre-releases even
  with a plain tag, so they are never "latest".
- TLS uses rustls with the ring provider and Mozilla's root store
  (webpki-roots), so the binary stays static and needs no system
  certificates. Its size grew from about 3.1 MB to about 4.7 MB.
- Until the release key exists, `RELEASE_PUBKEY` is empty and `update`
  refuses to install anything.
- End-to-end testing against fake releases in the development repository
  covered:
  - a check;
  - a tampered archive signed by another key, which was refused;
  - an unknown version and a wrong key, both refused;
  - refusal without a terminal;
  - the "two releases behind" prompt with a typed version;
  - a one-behind update;
  - the notice: shown at a terminal, cached, silent when piped, and
    disabled by the environment variable.

  The fake releases were deleted afterwards. A release build ignores the
  test repository and the token.

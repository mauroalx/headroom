# headroom user guide

This guide covers every command and option. For the list of checks, run `headroom rules list`; for the exact
criteria of one, `headroom rules explain <ID>`.

- [1. Install](#1-install)
- [2. Privileges](#2-privileges)
- [3. First inspection](#3-first-inspection)
- [4. Reading a review](#4-reading-a-review)
- [5. Focusing on one service or port](#5-focusing-on-one-service-or-port)
- [6. Long observations with `watch`](#6-long-observations-with-watch)
- [7. Stored reviews](#7-stored-reviews)
- [8. Remediation plans](#8-remediation-plans)
- [9. Before and after: `review diff`](#9-before-and-after-review-diff)
- [10. Sharing output safely: `--redact`](#10-sharing-output-safely---redact)
- [11. Automation and JSON](#11-automation-and-json)
- [12. The rule catalogue](#12-the-rule-catalogue)
- [13. Containers, VMs and cgroups](#13-containers-vms-and-cgroups)
- [14. Reference](#14-reference)
- [15. Troubleshooting](#15-troubleshooting)

## 1. Install

headroom is one static binary for x86_64 Linux. It needs no libraries and
no runtime on the target host.

### From a release

Download a release into a new temporary directory, check it, and put the
binary on your `PATH`. Each step runs only if the previous one succeeded, so
a failed download or a checksum mismatch stops before anything is installed:

```sh
V=0.3.1   # see https://github.com/mauroalx/headroom/releases
A=headroom-$V-x86_64-linux-musl
U=https://github.com/mauroalx/headroom/releases/download/v$V
T=$(mktemp -d) && [ -d "$T" ] && (
  cd "$T" \
  && curl -fLO "$U/$A.tar.gz" \
  && curl -fLO "$U/SHA256SUMS" \
  && grep "  $A.tar.gz\$" SHA256SUMS | sha256sum -c - \
  && tar -xzf "$A.tar.gz" \
  && sudo install -m755 "$A/headroom" /usr/local/bin/
)
```

Nothing is installed if the temporary directory cannot be created, a download
fails, or the archive does not match or is not listed in `SHA256SUMS`. Without root, install it for your user instead (make sure
`~/.local/bin` is on your `PATH`) by replacing the last line with:

```sh
  && install -D -m755 "$A/headroom" ~/.local/bin/headroom
```

The steps run in a subshell, so your current directory does not change. The
binary is installed, not run, from the temporary directory, so a `/tmp`
mounted with `noexec` does not matter here; do not run it in place there.

When you are done (including the optional check below), remove the
temporary directory. This removes `$T` only if it is a directory that
`mktemp -d` could have created:

```sh
case "$T" in
  "${TMPDIR:-/tmp}"/tmp.*) rm -rf -- "$T" ;;
  *) echo "not removing '$T'" ;;
esac
```

To also check that the archive was built by this repository's release
workflow from a tagged commit (needs the GitHub CLI):

```sh
gh attestation verify "$T/$A.tar.gz" --repo mauroalx/headroom
```

### From source

Build it from source with Rust 1.85 or later ([rustup](https://rustup.rs))
and a musl C compiler, which the bundled SQLite needs: `musl-tools` on
Debian and Ubuntu, `musl-gcc` on Fedora, `musl` on Arch:

```sh
rustup target add x86_64-unknown-linux-musl
make release-musl
sudo install -m755 target/x86_64-unknown-linux-musl/release/headroom /usr/local/bin/
```

`make install` builds and installs the non-static binary (linked against
the system C library) to `$(PREFIX)/bin`, `/usr/local/bin` by default. Use
it on the machine you build on; copy the static binary everywhere else.

Copy the binary to the hosts you want to inspect. Nothing else needs to be
installed there.

## 2. Privileges

headroom works without root. What it cannot read is reported, not guessed.

| Without root you lose | Why |
|---|---|
| How many descriptors other users' processes have open | `/proc/<pid>/fd` needs ptrace read access (limits stay readable) |
| Which process owns each listening socket | the socket inodes are only visible through `/proc/<pid>/fd` |
| Container settings | the Docker or Podman socket is usually root-only |
| Hypervisor identification | DMI data under `/sys/class/dmi/id` is root-only on most systems |
| Exact conntrack entry size | `/proc/slabinfo` is root-only |

Each affected line is marked `⚠ [PERM]` and says what would unlock it.
Running the same command with `sudo` normally removes every `[PERM]`.

Capabilities can replace full root. headroom reports which of these it
holds: `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_NET_ADMIN`,
`CAP_SYS_PTRACE` and `CAP_SYS_ADMIN`. `CAP_SYS_PTRACE` alone unlocks the
process checks.

If headroom runs as root and is still denied, the line says
`access was denied although headroom already has the needed privileges`.
In that case a security policy is in the way: AppArmor or SELinux, `/proc`
mounted with `hidepid`, `kernel.yama.ptrace_scope=3`, or a container or
user-namespace boundary.

Running as root is safe. headroom never writes to `/etc`, `/proc/sys` or
`/sys`, never restarts anything, and never starts other programs. The only
files it writes are its own store and, when asked, a plan directory.

## 3. First inspection

```sh
sudo headroom inspect
```

`inspect` takes two samples three seconds apart and compares them, so it
sees activity during the window, such as drops, throttling, OOM kills and
retransmits, and not only configuration. Change the window with
`--window 10s` (from 1 s to 10 min). Run it while the host carries its
normal load: an idle host shows configuration risks but no live problems.

`--instant` takes a single snapshot. It is faster, but every check that
needs a rate reports `[LIMITED]` instead of a verdict.

Each run is saved as a review (see [section 7](#7-stored-reviews)). Pass
`--no-save` for a throwaway run and `--tag LABEL` to name the run, for
example `--tag before-tuning`.

## 4. Reading a review

```text
headroom review 20261225T000000Z-9a00
gw-01 · Debian GNU/Linux 13 (trixie) · kernel 6.12.0-test · 8 CPU · 15.6 GiB · platform unknown · cgroup v2
2026-12-25T00:00:00Z · 5s observation window, 2 samples
Running as root: full inspection

Summary: 2 FAIL · 1 PROBABLE · 3 RISK · 5 LIMITED · 10 OK  (17 not applicable)

── FD
  ✗ [FAIL] uvicorn at 98% of its open-file limit  FD-001
      Once the soft limit is reached, accept() and open() fail with EMFILE.
      open descriptors: 1,000  [/proc/<pid>/fd]
      soft limit (Max open files): 1,024  [/proc/<pid>/limits]
```

The header identifies the host, the observation window and the privilege
level. Findings are grouped by domain. Each line shows a badge, a title and
the rule ID. Evidence lines show the value and, in brackets, where it was
read.

### Outcomes

| Badge | Outcome | Meaning |
|---|---|---|
| `✗ [FAIL]` | confirmed issue | Measured during the window: drops, exhaustion, throttling, OOM kills |
| `✗ [PROBABLE]` | probable issue | Several signals agree, but one of them is indirect |
| `▲ [RISK]` | structural risk | Nothing is failing now, but the configuration fails under load |
| `⚠ [PERM]` | permission denied | The data exists but could not be read with the current privileges |
| `⚠ [LIMITED]` | insufficient data | Needs a window, traffic, or data this host does not expose |
| `✓ [OK]` | healthy | Read, and within safe bounds |
| `ℹ [INFO]` | | Context, or something to check outside this host |

Not-applicable checks, for features absent on the host, are counted in the
summary and hidden from the list.

`[PERM]` and `[LIMITED]` are blind spots. They are never counted as passes.
A review with many of them has not shown that the host is fine.

### How much is shown

- Problems (`FAIL`, `PROBABLE`, `RISK`) show their explanation and the
  first few evidence lines.
- Blind spots show two evidence lines and the unlock hint.
- Healthy checks show only their title. Long runs of the same healthy check
  are collapsed into one line.
- `--verbose` (`-v`) shows everything: all evidence, all notes, and the
  not-applicable checks.

The footer lists **coverage gaps**: data sources that could not be read at
all, and why. It also shows **headroom's own overhead**: CPU time, wall
time and memory used by the run.

### Colours

Badges are always printed as text, so the output keeps its meaning in logs,
in tickets and without colour. Colour is used only on a terminal. Use
`--color always|never|auto` to override; `NO_COLOR` is honoured.

## 5. Focusing on one service or port

```sh
sudo headroom inspect --service api          # same as --service api.service
sudo headroom inspect --port 8443
```

`--service` limits the per-service checks to one systemd unit: its
processes, cgroup, listeners and limits. `--port` limits them to the
processes that own a listener on that port, whether or not they belong to a
unit. Pass both to require both. Host-wide checks, such as conntrack, PSI,
softnet and disk space, still run, because they affect every service on the
host.

Use focus when you are investigating one application and the rest of the
host is noise. The focus is stored in the review and shown in its header.

## 6. Long observations with `watch`

Problems that come and go are easy to miss in three seconds: a nightly
batch, a traffic peak, a slow leak. `watch` samples for as long as you ask
and produces one review at the end.

```sh
sudo headroom watch --duration 2h --interval 10s --tag peak
```

- `--duration`: 10 s to 30 days. The default is 1 h.
- `--interval`: time between samples, 1 s to 1 h. The default is 10 s.
- `--max-storage`: cap on the raw samples kept on disk, 1M to 10G. The
  default is 100M. When the cap is reached, sampling and analysis continue,
  but later samples are not stored, and the review says so.
- `--service`, `--port`, `--tag`: as for `inspect`.

The review reports rates, peaks and 95th percentiles over the whole
campaign. If a counter goes backwards (a reset, a driver reload) or the host
reboots (detected through the boot ID), the affected interval is skipped and
listed as a discontinuity. It is never turned into a false delta.

Ctrl-C stops a foreground campaign early and still saves the review. The
review is marked as truncated.

### In the background

```sh
sudo headroom watch --duration 24h --detach
sudo headroom watch status
sudo headroom watch stop            # the only running campaign
sudo headroom watch stop 20261224T1 # or an ID, unique prefix or suffix
```

`--detach` returns immediately and keeps sampling in the background. Its
error output goes to `campaigns/<id>/watch.log` in the store.

`watch status` lists campaigns with their status, PID, progress, sample
count and storage used:

| Status | Meaning |
|---|---|
| `running` | the campaign process is alive |
| `stale` | the process is gone (crash, kill, reboot) before it finished |
| `finished` | the review was saved; its ID is in the last column |
| `failed` | the campaign stopped with an error, shown in the last column |

`watch stop` ends a running campaign and saves its review. On a `stale`
campaign it rebuilds the review from the samples that were stored before
the process died, so a crash or reboot does not lose the observation.

### Overhead

Every review ends with headroom's own CPU time and memory, measured during
the run. A 3 s `inspect` used about 100 ms of CPU and under 10 MiB of
memory on a 20-thread laptop, and about 600 ms and 12 MiB at peak on a
64-CPU server with Docker. A `watch` costs one sampling pass per interval.
At the default 10 s interval that is well under 1% of one core. Each sample
takes up to a few hundred KiB of storage, depending on the number of
cgroups, interfaces and CPUs.

## 7. Stored reviews

Every `inspect` (unless `--no-save`) and every `watch` campaign saves a
review in a local SQLite database, `headroom.db`, inside the store
directory:

1. `$HEADROOM_HOME`, if set;
2. otherwise `/var/lib/headroom` when running as root;
3. otherwise `$XDG_STATE_HOME/headroom`, falling back to
   `~/.local/state/headroom`.

The directory is created with mode 0700 and the database with mode 0600.
Reviews saved with `sudo` therefore live in `/var/lib/headroom` and can
only be read with `sudo`.

```sh
headroom reviews                           # list, newest first
headroom review show latest                # the newest review
headroom review show 9a00 --verbose        # by unique ID prefix or suffix
```

Review IDs look like `20261225T000000Z-9a00`: the creation time in UTC and
a random suffix. Anywhere an ID is expected, you can give the full ID, a
unique prefix or suffix, or `latest`.

`reviews` shows, for each review, its time, mode, window, host, counts and
tag. The `FAIL` column counts confirmed and probable issues together, and
`PERM` counts every blind spot, `[LIMITED]` included.

A review is a snapshot of what headroom saw and concluded at that moment.
Showing it again later does not re-read the host.

### Cleaning up: `flush`

Long `watch` campaigns store every raw sample (up to `--max-storage` each),
so the store can grow to hundreds of megabytes. `flush` deletes stored
data and shrinks the database file:

```sh
headroom flush                      # all reviews and finished campaigns
headroom flush --older-than 30d     # only data older than 30 days
sudo headroom flush --all           # also stop running campaigns, then delete everything
```

It first prints the store path and what it will delete, then asks
`Delete? [y/N]`; only `y` or `yes` proceeds. Without a terminal (in a
script or a pipe) it refuses unless `--yes` is given. Running campaigns
are never touched without `--all`, and neither are stale ones until they
are concluded with `watch stop`. A campaign's `watch.log` is deleted with
it.

Each privilege level has its own store: reviews saved with `sudo` need
`sudo headroom flush`. headroom keeps no state outside the store.

### Updating

At an interactive terminal, headroom checks once a day whether a newer
release exists and, if so, prints one line after the command:

```text
headroom 0.2.4 is available (you have 0.2.1). Run `headroom update`.
```

The check never runs in scripts, pipes, with `--json`, or in detached
campaigns. It sends nothing about the host, and it stays quiet when the
host is offline. Set `HEADROOM_NO_UPDATE_CHECK=1` to turn it off.

```sh
sudo headroom update                # the latest release
sudo headroom update --check        # only say what would be installed
sudo headroom update --to 0.2.2     # a specific version, newer or older
```

When the installed version is two or more releases behind, `update` asks
whether to install the latest or another version. A version you type is
accepted only if it exists as a published release.

Before anything on disk changes, the download is verified:
- `SHA256SUMS` must carry a valid signature from headroom's release key,
  which is built into the binary;
- the archive must match its SHA-256 in that file;
- the archive must contain exactly the expected files.

A modified archive is refused wherever it came from, because whoever
modified it cannot produce the signature. The binary is then replaced
atomically: a crash leaves the old or the new one, never a partial file.
Permissions work as for `uninstall`: a root install needs `sudo`, and a
package-managed binary is refused. Releases older than the first one with
`update` support carry no signature, so install them by hand.

### Uninstalling

```sh
sudo headroom uninstall --purge     # installed in /usr/local/bin, and remove root's store
headroom uninstall --purge          # installed in ~/.local/bin
```

`uninstall` removes the binary it runs from. With `--purge` it also
removes the store of the same privilege level, after stopping running
campaigns. It deletes only files headroom created; anything else in the
store directory is listed and kept. It asks first, as `flush` does.

A binary in a system directory needs `sudo`: without it, uninstall says so
and removes nothing. A store created with `sudo` also needs `sudo` to be
removed. When the other privilege level has a store too, uninstall says
where. A binary installed by a package manager is refused; remove it with
that package manager.

Without the command, removal is: delete the binary, then
`/var/lib/headroom` (root) and `~/.local/state/headroom` (each user).

## 8. Remediation plans

```sh
sudo headroom plan latest
```

`plan` turns the problems in a review into a step-by-step blueprint. It
never applies anything. For each finding it explains:

- why the problem matters;
- the side effects and risks of changing it, including which restarts are
  needed;
- what to change, with concrete values derived from what was observed;
- how to check that the change took effect.

Then it merges the steps into files you can review and install: one
sysctl drop-in (`/etc/sysctl.d/95-headroom.conf`), one systemd override per
service (`/etc/systemd/system/<unit>.d/headroom.conf`), one modprobe
file per module, and, for logs, a logrotate drop-in
(`/etc/logrotate.d/headroom`) and a journald drop-in
(`/etc/systemd/journald.conf.d/headroom.conf`). Log steps are marked
`[RISK]`: rotation and lower journal limits delete old data. Each has its install command and its revert command,
including the previous runtime values. When two findings want different
values for the same setting, the plan uses the larger one and says so.

Some problems have no safe automatic change: an application-level setting,
a slow `accept()` loop, a hypervisor limit. These are listed at the end as
"Findings without an automatic plan", with what to look at.

Values are starting points for this host, not universal optima. Review each
one, especially on critical systems.

### Writing the plan to files

```sh
sudo headroom plan latest --output-dir ./plan
```

This writes the same plan to a directory that must not exist yet, or must
be empty:

```text
plan/
├── PLAN.txt                                   the full plan as text
├── verify.sh                                  read-only checks of every planned value
└── rootfs/etc/
    ├── sysctl.d/95-headroom.conf
    ├── systemd/system/gateway.service.d/headroom.conf
    ├── modprobe.d/headroom-nf_conntrack.conf
    ├── logrotate.d/headroom                   only when logs need rotation
    └── systemd/journald.conf.d/headroom.conf  only when journal limits change
```

`rootfs/` mirrors the paths where the files belong. headroom never writes
outside the directory you name. Copy the files yourself after review, then
run `sh plan/verify.sh`. It prints `OK` or `TODO` for every planned value
and exits non-zero while anything is still pending. It changes nothing.

Every value taken from the host, such as unit names, paths and current
settings, is shell-quoted in the plan, so the commands are safe to copy and
paste.

## 9. Before and after: `review diff`

After applying changes, inspect again under comparable load and compare:

```sh
sudo headroom inspect --tag after
sudo headroom review diff <before-id> latest
```

Each finding is classified as:

| Change | Meaning |
|---|---|
| resolved | was a problem, is now verified healthy |
| regressed | was healthy or absent, is now a problem |
| persisting | a problem in both reviews |
| unverified | was a problem; the later review could not reach a verdict (a blind spot) |
| not re-evaluated | was a problem; the later review did not run that check |
| visibility changed | a verdict became possible or impossible (privileges, window) |
| unchanged | healthy or not applicable in both (shown with `--verbose`) |

An `unverified` finding is not fixed: the later review could not
see it, often because it ran without `sudo` or with `--instant`.

The diff warns when the two reviews come from different hosts, when the
host rebooted in between, when the arguments look swapped, and when only
one of the reviews had an observation window.

## 10. Sharing output safely: `--redact`

```sh
sudo headroom inspect --redact
headroom review show latest --redact --json
```

`--redact` rewrites the output, not the stored review. It replaces:

- the hostname, wherever it appears, with `<host>`;
- public IP addresses with `<ip>`;
- the values of secret-looking arguments and assignments, such as
  `--password x`, `--token=x`, `DB_PASSWORD=x` and `api_key: x`, with
  `<redacted>`;
- credentials embedded in URLs (`scheme://user:pass@host`).

Loopback, private (RFC 1918), link-local and unique-local addresses are
kept, because they are usually needed to understand the finding. Read the
output before posting it anywhere public; redaction works on patterns and
cannot recognise every secret.

headroom never collects environment variables of processes or containers,
so they cannot leak through a review.

## 11. Automation and JSON

`--json` is available on `inspect`, `reviews`, `review show`,
`review diff`, `rules list` and `rules explain`.

A review has these top-level fields: `schema_version`, `id`,
`tool_version`, `created_unix_ms`, `mode`, `tag`, `focus`, `host`, `privileges`,
`window`, `findings`, `coverage_gaps`, `overhead` and `redacted`.

Each finding looks like this:

```json
{
  "rule_id": "FD-001",
  "outcome": "confirmed_issue",
  "scope": { "kind": "process", "pid": 4192, "comm": "uvicorn", "unit": "gateway.service" },
  "title": "uvicorn at 98% of its open-file limit",
  "detail": "Once the soft limit is reached, accept() and open() fail with EMFILE.",
  "evidence": [
    { "label": "open descriptors", "value": "1,000", "source": "/proc/<pid>/fd" }
  ],
  "remediation": { "summary": "…", "why": "…", "side_effects": [], "restart": "…", "actions": [], "verify": [] }
}
```

`outcome` is one of `confirmed_issue`, `probable_issue`,
`structural_risk`, `permission_denied`, `insufficient_data`, `healthy` and
`not_applicable`. `scope.kind` is `host`, `process`, `listener`, `unit`,
`cgroup`, `device`, `interface`, `mount` or `container`. Findings that are
blind spots may carry an `unlock` hint.

### Gating on results

Findings never change the exit code. A clean run exits 0 even when it
reports problems, so a failing check never looks like a crashed tool.
Gate on the JSON instead:

```sh
sudo headroom inspect --no-save --json \
  | jq -e '[.findings[] | select(.outcome == "confirmed_issue")] | length == 0'
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | the command ran |
| 1 | it failed, or a value was invalid or out of range (`--window 0s`, an unknown review or rule, an unreadable store, an I/O error) |
| 2 | the command line could not be parsed (unknown option, missing argument) |

`schema_version` changes whenever the review format changes incompatibly.
Check it in anything that parses stored reviews.

## 12. The rule catalogue

```sh
headroom rules list
headroom rules explain NET-001
```

`rules explain` prints what a rule checks and why it matters:

- its exact criteria for each outcome;
- the data sources it reads;
- the privileges it benefits from;
- whether it needs an observation window;
- references to kernel documentation and man pages.

The catalogue is built into the binary and works offline.

| Domain | What it covers |
|---|---|
| `FD` | open files: live usage against the limit, where the limit comes from (kernel, systemd default, unit, container, `limits.conf`), the system-wide handle table |
| `NET` | TCP accept-queue overflows and their cause, backlog sizing, SYN queue and cookies, conntrack capacity and hash sizing, ephemeral ports and `TIME_WAIT`, TCP memory |
| `NIC` | softnet drops and `time_squeeze`, interrupt concentration, interface drops and errors, emulated NICs in VMs |
| `CPU` | cgroup quota throttling, CPU pressure (PSI), host saturation, frequency governor |
| `MEM` | memory pressure, swap and reclaim, OOM kills and cgroup limit hits, the sum of memory limits against RAM, fork snapshots against overcommit (Redis), transparent huge pages for databases, `vm.max_map_count` |
| `IO` | I/O pressure and device saturation, scheduler against device type, `atime` on data volumes, space and inodes, time until a filesystem is full |
| `LOG` | logs that grow with nothing rotating them, logrotate that never runs, journal limits, deleted files still being written, rotation that does not keep up |
| `VIRT` | steal time, clocksource, limits only the hypervisor or provider can see |
| `CONTAINER` | engine visibility, per-container limits and OOM kills |

Some checks look at the workload itself. headroom recognises Redis,
PostgreSQL, MySQL/MariaDB, MongoDB, Elasticsearch/OpenSearch, nginx,
HAProxy, Envoy, Python ASGI/WSGI servers, the JVM and Node.js from their processes. It uses this, for example, to judge a
backlog against the framework's default, or to exempt servers that use one
process per connection from per-process descriptor limits.

### Logs that fill the disk

A large log is not a problem by itself; a log that grows while nothing
rotates it is, sooner or later. `LOG-001` measures how much each log grew
during the window and looks for anything that bounds it:

- a size limit on the container's log driver (`--log-opt max-size`);
- a logrotate rule, provided logrotate is actually scheduled;
- a cron entry or systemd timer that mentions the file or its directory;
- for PM2, the `pm2-logrotate` module;
- a rotation seen during the window, or a rotated copy from the last 7 days.

Logs found this way include container logs, PM2 logs, files under
`/var/log`, and log files that running services hold open. Logs that grow
with none of the above are grouped per filesystem and graded by the time
until that filesystem is full at the observed rate:

| Time to full | Outcome |
|---|---|
| up to 7 days, measured over at least 10 minutes | `[FAIL]` |
| up to 7 days, measured over a shorter window | `[PROBABLE]`: confirm with `watch` |
| more than 7 days | `[RISK]`, with the estimated deadline |

An unrotated log that did not grow during a short window is `[LIMITED]`:
a quiet moment proves nothing. A job that rotates logs without naming
them cannot be seen; the finding lists what was checked.

Plans for logs suggest a logrotate rule, a container log limit (applies
when the container is recreated) or `pm2-logrotate`. Every log step is
marked `[RISK]`, because rotation deletes old data: check retention needs,
and dry-run with `logrotate -d` first.

A logrotate rule is not proof that a log is under control. `LOG-005`
checks logs that logrotate covers:

- the log holds at least 10% of a filesystem that is already full;
- logrotate's state file shows no rotation for more than twice the rule's
  interval plus a day;
- the growth measured during the window, over one rotation interval,
  would not fit in the free space, and the rule has no `size`/`maxsize`.

Debian's default `rsyslog` rule, for example, rotates `syslog` weekly
without a size limit: a service that floods syslog can fill `/var/log`
between two rotations. When a filesystem is nearly full, `IO-004` also
names its largest log files.

`IO-005` reports any filesystem that fills within 24 hours. It first
checks where the space went:

- if tracked logs that rotation does not contain explain the loss, it
  gives a deadline and names those logs with their rate per minute;
- if rotation keeps up with the logs that grew, it does not report it
  (LOG-005 covers rotation that is too slow);
- if logs do not explain it, a short `inspect` window reports
  `[LIMITED]` instead of a deadline, because a backup or a dump writing
  for a few seconds is a burst, not a trend. A `watch` of 10 minutes or
  more reports the deadline whatever the cause;
- if free space came back during the window (a job that writes, then
  deletes), it is not a fill.

## 13. Containers, VMs and cgroups

**Container engines.** When the Docker or Podman socket is present
(`/var/run/docker.sock`, `/run/docker.sock`, `/run/podman/podman.sock`),
headroom asks the engine read-only (`GET` requests only) for each
container's descriptor limits, memory limit, CPU limit and last OOM kill.
Without access to the socket these checks report `[PERM]`. Running
headroom as root, or as a member of the `docker` group, gives that access.

**Inside a container.** Run headroom on the host, not in a container. A
container sees only its own processes and network namespace, so per-process
and network checks would describe the container rather than the host.

**Virtual machines.** headroom detects that it runs as a guest (through CPU
flags and, with root, DMI data). Guests have problems a physical host does
not, and headroom checks for them:

- CPU steal time;
- an unstable clocksource;
- emulated NICs where a paravirtual one would be faster.

Some limits are set outside the guest, such as CPU overcommit, memory
ballooning, and network and storage caps. headroom cannot measure those and
lists them as `[INFO]`, for you to check with the hypervisor or provider.

**cgroups.** headroom reads cgroup v2 (the unified hierarchy) and cgroup v1,
including systemd's hybrid mode. The header shows which one the host uses.
On v1, some signals have no equivalent and stay unevaluated:
- `memory.high` throttling;
- per-cgroup pressure;
- OOM kill counts on kernels older than 4.13.

## 14. Reference

### Commands

| Command | Purpose |
|---|---|
| `inspect` | Inventory plus a short observation; saves a review |
| `watch` | Long observation campaign; saves a review at the end |
| `watch status` | List campaigns and their progress |
| `watch stop [ID]` | Stop a campaign, or conclude a crashed one |
| `reviews` | List stored reviews |
| `review show ID` | Show a stored review |
| `review diff A B` | Compare two reviews |
| `plan ID` | Remediation blueprint for a review |
| `rules list` | List every check |
| `rules explain RULE` | Criteria, sources and references of one check |
| `flush` | Delete stored reviews and finished campaigns (asks first) |
| `uninstall` | Remove the binary, and with `--purge` its stored data (asks first) |
| `update` | Install a newer (or chosen) release after verifying it |

`headroom <command> --help` lists every option of a command.

### Options

| Option | Commands | Meaning |
|---|---|---|
| `--window DURATION` | inspect | Observation window, 1s to 10m (default 3s) |
| `--instant` | inspect | Single snapshot, no window |
| `--duration DURATION` | watch | Campaign length, 10s to 30d (default 1h) |
| `--interval DURATION` | watch | Time between samples, 1s to 1h (default 10s) |
| `--detach` | watch | Run in the background |
| `--max-storage SIZE` | watch | Cap on stored samples, 1M to 10G (default 100M) |
| `--service UNIT` | inspect, watch | Focus on one systemd unit |
| `--port PORT` | inspect, watch | Focus on the owners of one listening TCP port |
| `--tag LABEL` | inspect, watch | Label stored with the review (1 to 64 bytes, no control characters) |
| `--no-save` | inspect | Do not store the review |
| `--json` | inspect, reviews, review show, review diff, rules | JSON output |
| `--redact` | inspect, review show | Remove identifying and secret-looking values |
| `-v`, `--verbose` | inspect, review show, review diff | Show everything |
| `--output-dir DIR` | plan | Also write the plan as files to an empty directory |
| `--older-than DURATION` | flush | Only delete data older than this |
| `--all` | flush | Also stop running campaigns and delete everything |
| `--purge` | uninstall | Also remove the store, stopping running campaigns |
| `--to X.Y.Z` | update | Install this version instead of the latest |
| `--check` | update | Only report what would be installed |
| `-y`, `--yes` | flush, uninstall, update | Do not ask; required without a terminal |
| `--color WHEN` | all | `auto` (default), `always` or `never` |

Durations accept `ms`, `s`, `m`, `h` and `d` (`90s`, `15m`, `2h`, `7d`);
a bare number means seconds. Sizes accept `K`, `M`, `G` and `T`, optionally
followed by `B` or `iB` (`500M`, `2GiB`); all are binary multiples.

### Environment

| Variable | Effect |
|---|---|
| `HEADROOM_HOME` | Store directory, overriding the defaults |
| `XDG_STATE_HOME` | Base for the default store of non-root users |
| `NO_COLOR` | Disable colour, as if `--color never` |
| `HEADROOM_NO_UPDATE_CHECK` | Set to any value to disable the daily release check |

## 15. Troubleshooting

**`no reviews stored in …`.** Reviews saved with `sudo` live in
`/var/lib/headroom`; reviews saved without it live in your home directory.
Use the same privilege level to read them, or point both at one place with
`HEADROOM_HOME`.

**Many `[PERM]` lines.** Run with `sudo`. If they remain as root, read the
hint: a security policy (AppArmor, SELinux, `hidepid`, ptrace scope) or a
container boundary is blocking access.

**Many `[LIMITED]` lines.** The check needs traffic or a window. Run
without `--instant`, during normal load, or use `watch` across a busy
period.

**A finding looks wrong.** Run `headroom rules explain <ID>` to see exactly
what was measured and why it led to that verdict. If it is still wrong,
[open an issue](https://github.com/mauroalx/headroom/issues/new/choose)
with `review show <ID> --redact --json`: false positives are
treated as bugs.

**`watch status` shows `stale`.** The campaign process ended early, for
example because of a reboot or a kill. Run `watch stop <ID>` to build the
review from what was recorded.

**`plan --output-dir` refuses the directory.** It must not exist or must be
empty, so that existing files are never overwritten.

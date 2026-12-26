# RFC 0003: Detect logs that grow without rotation

- **Status:** Implemented
- **Author:** mauroalx
- **Created:** 2026-12-24
- **Discussion:** recorded after the fact; accepted before the first public release

## Summary

Find logs that grow with nothing rotating them, and estimate when they will
fill their filesystem.

A large log is not a problem in itself, and neither is a container with no
log limit. The danger is growth with nothing to stop it:

- a log is being written;
- no rotation of any kind applies to it (logrotate, a cron job, a systemd
  timer, the container engine's own limit, or rotation done by the
  application);
- sooner or later, the filesystem fills.

headroom measures how fast each log grows during the observation window
and looks for any rotation mechanism that covers it. When it finds growth
and no rotation, it reports how long the filesystem has left at that rate.

Three related checks complete the picture:

- journald allowed to grow past the free space;
- space held by deleted files that a process still writes to;
- a whole-filesystem fill-rate estimate, whatever the cause.

## Motivation

A full filesystem takes a host down abruptly:

- databases refuse writes;
- container engines cannot start containers;
- services and SSH can fail in confusing ways.

Logs are one of the most common causes. The cause is a missing control, not
a sudden event:

- **Docker's default log driver, `json-file`, has no size limit.** A busy
  container writes one file under `/var/lib/docker/containers/<id>/`
  until the disk is full.
- **Application logs under `/var/log` or elsewhere** that no rotation rule
  covers.
- **Rotation that silently stopped working.** logrotate is installed but
  never scheduled. Or a file was rotated, but the writer was never told to
  reopen it, so it keeps writing to a deleted file. `df` shows the disk
  filling; `du` cannot find the space.

On a host with 200 GB free, a log growing 1 MB/s fills the disk in about
two days. A size-based check fires only on the last day, and IO-004 only at
the very end. Measuring growth and checking for rotation reports the
problem from the first inspection, with a deadline attached.

## Proposal

### Concepts

**Tracked log.** A file headroom identifies as a log and measures in every
sample. Tracked logs are:

- each container's log file (`LogPath` from the container engine);
- regular files under `/var/log`, from a bounded walk;
- files with a log-like name (`*.log`, `*.out`, `*.err`) that a running
  process has open for writing (from the `/proc/<pid>/fd` scan headroom
  already performs);
- deleted files that a process still has open for writing.

At most 256 files are tracked, chosen in this order:
1. container logs;
2. files open for writing;
3. the largest remaining files under `/var/log`.

When more candidates exist, the overflow is reported as a coverage gap.

**Growth.** The bytes a tracked log gained during the observation window.
headroom records the size and inode of each tracked log in every sample.
A size decrease or an inode change during the window is not negative
growth. It is a rotation, and it counts as evidence that rotation works.

**Rotation evidence.** A log is considered rotated when any of these holds:

1. **Container engine limit.** The container's log driver is bounded:
   - `json-file` with `max-size`;
   - `local`;
   - `journald` (bounded by the journal's own limits);
   - Podman `k8s-file` with a size limit;
   - `none`.

   Drivers that send logs off the host (`syslog`, `fluentd`, `gelf`,
   `awslogs`, ...) write no local container log file.
2. **logrotate.** A logrotate rule matches the path, and logrotate is
   scheduled (a `logrotate.timer` is enabled, or
   `/etc/cron.daily/logrotate` exists).
3. **A scheduled job that touches the file.** A cron entry or a systemd
   timer's service whose command, or the script it runs, references the
   file, its directory, or a pattern covering it. Sources:
   - `/etc/crontab`;
   - `/etc/cron.d/*`;
   - `/etc/cron.{hourly,daily,weekly,monthly}/*`;
   - `/var/spool/cron/crontabs/*` (root only);
   - `ExecStart=` of the services that enabled timers activate.

   headroom follows one level of script and reads at most 64 KiB of it.
   For example, `find /var/lib/docker/containers -name '*.log' -exec
   truncate -s0 {} +` in `/etc/cron.d/cleanup` covers every container log.
4. **Rotation observed.** During the window, the file shrank or was
   replaced (its inode changed).
5. **Rotation happened recently.** A rotated sibling (`<name>.1`,
   `<name>.<n>.gz`, `<name>-YYYYMMDD[.gz]`) was modified in the last
   7 days. This also covers applications that rotate their own logs.

Evidence 3 and 5 show that something rotates the file, but not what it
does. The finding names the job or the sibling it relied on, so the user
can check it.

**Time to full.** The available space on the log's filesystem divided by
the combined growth rate of all unrotated logs on that filesystem.

### Rules

| Rule | Title |
|------|-------|
| `LOG-001` | Logs growing without rotation |
| `LOG-002` | Rotation configured but not scheduled |
| `LOG-003` | Journal size limit against free space |
| `LOG-004` | Space held by deleted files still open |
| `IO-005` | Filesystem fill rate |

Findings are reported **per filesystem**, scoped to the mount. The files,
their growth and the rotation verdict for each are evidence lines, largest
growth first, up to 8.

### LOG-001: logs growing without rotation

The size of a file and the size of its filesystem are not criteria. Danger
is judged by growth, rotation and time to full.

The outcomes below are evaluated per filesystem, against its unrotated
logs:

| Outcome | Condition |
|---|---|
| `confirmed_issue` | At least one log grew during a window of at least 10 minutes, and the filesystem fills within 7 days at the observed rate |
| `probable_issue` | Same, but over a shorter window. Extrapolating from seconds is uncertain, so the finding asks for a `watch` campaign to confirm it |
| `structural_risk` | Unrotated logs grew, but the filesystem lasts more than 7 days at that rate. The deadline is shown: "fills in about 40 days" |
| `insufficient_data` | Unrotated logs exist but did not grow during a window shorter than 10 minutes (a quiet moment proves nothing; a `watch` across busy hours settles it), or `--instant` was used and growth could not be measured |
| `healthy` | Every log is rotated, or the unrotated ones did not grow during a window of at least 10 minutes. In the second case a note says they are unbounded but were idle |
| `permission_denied` | The engine socket, `/var/lib/docker`, or other processes' file descriptors could not be read. The missing parts are named |

The 7-day horizon separates "act now" from "fix it in the next maintenance
window". A finding with a deadline under 7 days measured over 10 minutes is
a confirmed problem, not a risk.

**Plan.**
- **Container logs:**
  - a `daemon.json` fragment that sets a default limit
    (`"log-opts": {"max-size": "100m", "max-file": "3"}`);
  - the equivalent per-service `logging:` setting for Compose.
  - The plan states that:
    - existing containers keep their setting until they are recreated;
    - restarting `dockerd` restarts containers unless `live-restore` is
      enabled.
  - headroom does not merge `daemon.json` itself, because that file
    belongs to the user and rewriting it could drop settings.
- **Files:** a logrotate drop-in, `/etc/logrotate.d/headroom`, covering the
  unrotated paths: `size 100M`, `rotate 5`, `compress`, `missingok`,
  `notifempty`, `copytruncate`. `copytruncate` is used because headroom
  cannot know how to make the writer reopen its file.

### LOG-002: rotation configured but not scheduled

logrotate rules exist, but nothing runs logrotate: no enabled timer and no
cron entry. This is a `structural_risk`. Every log that relies on those
rules is effectively unrotated, so LOG-001 does not count logrotate rules
as evidence while this finding stands.

**Plan.** Enable `logrotate.timer`, or restore the cron entry.

### LOG-003: journal size limit against free space

**Data.**
- `Storage=`, `SystemMaxUse=`, `SystemKeepFree=` and `RuntimeMaxUse=` from
  `/etc/systemd/journald.conf` and its `journald.conf.d/` drop-ins, in
  systemd's precedence order;
- the journal's current size, from a bounded walk of `/var/log/journal` and
  `/run/log/journal`;
- the free space on that filesystem.

journald's built-in default, 10% of the filesystem capped at 4 GiB, is
safe.

| Outcome | Condition |
|---|---|
| `structural_risk` | The configured cap minus the journal's current size exceeds the free space: the journal would fill the disk before rotating |
| `healthy` | The cap fits in the free space |
| `not_applicable` | No journald |

**Plan.** A drop-in, `/etc/systemd/journald.conf.d/headroom.conf`, setting
`SystemMaxUse=` to what fits, applied with
`systemctl restart systemd-journald`.

### LOG-004: space held by deleted files still open

**Data.** From the existing process scan, each descriptor whose target is a
deleted regular file. headroom measures the file's size through
`/proc/<pid>/fd/<n>`, in every sample if the file is still open for
writing. This adds at most 256 `stat` calls on top of the descriptor
budget.

| Outcome | Condition |
|---|---|
| `confirmed_issue` | A deleted file is still being written. Rotation is broken and the growth is invisible to `du`. Also when the held space alone would bring the filesystem to IO-004's confirmed level |
| `healthy` | Deleted files are held, but none grows. The held space is reported as evidence of what a restart would free |
| `permission_denied` | Other processes' descriptors could not be read (as in FD-001) |

**Plan.** Make the process reopen its logs (its reload signal or command),
or restart it. headroom names the process and unit, but does not guess the
signal.

### IO-005: filesystem fill rate

This check covers every cause, not only logs. Databases and caches grow
too, and growth of their data is normal, so this rule reports only
urgency. headroom records the available space of each real filesystem
(at most 64) in every sample.

| Outcome | Condition |
|---|---|
| `confirmed_issue` | The filesystem fills within 24 hours at the rate observed over a window of at least 10 minutes |
| `probable_issue` | The filesystem fills within 24 hours at the rate observed over a shorter window, and tracked logs that rotation does not contain explain the loss |
| `healthy` | Space is stable or growing, lasts beyond 24 hours, came back during the window, or goes to logs whose rotation keeps up |
| `insufficient_data` | No window, or a short window whose loss tracked logs do not explain |

The decision per filesystem is amended below (see "Amendment: IO-005
attributes the loss").

### Plans that touch logs are marked as risky

Rotating, truncating or limiting logs can destroy information:

- an audit trail needed for compliance;
- the lines written while `copytruncate` copies the file;
- older entries removed by a lower retention.

Every plan step that comes from a `LOG` rule is therefore marked
`▲ [RISK]` in the plan, with these cautions:

- check retention requirements before applying;
- prefer the application's reopen signal over `copytruncate` when it has
  one;
- test the drop-in with `logrotate -d /etc/logrotate.d/headroom`, which
  changes nothing, before relying on it.

`plan --output-dir` writes `rootfs/etc/logrotate.d/headroom` and
`rootfs/etc/systemd/journald.conf.d/headroom.conf`. `verify.sh` gains
read-only checks for both.

## Safety and privileges

**New reads:**
- `stat` of log files and of rotated siblings;
- the Docker or Podman fields `LogConfig` and `LogPath`, from the inspect
  call headroom already makes;
- `/etc/docker/daemon.json`;
- the logrotate configuration;
- crontabs, cron directories, and the scripts they run (one level, at most
  64 KiB each);
- the timer units and service units that timers activate;
- the journald configuration;
- `statvfs` per filesystem per sample.

headroom reads no log contents. It reads scripts only to search for path
references, and it never executes them.

**Bounds.**
- The `/var/log` walk is limited to depth 4 and 20,000 entries.
- At most 256 files are tracked.
- At most 64 filesystems are sampled.
- Scheduled-job scanning reads at most 512 files and 64 KiB per file.

Hitting any of these limits is reported as a coverage gap. It is never
treated as "no growth" or "no rotation".

**Privileges.** Root gives full coverage:
- `/var/lib/docker` is mode 0710;
- user crontabs are root-only;
- other users' descriptors need ptrace access.

Without root, the affected parts are reported as `[PERM]`. The rule says
which parts could not be checked, because a missed rotation job would turn
into a false alarm.

**Writes.** Nothing new on the host. `--output-dir` gains the two drop-ins
listed above.

**Redaction.** Log paths and cron commands can contain application names.
Cron commands can also contain credentials (`mysqldump -pSECRET`), so
commands quoted as evidence go through the same secret redaction as
process arguments.

## Compatibility

Review JSON gains:
- new `rule_id` values;
- two plan action kinds, `logrotate` and `journald`.

Both are additions, and findings keep the existing `mount` scope. Each
sample stores, per tracked log and filesystem, two numbers (size and
inode) plus available space. That is a few KiB per sample at the limits
above.

Kubernetes nodes, where the kubelet rotates container logs, are out of
scope. Their containers are not visible through a local engine socket.

## Alternatives considered

- **Judge by file size or share of the disk.** This is rejected. A 50 GB
  log on a 2 TB disk that is rotated weekly is fine. A 100 MB log growing
  10 MB/s with nothing rotating it is not.
- **Only check configuration (no limit means risk).** This is rejected.
  Many hosts clean logs with their own jobs, and flagging those would be
  noise.
- **Read log contents to classify noisy applications.** This is rejected:
  it is slow, it is privacy-sensitive, and the problem is the missing
  rotation, not the content.
- **Use a language model to judge cron scripts.** This is rejected. headroom
  is deterministic and offline. Matching path references is predictable,
  and its limits are documented.
- **Rewrite `daemon.json` in the plan.** This is rejected, for the reasons
  under LOG-001.

## Testing

**Unit tests.**
- Parsing of:
  - log drivers and `max-size`;
  - logrotate rules, including globbing and `include`;
  - crontab lines (five fields, `@daily`, and the user column in
    `/etc/crontab`);
  - `ExecStart=` of timer services;
  - journald precedence;
  - rotated-sibling names.
- Rotation evidence, for each of the five kinds.
- A rotation within the window: a size drop, or an inode change.
- Time to full and outcomes at the boundaries:
  - window of 10 minutes and 10 minutes − 1 s;
  - 7 days and 7 days ± 1 s;
  - 24 hours;
  - zero growth.
- Walk, tracking and job-scan budgets: exactly enough, and one short.

**Fixtures.** File sizes and inodes come from a per-snapshot `files.json`
stand-in, like the existing `statvfs.json`, because large files cannot live
in git. A `t0`/`t1` scenario covers:
- one container log growing 100 KB/s with no limit, on a filesystem with
  200 GB free (`structural_risk`, about 23 days);
- one container log growing 1 MB/s with no limit, on a filesystem with
  20 GB free (`probable_issue`, about 5.6 hours);
- a second container log covered by a cron `truncate` job (healthy, with
  the job named);
- one `/var/log` file rotated by logrotate (healthy);
- one deleted file still being written (LOG-004 `confirmed_issue`).

**Live test.** No root needed: the test process keeps a deleted file open
in a temporary directory and writes to it during the window. LOG-004 must
report it with its growth.

**Real host.** A dry run on a Docker host, without and with `sudo`,
including a `watch` of at least 10 minutes.

## Resolved questions

1. **Horizons.** Accepted as proposed: LOG-001 separates confirmed from
   risk at 7 days, IO-005 uses 24 hours, and a confirmed outcome needs a
   window of at least 10 minutes.
2. **Heuristic job matching.** Accepted as proposed. headroom cannot prove
   that every rotation mechanism is seen, so it covers the main paths:
   engine limits, logrotate and whether it is scheduled, cron and timer
   jobs that reference the logs, and observed or recent rotation. A job
   that rotates logs without naming them can still produce a false
   finding; the finding lists what was checked so the user can tell.

## Amendment: PM2 logs (accepted 2026-12-24, during implementation)

PM2 writes each application's output to `~/.pm2/logs/<app>-out.log` and
`<app>-error.log` and does not rotate them by itself. The PM2 daemon holds
these files open for writing, so the existing descriptor scan already
tracks them; nothing is assumed when PM2 is not running. Additions:

- **Rotation evidence:** a `pm2-logrotate` module installed in the PM2 home
  (`<home>/modules/pm2-logrotate`), and rotated copies in its naming
  (`<app>-out__<timestamp>.log[.gz]`). A system logrotate rule written by
  `pm2 logrotate -u <user>` is found like any other logrotate rule.
- **Plan:** for PM2 logs the plan recommends `pm2 install pm2-logrotate`
  with an explicit size and retention, marked `[RISK]`, instead of a
  logrotate rule.

Also during implementation: files named `<digits>.log` held open by a
process are not treated as logs. They are write-ahead logs of embedded
LevelDB/RocksDB stores (browsers, Electron apps), which compact
themselves.

## Amendment: IO-005 attributes the loss (accepted 2026-12-26)

**Problem.** IO-005 extrapolated the free-space loss of a short window
into a deadline whatever its cause. A backup writing its archive for a few
seconds was reported as "fills in about 1h", and the finding listed every
unrotated log on the filesystem, even ones that had not grown, so the
reader blamed logs. A burst is not a trend.

**Decision.** For each filesystem that would fill within 24 hours at the
observed rate, IO-005 compares the loss with the growth of the tracked
logs on that filesystem during the same window, then decides:

| Situation | Outcome |
|---|---|
| Free space went back up during the window by at least as much as was lost (a job that writes, then deletes) | `healthy`, with a note |
| Tracked logs explain at least 50% of the loss, and at least 50% of that log growth escapes rotation | `probable_issue` on a short window, `confirmed_issue` on 10 minutes or more |
| Tracked logs explain at least 50% of the loss, but rotation contains most of it | `healthy`, with a note pointing to LOG-005 |
| Tracked logs do not explain the loss, short window | `insufficient_data`: a burst cannot be extrapolated; confirm with `watch` |
| Tracked logs do not explain the loss, 10 minutes or more | `confirmed_issue`: a sustained trend is real whatever the cause, and the finding says it is not logs |

A log's growth *escapes rotation* when no rotation is found for it, or
when its logrotate rule rotates on a schedule with no `size`/`maxsize`
and one interval of the measured growth is at least the free space (the
same test LOG-005 uses). Rotation by the container engine, by PM2 or by a
size-bounded logrotate rule contains it.

The finding shows the loss and each grown log as a rate per minute, the
share of the loss the logs explain, and only logs that grew; a log that
merely exists on the filesystem is no longer named. LOG-001 also shows its
growth as a rate per minute.

**Tests.** A 3 s window losing 1 GiB of 40 GiB with no log growth gives
`insufficient_data`; the same over 10 minutes gives `confirmed_issue`; an
unrotated log explaining the loss gives `probable_issue`; the 50% share at
its boundary and 1 KiB below; daily, hourly and maxsize logrotate rules
and engine rotation; free space that comes back at, above and just below
the loss.

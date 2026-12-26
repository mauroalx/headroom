<div align="center">

<img src="branding/headroom-icon.svg" width="96" height="96" alt="headroom" />

# headroom

**Find the Linux limits that stop a service while CPU and memory still look fine.**

A read-only diagnostic for production Linux servers. It checks the queues, limits and quotas
your services depend on, shows the evidence for each finding, and writes a plan of what to change.
One static binary, no agent.

![status: alpha](https://img.shields.io/badge/status-alpha-orange)
![license: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)
![platform: Linux x86_64](https://img.shields.io/badge/platform-Linux%20x86__64-2e7d32)

[Install](#install) · [Quick start](#quick-start) · [Where it helps](#where-headroom-can-help) · [Evidence](#evidence-from-controlled-experiments) · [Limitations](#limitations) · [User guide](docs/user-guide.md) · [Contributing](CONTRIBUTING.md)

</div>

---

Your application passes its tests. In production, under a burst of users, some requests time out
or connections hang, and the server looks fine: CPU mostly idle, memory available. The limit
that is being hit is somewhere less visible, often in a layer the application team never
configured:

- a service started by systemd with the default limit of 1,024 open files, even though
  `limits.conf` says 65,536;
- a TCP accept queue that fills faster than the application accepts connections;
- a container or systemd unit throttled by its CPU quota while the host is idle;
- a full connection-tracking table dropping new connections;
- logs with no rotation filling the disk.

headroom looks for these limits on the server itself. It reads the kernel's counters and the
configuration of systemd, cgroups and the container engine, observes the host for a few seconds
(or for hours with `watch`) to catch drops and throttling as they happen, and reports what it
found, what it could not see, and what you could change. Its diagnostic commands change nothing
on the system.

In a lab run, a server that accepted connections more slowly than they arrived left most clients
waiting while the machine was almost idle:

| | Slow `accept()` | Same load, fixed |
|---|---|---|
| VM CPU utilization | 1.0 % | 1.9 % |
| Connection attempts not served within 10 s | 91.8 % | 0.0 % |

<sub>Medians of five lab runs: 300 connections/s on loopback against a server that waits 10 ms after
each `accept()` (an artificial delay), then the same load without the delay. Not production data;
details, raw data and scripts in [headroom-lab, scenario A3](https://github.com/mauroalx/headroom-lab/tree/article-v2-data).</sub>

## What it looks like

A service hit its open-file limit on a test VM ([scenario B of headroom-lab](https://github.com/mauroalx/headroom-lab/tree/article-v2-data)).
headroom names the process, shows each level that sets the limit, and explains why
`limits.conf` did not apply:

```text
$ sudo headroom inspect --window 10s
hlab-a · Debian GNU/Linux 13 (trixie) · kernel 6.12.122+deb13-cloud-amd64 · 4 CPU · 3.8 GiB · kvm guest · cgroup v2
2026-12-26T19:07:43Z · 10s observation window, 2 samples
Running as root: full inspection

Summary: 1 FAIL · 5 RISK · 2 LIMITED · 36 OK  (10 not applicable)

── FD
  ✗ [FAIL] python3 at 100% of its open-file limit  FD-001
      Once the soft limit is reached, accept() and open() fail with EMFILE.
      open descriptors: 1,024  [/proc/<pid>/fd]
      soft limit (Max open files): 1,024  [/proc/<pid>/limits]
      kernel per-process ceiling (fs.nr_open): 1,073,741,816  [/proc/sys/fs/nr_open]
      systemd DefaultLimitNOFILE (built-in): 1,024:524,288  [systemd default]
      hlab-fd-B1-1.service LimitNOFILE: not set (inherits manager default)  [unit file not found]
  ▲ [RISK] python3 runs with nofile 1,024 although limits.conf sets 65,536  FD-003
      limits.conf is applied by PAM at login only; systemd services ignore it. Set LimitNOFILE=
      on the unit instead.
```

`headroom plan` turns the findings into steps, with the reason, side effects and restarts:

```text
━━ Step 1. Raise the open-file limit of python3 to 65,536 [FD-001]
Side effects & risks:
  - Some software (select()-based code) misbehaves with descriptors above 1024; confirm the
    application uses poll/epoll.
  - Restart: hlab-fd-B1-1.service must be restarted; active connections will be dropped
What to do:
  - [Service] LimitNOFILE=65536 for hlab-fd-B1-1.service (override file below).
```

<sub>Real output from that run, shortened. In 0.3.1 the plan's printed verification step uses the
process ID from before the restart ([#21](https://github.com/mauroalx/headroom/issues/21)).</sub>

## Install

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

To update later: `sudo headroom update` downloads the new release and
installs it only after verifying its signature and checksum (or without
`sudo` for a per-user install).

To remove it later: `sudo headroom uninstall --purge` (or without `sudo`
for a per-user install).

To build from source instead, see [Building from source](#building-from-source).

## Quick start

```sh
headroom inspect                # what an ordinary user can see; gaps marked [PERM]
sudo headroom inspect           # maximum available coverage
sudo headroom plan latest       # step-by-step remediation for that review
```

After changing something, observe again and compare:

```sh
sudo headroom reviews                          # find the ID of the earlier review
sudo headroom inspect --tag after
sudo headroom review diff BEFORE_ID latest       # BEFORE_ID: that ID, a unique prefix or suffix
```

For problems that come and go, observe while real traffic runs:

```sh
sudo headroom watch --duration 24h --detach
sudo headroom watch status
```

Reviews are stored per user: with `sudo` in `/var/lib/headroom`, without it in
`~/.local/state/headroom`. Use `sudo` consistently for the commands that read them. When you are
done, `sudo headroom flush` deletes stored reviews and finished campaigns after asking for
confirmation.

The [user guide](docs/user-guide.md) covers every command and option, reading the output,
privileges, plans, JSON output and troubleshooting.

## Where headroom can help

headroom checks the **Linux side** of these workloads: the limits, queues and quotas they run
into on the host. It does not connect to the applications or read their internal metrics. A few
servers are recognised by their process name so that advice fits them (for example the backlog
setting of Node.js, Python ASGI/WSGI servers, nginx, HAProxy and Redis, one process per
connection in PostgreSQL); that is not an integration with the application.

| Workload | What users notice | What headroom checks on the host | Not covered |
|---|---|---|---|
| REST APIs and backends | Timeouts and resets under bursts; "too many open files" | Accept-queue drops and backlog sizing, per-process open-file limits, ephemeral ports and `TIME_WAIT`, CPU quotas | Request latency, error rates, connection pools inside the application |
| Web applications and ERPs | Slow pages at peak hours, failed background jobs | Open-file limits (php-fpm workers grouped), memory pressure and OOM kills, disk space and I/O, logs without rotation | Application and database tuning |
| Reverse proxies (nginx, HAProxy) | 502/504, upstream connect errors | Open-file limits, ephemeral ports to upstreams, accept queues | Proxy settings such as `worker_connections`, upstream health |
| Databases | Latency spikes, failed background saves, OOM kills | Fork snapshots against memory overcommit (Redis), transparent huge pages, `vm.max_map_count` (MongoDB, Elasticsearch), open-file limits (PostgreSQL), memory pressure, disk | Queries, locks, `max_connections`, replication |
| DNS resolvers and authoritative servers | Timeouts, retries, SERVFAIL under load | Connection tracking, softnet and interface drops, CPU and memory | **UDP socket receive-buffer drops are not checked in 0.3.1**; resolver statistics |
| VPNs | Packet loss and stalls on the tunnel host | Connection tracking, softnet and interface drops, interrupt concentration, CPU | UDP socket buffers (as above), tunnel and crypto metrics |
| Monitoring (Zabbix, Grafana) | Gaps in graphs, delayed alerts | Open-file limits, connection tracking, disk growth and log rotation, memory | Pollers, internal queues, the database behind them |
| ACS and IoT platforms | Devices failing to reconnect after an outage or a mass reboot | Accept queues and open-file limits under many long-lived connections, connection tracking, CPU quotas | Protocol sessions (CWMP, MQTT), device-side behaviour |
| Containers (Docker) | Throttled or OOM-killed containers, full disks | CPU quota throttling, memory limits and OOM kills, container `--ulimit`, json-file logs without rotation | Orchestration, application metrics |

## Evidence from controlled experiments

headroom 0.3.1 was evaluated in a disposable VM against answers written down before each run.
The scripts, every run (including excluded and negative ones) and the analysis are in
[headroom-lab, tag `article-v2-data`](https://github.com/mauroalx/headroom-lab/tree/article-v2-data).
These are lab results on one kernel (6.12) over loopback, not measurements from production.

| Scenario | What was reproduced | Runs scored | Matched the expected answer |
|---|---|---|---|
| Open-file limit | A systemd service at its default limit while `limits.conf` says 65,536 | 9 | 9 |
| CPU quota | A service throttled by `CPUQuota` while the VM was under 10 % busy | 12 | 12 |
| Accept queue | Overflows caused by the kernel cap, the application's backlog, or a slow `accept()` | 25 | 10 (healthy controls); drops detected in all 15 failing runs, cause not named in 10, wrong cause in 5 |

Detecting a problem and naming its cause are different results. Where the evidence is a
per-object counter (a process's descriptors and limit, a cgroup's throttling), headroom matched
in every scored run. For accept queues it detected the drops but did not attribute their cause
reliably: see [#20](https://github.com/mauroalx/headroom/issues/20). Treat its accept-queue
findings as "drops are happening here" and confirm the cause before changing settings.

## What it does

| | |
|---|---|
| **Inspect** | Inventory of limits and configuration, plus a short observation that catches live drops, throttling and OOM kills |
| **Watch** | Observation campaigns from 10 seconds to 30 days, in the foreground or background, recoverable after a crash or reboot |
| **Explain** | Seven outcomes (confirmed, probable, structural risk, permission denied, insufficient data, healthy, not applicable), each with its evidence and source; `headroom rules explain <ID>` gives the exact criteria |
| **Plan** | Steps with reasons, side effects, restarts, install and revert commands, merged sysctl, systemd, modprobe, logrotate and journald files (log steps marked `[RISK]`), and a read-only `verify.sh` |
| **Compare** | `review diff` sorts every finding into resolved, regressed, persisting, unverified and more |
| **Share** | `--redact` removes hostnames, public IPs and secret-looking values; `--json` for automation |

The usual loop: `inspect` (or `watch` under real traffic) → read the findings → `plan` → you apply
the changes you agree with → `inspect` again → `review diff`.

<details>
<summary><b>What it checks</b>: 39 rules in 9 areas</summary>

| Domain | Rules |
|---|---|
| File descriptors | `FD-001` live usage against the soft limit · `FD-002` limits of network services, traced through `fs.nr_open`, systemd `DefaultLimitNOFILE`, unit `LimitNOFILE` and container `--ulimit` · `FD-003` `limits.conf` entries that systemd services ignore · `FD-004` system-wide handle table |
| TCP / network | `NET-001` accept-queue overflows and their cause (kernel `somaxconn`, application backlog, or a slow `accept()` loop), from per-socket `INET_DIAG` · `NET-002` backlog sizing · `NET-003` SYN queue and cookies · `NET-004` conntrack saturation, hash sizing and memory cost · `NET-005` ephemeral ports and `TIME_WAIT` · `NET-006` TCP socket memory |
| NIC | `NIC-001` softnet drops and `time_squeeze` · `NIC-002` interrupt and `NET_RX` concentration · `NIC-003` interface drops and errors · `NIC-004` emulated NICs in VMs |
| CPU | `CPU-001` cgroup quota throttling · `CPU-002` CPU pressure · `CPU-003` host saturation · `CPU-004` frequency governor |
| Memory | `MEM-001` pressure, swap and reclaim stalls · `MEM-002` OOM kills and cgroup limit hits · `MEM-003` memory limits against RAM · `MEM-004` fork snapshots against overcommit (Redis) · `MEM-005` transparent huge pages for databases · `MEM-006` `vm.max_map_count` |
| Block I/O | `IO-001` I/O pressure and device saturation · `IO-002` scheduler against device type · `IO-003` `atime` on data volumes · `IO-004` space and inodes · `IO-005` time until a filesystem is full |
| Logs | `LOG-001` logs that grow with nothing rotating them (container json-file logs, PM2, `/var/log`, files held open by services), graded by time until the disk is full · `LOG-002` logrotate configured but never scheduled · `LOG-003` journal limits against free space · `LOG-004` deleted files still being written · `LOG-005` logs that logrotate covers but that still outgrow the disk (stalled rotation, no size limit, a full filesystem) |
| Virtualization | `VIRT-001` steal time · `VIRT-002` clocksource · `VIRT-003` limits only the hypervisor or provider can see |
| Containers | `CONTAINER-001` engine visibility · `CONTAINER-002` per-container limits and OOM kills |

`headroom rules explain <ID>` prints the exact criteria, data sources and references of each
rule. Several rules take the workload into account; for example, PostgreSQL and sshd use one
process per connection, and prefork servers such as nginx run a master process and workers.

</details>

## Limitations

Known limits of 0.3.1:

- **Accept-queue cause attribution** (`NET-001`) is unreliable: in the lab it named the kernel
  cap when the application was too slow to accept ([#20](https://github.com/mauroalx/headroom/issues/20)),
  and it could not name a cause for overflows from bursts shorter than its sampling interval.
- **Sampling.** `inspect` compares two samples and `watch` samples at intervals of 1 s or more.
  Events shorter than that can be counted without being attributed to a socket or process.
- **UDP** socket buffer drops are not checked yet, which matters for DNS, VPNs and flow
  collectors.
- **Plan verification** prints a process ID that changes after the restart the plan asks for
  ([#21](https://github.com/mauroalx/headroom/issues/21)); the generated `verify.sh` is not affected.
- **No application metrics.** headroom sees the host, not request latency or errors inside the
  application.
- **Platforms.** x86_64 only; cgroup v1 tested on fixtures only; running inside a container is not
  supported. See [Supported systems](#supported-systems).

Not seen is not healthy: a check that could not run is reported as `[PERM]` or `[LIMITED]`, never
as a pass. headroom is a diagnostic tool and a starting point for tuning; it does not replace an
experienced SRE or capacity planning.

## Permissions and safety

- **Read-only diagnosis.** The diagnostic commands (`inspect`, `watch`, `reviews`, `review`,
  `plan`, `rules`) never write to `/etc`, `/proc/sys` or `/sys`, never restart anything, and start
  no other programs. They write only headroom's own review store, and `plan --output-dir` writes
  files only to the directory you give it. Plans are text for you to review and apply.
- **Maintenance commands change things, and only when you run them.** `update` replaces the
  headroom binary after verifying the release's signature and checksum, `uninstall` removes it
  (`--purge` also removes headroom's own data), and `flush` deletes stored reviews. Each asks for
  confirmation unless you pass `--yes`.
- **Privileges.** It runs as any user. Root gives the maximum coverage the kernel,
  the init system and the container engine make available; `CAP_SYS_PTRACE` alone unlocks the
  process checks. Without them, the checks it cannot run are listed as blind spots.
- **Local.** Inspection makes no network requests; there is no telemetry. The only request
  headroom makes on its own is a daily check for a newer release, at an interactive terminal; it
  sends nothing about the host, and `HEADROOM_NO_UPDATE_CHECK=1` turns it off.
- **Evidence first.** Every finding shows the values it is based on and where they were read. A
  default value that causes no saturation and carries no risk is not reported as an error.

## Supported systems

| | Status |
|---|---|
| Architecture | x86_64. Other architectures are not built or tested yet. |
| Distributions | Any Linux distribution: the static musl binary has no runtime dependencies. Tested on Debian 13 and Ubuntu 26.04. |
| Kernels | Tested on 6.12 and 7.0. When a kernel interface is missing, such as PSI on kernels before 4.20, the checks that need it say so and report not applicable. |
| cgroups | v2, v1 and hybrid. v1 has been tested only on fixtures so far. |
| Init system | systemd is used to trace limits to units and to generate overrides. On other init systems the limits are still checked, but the plan cannot point to a unit file. |
| Container engines | Docker, through its API socket. Podman's Docker-compatible socket is detected but not yet tested. |
| Virtualization | Bare metal and VM guests (KVM tested). Running inside a container is not supported. |
| Privileges | Runs as any user; root gives the maximum available coverage, and `CAP_SYS_PTRACE` alone unlocks the process checks. |

A 3 s `inspect` uses about 100 ms of CPU and under 10 MiB of memory on a
20-thread laptop, and about 600 ms and 12 MiB at peak on a 64-CPU server
with Docker.

## Roadmap

headroom is in alpha. Expect output and options to change before 1.0.
Changes that affect users go through the [RFC process](docs/rfcs/README.md).

Planned:

- **Deeper workload checks.** Checks of each server's own settings
  against the host's limits. PostgreSQL and MySQL/MariaDB are already
  recognised; Apache httpd and PHP-FPM will be recognised first:
  - PostgreSQL: `max_connections` against memory and open-file limits;
  - MySQL and MariaDB: `max_connections` and buffer pool against memory;
  - Apache httpd: `MaxRequestWorkers` against memory and the listen
    backlog;
  - PHP-FPM: `pm.max_children` against memory, and pool saturation.

  Each one starts as an RFC; see [docs/extending.md](docs/extending.md).
- **Validation on real cgroup v1 hosts** (RHEL/CentOS 7, Ubuntu 18.04 and
  20.04).
- **External collectors.** A JSON protocol over stdin and stdout so
  site-specific checks can feed findings into a review without being built
  into headroom.
- **More platforms.** aarch64 builds, and testing with Podman and on more
  distributions.

Ideas and larger proposals start with the *RFC proposal* issue form; see
the [RFC process](docs/rfcs/README.md).

## Building from source

```sh
make release-musl     # static binary; needs Rust 1.85+ and musl-tools
make check            # format, lint, tests
```

See the [user guide](docs/user-guide.md#1-install) for details.

## Documentation

- [User guide](docs/user-guide.md): every command and option, reading the output, plans, troubleshooting
- [Architecture](docs/architecture.md)
- [Writing rules](docs/writing-rules.md) and [extending headroom](docs/extending.md)
- [RFCs](docs/rfcs/README.md): design decisions and the process for changes that affect users
- [headroom-lab](https://github.com/mauroalx/headroom-lab/tree/article-v2-data): experiments behind the evidence above

## Contributing

Bug reports about wrong findings are the most valuable contribution:
[open an issue](https://github.com/mauroalx/headroom/issues/new/choose). Read
[CONTRIBUTING.md](CONTRIBUTING.md) first. New rules are self-contained (one struct, one metadata
block and unit tests); see [docs/writing-rules.md](docs/writing-rules.md). To add support for a
new workload or a new kind of check, start with [docs/extending.md](docs/extending.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The logo
is CC0; see [branding/](branding/README.md).

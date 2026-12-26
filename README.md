<div align="center">

<img src="branding/headroom-icon.svg" width="96" height="96" alt="headroom" />

# headroom

**Find the limits that take a Linux server down while CPU and memory still look fine.**

Evidence-based production-readiness diagnostics: read-only, local, one static binary.

![status: alpha](https://img.shields.io/badge/status-alpha-orange)
![license: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)
![written in Rust](https://img.shields.io/badge/written%20in-Rust-b7410e)
![platform: Linux](https://img.shields.io/badge/platform-Linux-2e7d32)

[User guide](docs/user-guide.md) · [What it checks](#what-it-checks) · [Supported systems](#supported-systems) · [Roadmap](#roadmap) · [Architecture](docs/architecture.md) · [RFCs](docs/rfcs/README.md) · [Contributing](CONTRIBUTING.md)

</div>

---

Under load, a service often fails while CPU and memory still look fine. The
limit that actually stops it is somewhere less visible:

- a 1024 open-file limit inherited from systemd;
- an accept queue sized by the framework, not by the kernel;
- a conntrack table at 95%;
- a container CPU quota throttling a runtime that runs in bursts;
- a hypervisor taking CPU time away from the guest.

headroom finds these limits. It reads the kernel's own counters and traces
each limit back to where it is set: kernel, systemd, unit, container,
application. It then watches the host for a few seconds to catch drops and
throttling while they happen, and reports what it saw, what it could not
see, and what you could change.

```text
$ sudo headroom inspect
── NET
  ✗ [FAIL] TCP accept queue drops on :7547: +14,200 (2,840/s)  NET-001
      Cause: the application's own listen() backlog is the limit.
      ListenOverflows: +14,200 (2,840/s)  [/proc/net/netstat]
      accept queue peak (Recv-Q): 2,049  [inet_diag]
      effective backlog (Send-Q): 2,048  [inet_diag]
      net.core.somaxconn: 65,535  [/proc/sys/net/core/somaxconn]
── FD
  ✗ [FAIL] uvicorn at 98% of its open-file limit  FD-001
      open descriptors: 1,000  [/proc/<pid>/fd]
      soft limit (Max open files): 1,024  [/proc/<pid>/limits]
      systemd DefaultLimitNOFILE (built-in): 1,024:524,288  [systemd default]
      gateway.service LimitNOFILE: not set (inherits manager default)
```

<sub>Output from the `tests/fixtures/gateway-7547` scenario, shortened.</sub>

## Principles

- **Evidence first.** Every finding shows the values it is based on and
  where they were read. No kernel or OS change is suggested without
  checking it against this host's topology, memory, cgroups, systemd
  configuration, workloads and counters.
- **Not seen is not healthy.** A check that could not run is reported as a
  blind spot (`[PERM]`, `[LIMITED]`), never as a pass. A default value that
  causes no saturation and carries no risk is not reported as an error.
- **Read-only.** headroom never writes to `/etc`, `/proc/sys` or `/sys`,
  never restarts anything, and starts no other programs. Plans are text for
  you to review and apply.
- **Local and deterministic.** Inspection makes no network requests, and
  there is no telemetry and no machine learning. The same input gives the
  same output. The only request headroom makes on its own is a daily check
  for a newer release, at an interactive terminal; it sends nothing about
  the host, and `HEADROOM_NO_UPDATE_CHECK=1` turns it off.

headroom is a diagnostic tool and a starting point for tuning. It does not
replace an experienced SRE or real capacity planning.

## Install

Download a release into a new temporary directory, check it, and put the
binary on your `PATH`. Each step runs only if the previous one succeeded, so
a failed download or a checksum mismatch stops before anything is installed:

```sh
V=0.3.1   # see https://github.com/mauroalx/headroom/releases
A=headroom-$V-x86_64-linux-musl
U=https://github.com/mauroalx/headroom/releases/download/v$V
cd "$(mktemp -d)" \
  && curl -fLO "$U/$A.tar.gz" \
  && curl -fLO "$U/SHA256SUMS" \
  && grep "  $A.tar.gz\$" SHA256SUMS | sha256sum -c - \
  && tar -xzf "$A.tar.gz" \
  && sudo install -m755 "$A/headroom" /usr/local/bin/
```

`sha256sum -c -` fails if the archive does not match or is not listed in
`SHA256SUMS`. Without root, install it for your user instead (make sure
`~/.local/bin` is on your `PATH`) by replacing the last line with:

```sh
  && install -D -m755 "$A/headroom" ~/.local/bin/headroom
```

The binary is installed, not run, from the temporary directory, so a `/tmp`
mounted with `noexec` does not matter here; do not run it in place there.

When you are done (including the optional check below), remove the
temporary directory: `d=$PWD; cd && rm -rf "$d"`.

To also check that the archive was built by this repository's release
workflow from a tagged commit (needs the GitHub CLI):

```sh
gh attestation verify "$A.tar.gz" --repo mauroalx/headroom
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
sudo headroom inspect           # full coverage
sudo headroom plan latest       # step-by-step remediation for that review
```

Then, after changing something:

```sh
sudo headroom inspect --tag after
sudo headroom review diff <before-id> latest
```

For problems that come and go, observe over a longer period:

```sh
sudo headroom watch --duration 24h --detach
sudo headroom watch status
```

Campaigns store raw samples; when you are done, `sudo headroom flush`
deletes stored reviews and finished campaigns after asking for
confirmation.

The [user guide](docs/user-guide.md) covers every command and option,
reading the output, privileges, plans, JSON output and troubleshooting.

## What it does

| | |
|---|---|
| **Inspect** | Inventory of limits and configuration, plus a short two-sample observation that catches live drops, throttling and OOM kills |
| **Watch** | Observation campaigns from 10 seconds to 30 days, low overhead, in the foreground or background, recoverable after a crash or reboot |
| **Explain** | Seven outcomes (confirmed, probable, structural risk, permission denied, insufficient data, healthy, not applicable), each with its evidence and source |
| **Plan** | A remediation blueprint with reasons, side effects, restarts, install and revert commands, merged sysctl, systemd, modprobe, logrotate and journald files (log steps marked `[RISK]`), and a read-only `verify.sh` |
| **Compare** | `review diff` sorts every finding into resolved, regressed, persisting, unverified and more |
| **Share** | `--redact` removes hostnames, public IPs and secret-looking values; `--json` for automation |

## What it checks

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

`headroom rules explain <ID>` prints the exact criteria, data sources and
references of each rule. Several rules take the workload into account; for
example, PostgreSQL and sshd use one process per connection, and prefork
servers such as nginx run a master process and workers.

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
| Privileges | Runs as any user; root gives full coverage, and `CAP_SYS_PTRACE` alone unlocks the process checks. |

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

## Contributing

Bug reports about wrong findings are the most valuable contribution:
[open an issue](https://github.com/mauroalx/headroom/issues/new/choose). Read
[CONTRIBUTING.md](CONTRIBUTING.md) first. New rules are self-contained
(one struct, one metadata block and unit tests); see
[docs/writing-rules.md](docs/writing-rules.md). To add support for a new
workload or a new kind of check, start with
[docs/extending.md](docs/extending.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The logo
is CC0; see [branding/](branding/README.md).

#!/usr/bin/env python3
"""Generates tests/fixtures/gateway-7547: a two-snapshot /proc + /sys tree of a
telemetry/API gateway under load.

Scenario (5 s window between t0 and t1):
- uvicorn (pid 4192, gateway.service) listens on :7547 with listen() backlog
  2048 while net.core.somaxconn is 65535; its accept queue is full and
  TcpExt ListenOverflows/ListenDrops grow by 14,200 (2,840/s).
- gateway.service inherits systemd's 1024 open-file default and holds 1,000
  descriptors (98% of the soft limit).
- nf_conntrack holds 1,990,000 of 2,097,152 entries with only 65,536 hash
  buckets (32 entries per bucket).
- Everything else is idle and healthy; headroom runs as root.

Run from the repository root: python3 tests/fixtures/gen_gateway_7547.py
"""
import json
import os
import shutil

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gateway-7547")
PID = 4192
INODE = 555001
OPEN_FDS = 1000


def w(base, rel, content):
    p = os.path.join(base, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(content)


def netstat(overflows):
    keys = ["SyncookiesSent", "ListenOverflows", "ListenDrops", "TCPBacklogDrop", "TCPMemoryPressures"]
    vals = [0, overflows, overflows, 0, 0]
    return "TcpExt: " + " ".join(keys) + "\nTcpExt: " + " ".join(map(str, vals)) + "\n"


def cpu_stat(t):
    # 8 CPUs, ~10% busy; times in USER_HZ, 100 Hz, 5 s apart.
    lines = []
    base = 1_000_000 + t * 500 * 8
    lines.append(f"cpu  {base // 10} 0 {base // 20} {base} 0 0 {base // 100} 0 0 0")
    for c in range(8):
        b = 125_000 + t * 500
        lines.append(f"cpu{c} {b // 10} 0 {b // 20} {b} 0 0 {b // 100} 0 0 0")
    lines += ["intr 0", "ctxt 1000", "btime 1798150000", "processes 5000", "procs_running 2", "procs_blocked 0"]
    return "\n".join(lines) + "\n"


def snapshot(i, t):
    base = os.path.join(ROOT, f"t{i}")
    os.makedirs(os.path.join(base, ".headroom-fixture"))
    w(base, ".headroom-fixture/meta.json", json.dumps({
        "mono_ns": 1_000_000_000 + t * 1_000_000_000,
        "wall_unix_ms": 1_798_156_800_000 + t * 1000,
        "self_pid": 9999,
    }))
    w(base, ".headroom-fixture/sockets.json", json.dumps({
        "listeners": [
            {"family": 2, "addr": "0.0.0.0", "port": 7547, "ack_backlog": 2049,
             "max_ack_backlog": 2048, "inode": INODE, "uid": 0},
        ],
        "connections": [],
    }, indent=1))
    w(base, ".headroom-fixture/statvfs.json", json.dumps({}))
    w(base, "etc/hostname", "gw-01\n")
    w(base, "etc/os-release", 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\n')
    w(base, "proc/sys/kernel/osrelease", "6.12.0-test\n")
    w(base, "proc/sys/kernel/hostname", "gw-01\n")
    w(base, "proc/sys/kernel/random/boot_id", "6f1c3a52-0000-4000-8000-000000000001\n")
    w(base, "proc/uptime", f"{86400 + t}.00 0.00\n")
    w(base, "proc/self/status", "Name:\theadroom\nUid:\t0\t0\t0\t0\nCapEff:\t000001ffffffffff\n")
    w(base, "proc/meminfo", "MemTotal:       16384000 kB\nMemFree:         8000000 kB\nMemAvailable:   12000000 kB\n"
      "SwapTotal:             0 kB\nSwapFree:              0 kB\n")
    w(base, "proc/vmstat", "pswpin 0\npswpout 0\npgmajfault 10\noom_kill 0\n")
    w(base, "proc/stat", cpu_stat(t))
    w(base, "proc/loadavg", "0.80 0.70 0.60 2/500 5000\n")
    for r in ("cpu", "memory", "io"):
        w(base, f"proc/pressure/{r}", "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
          "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
    overflows = 1_000 + (14_200 if i == 1 else 0)
    w(base, "proc/net/netstat", netstat(overflows))
    w(base, "proc/net/snmp", "Tcp: RtoAlgorithm CurrEstab InSegs OutSegs RetransSegs\nTcp: 1 900 1000 1000 0\n")
    w(base, "proc/net/softnet_stat", "".join(f"{1000 + t:08x} 00000000 00000000\n" for _ in range(8)))
    w(base, "proc/net/sockstat", "TCP: inuse 900 orphan 0 tw 100 alloc 910 mem 50\n")
    w(base, "proc/sys/net/core/somaxconn", "65535\n")
    w(base, "proc/sys/net/ipv4/tcp_max_syn_backlog", "4096\n")
    w(base, "proc/sys/net/ipv4/tcp_syncookies", "1\n")
    w(base, "proc/sys/net/ipv4/ip_local_port_range", "32768\t60999\n")
    w(base, "proc/sys/net/netfilter/nf_conntrack_count", "1990000\n")
    w(base, "proc/sys/net/netfilter/nf_conntrack_max", "2097152\n")
    w(base, "proc/sys/net/netfilter/nf_conntrack_buckets", "65536\n")
    w(base, "proc/sys/fs/nr_open", "1048576\n")
    w(base, "proc/sys/fs/file-nr", "12000\t0\t9223372036854775807\n")
    w(base, "proc/sys/fs/file-max", "9223372036854775807\n")
    w(base, "sys/fs/cgroup/cgroup.controllers", "cpu memory pids io\n")
    w(base, "run/systemd/system/.keep", "")
    w(base, "etc/systemd/system/gateway.service",
      "[Unit]\nDescription=Telemetry gateway\n\n[Service]\nExecStart=/opt/gw/bin/uvicorn app:main --port 7547 --backlog 2048\n")
    # The gateway process.
    p = f"proc/{PID}"
    rest = ["S", "1"] + ["0"] * 15 + ["4", "0", "100000"] + ["0", "25000"] + ["0"] * 20
    w(base, f"{p}/stat", f"{PID} (uvicorn) " + " ".join(rest) + "\n")
    w(base, f"{p}/status", f"Name:\tuvicorn\nUid:\t0\t0\t0\t0\nThreads:\t4\nVmRSS:\t100000 kB\n")
    w(base, f"{p}/limits",
      "Limit                     Soft Limit           Hard Limit           Units     \n"
      "Max open files            1024                 524288               files     \n")
    w(base, f"{p}/cgroup", "0::/system.slice/gateway.service\n")
    argv = ["/opt/gw/bin/python", "/opt/gw/bin/uvicorn", "app:main", "--port", "7547", "--backlog", "2048"]
    w(base, f"{p}/cmdline", "\0".join(argv) + "\0")
    fd = os.path.join(base, p, "fd")
    os.makedirs(fd)
    os.symlink(f"socket:[{INODE}]", os.path.join(fd, "3"))
    for n in range(OPEN_FDS - 1):
        os.symlink("/dev/null", os.path.join(fd, str(n + 4)))


if __name__ == "__main__":
    shutil.rmtree(ROOT, ignore_errors=True)
    snapshot(0, 0)
    snapshot(1, 5)

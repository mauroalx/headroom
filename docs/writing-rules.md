# Writing a diagnostic rule

A rule turns facts headroom already collected into verdicts. A rule in an
existing domain that uses data headroom already collects goes through a
normal pull request. A new domain or a new data source needs an accepted
[RFC](rfcs/README.md) first. Most rules need
no collector changes and fit in one pull request touching one file under
`src/rules/`.

## 1. Decide what the rule claims

Write down, before any code:

- **The production failure** in one sentence ("connections are reset under
  burst because the accept queue overflows").
- **The evidence** that proves it, by kernel interface
  (`/proc/net/netstat` `TcpExt.ListenOverflows` delta > 0).
- **The structural signal** that predicts it without traffic, if any.
- **What it cannot see** (inside a VM, without root, without a window), and
  which outcome that produces.
- **A source** for every threshold: kernel docs, a man page, vendor guidance
  or measured data. Thresholds without one will not be merged.

## 2. Pick the outcome for every case

| Situation | Outcome |
|---|---|
| Counters show drops/OOM/throttling/exhaustion during the window | `ConfirmedIssue` |
| Several signals agree but one is indirect or masked | `ProbableIssue` |
| Nothing is failing now, but the configuration fails under load | `StructuralRisk` |
| Data exists but privileges were insufficient | `PermissionDenied` (with `.unlock(...)`) |
| Needs a window, traffic, or data that was unavailable | `InsufficientData` |
| Read and within safe bounds | `Healthy` |
| Feature absent on this host | `NotApplicable` |

Never emit `Healthy` for something that was not read.

## 3. Implement

Add a struct, a `static RuleMeta`, and a `Rule` impl to the domain file, then
list it in that file's `RULES` slice. That is the only registration needed.

```rust
struct SomaxconnLow;

static SOMAXCONN: RuleMeta = RuleMeta {
    id: "NET-007",                         // DOMAIN-NNN, never reused
    domain: Domain::Net,
    title: "Kernel accept-queue ceiling",
    description: "What is checked and why it matters in production.",
    criteria: &[
        "structural_risk: net.core.somaxconn < 4096 and a listener requests more",
        "healthy: otherwise",
        "insufficient_data: sysctl unreadable",
    ],
    sources: &["/proc/sys/net/core/somaxconn", "inet_diag"],
    privileges: None,
    needs_window: false,
    references: &["https://docs.kernel.org/networking/ip-sysctl.html"],
};

impl Rule for SomaxconnLow {
    fn meta(&self) -> &'static RuleMeta {
        &SOMAXCONN
    }

    fn evaluate(&self, ctx: &Context) -> Vec<Finding> {
        let id = SOMAXCONN.id;
        let Some(max) = ctx.inventory.sysctl_u64("net.core.somaxconn") else {
            return vec![Finding::new(id, Outcome::InsufficientData, Scope::Host,
                                     "net.core.somaxconn unreadable")];
        };
        // ... decide, then attach evidence with its source:
        vec![Finding::new(id, Outcome::Healthy, Scope::Host, format!("somaxconn {max}"))
            .evidence("net.core.somaxconn", max.to_string(), "/proc/sys/net/core/somaxconn")]
    }
}
```

Guidelines:

- **Rules do no I/O.** Everything is in `Context`: `host`, `privileges`,
  `inventory` (sysctls, listeners, process table, cgroups, units, devices,
  mounts, containers), `observation` (`delta`, `rate`, `gauge` stats),
  `workloads` and `focus`. If you need new data, add it to a collector first,
  read through `Sysroot`, with parser tests.
- **Respect focus.** Use `process_in_focus` / `unit_in_focus` /
  `in_focus` from `rules/mod.rs` so `--service` and `--port` work.
- **Report blind spots.** Use `rules::unreadable(...)` for a `ReadError` and
  `rules::needs_window(...)` when `!ctx.windowed()`.
- **Remediations are suggestions.** Attach a `Remediation` with `why`,
  `side_effects`, `restart`, typed `actions` and `verify` commands. Any
  host-derived value in a command goes through `util::shell_quote`. The
  planner merges and renders actions; never format shell scripts in a rule.
- **cgroup v1 and v2.** Cgroup values arrive normalised to the v2 names.
  When a finding or verify command names a file or path, use
  `CgroupInfo::dir`, `memory_limit_file` and `memory_event_files` so v1
  hosts see their real files.
- **One finding per subject** (process, listener, unit, device). Use
  `Scope` so `review diff` can match it across runs.

## 4. Test

In the same file's `tests` module, use `rules::testkit::Kit`:

```rust
#[test]
fn somaxconn_boundaries() {
    for (v, exp) in [(4095, Outcome::StructuralRisk), (4096, Outcome::Healthy)] {
        let mut k = Kit::new();
        k.sysctl("net.core.somaxconn", &v.to_string());
        k.listener(8080, 0, 8192);
        assert_eq!(k.run(&SomaxconnLow)[0].outcome, exp, "somaxconn {v}");
    }
}
```

Cover, at minimum: each outcome the rule can produce, the threshold and
threshold ± 1, unreadable input, and an empty host. `Kit::window(secs,
counters, gauges)` builds a two-sample observation; `Kit::proc`,
`Kit::listener_proc`, `Kit::unit`, `Kit::cgroup` build the inventory.

Then make sure the test fails if you break the rule (flip a comparison and
run it): a test that cannot fail proves nothing.

For end-to-end scenarios, add or extend a fixture generator in
`tests/fixtures/` and an assertion in `tests/integration.rs`.

To run the whole tool against a fixture tree, use the hidden `--sysroot`
option: `cargo run -- --sysroot tests/fixtures/gateway-7547 inspect
--no-save`. `make fixtures` regenerates the generated scenarios; CI fails
if the result differs from what is committed.

## 5. Check and submit

```sh
make check
cargo run -- rules explain NET-007
sudo cargo run -- inspect --verbose   # on a real or virtual Linux host
```

Include that output (with `--redact`) in the pull request.

# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities **privately** through GitHub's private
vulnerability reporting ("Report a vulnerability" on the Security tab).
Do not use public issues or pull requests.

Please include:
- the affected version or commit;
- the host environment;
- the impact;
- the smallest input or host state that reproduces the problem.

Leave real hostnames, addresses and credentials out of the report.

## Supported versions

There are no releases yet. Only the latest commit on `main` receives fixes.
This section will list supported versions once releases begin.

## What counts as a vulnerability

headroom runs as root on production hosts and reads data that other users
and processes control. In scope:

- **Plan injection.** Any host-derived value (unit names, process names,
  paths, container labels) that ends up unescaped in a generated plan,
  `verify.sh`, or a printed command.
- **Writes outside the store.** Any file headroom creates or modifies
  outside its own store directory or an explicit `plan --output-dir`,
  including through symlinks.
- **Redaction leaks.** Output produced with `--redact` that still contains
  the hostname, public IP addresses, or secret-looking arguments.
- **Store exposure.** Reviews or campaign data readable by users other than
  the one who wrote them.
- **Malformed input.** Crashes, hangs or unbounded memory use caused by
  crafted `/proc` content, netlink replies or container engine responses.

Out of scope:
- findings that are wrong without a security impact (report those as bugs);
- `--redact` keeping private (RFC 1918) addresses, which is documented
  behaviour.

## What to expect

Reports will be acknowledged and fixed according to severity. This is a
small project and cannot promise fixed response times. Please allow a
reasonable time for a fix before disclosing publicly.

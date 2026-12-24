//! Small, dependency-free helpers: duration/size parsing, timestamps and
//! whitespace-separated key/value parsing shared by collectors.

use std::collections::BTreeMap;

/// Parses durations like `500ms`, `3s`, `10m`, `1h`, `2d`. A bare number is
/// seconds. Returns milliseconds. Rejects zero-length and overflowing input.
pub fn parse_duration_ms(input: &str) -> Result<u64, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty duration".into());
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    if num.is_empty() {
        return Err(format!("invalid duration {input:?}: missing number"));
    }
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid duration {input:?}: number out of range"))?;
    let mult: u64 = match unit {
        "ms" => 1,
        "" | "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        other => {
            return Err(format!(
                "invalid duration unit {other:?} (use ms, s, m, h, d)"
            ));
        }
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("duration {input:?} overflows"))
}

/// Parses byte sizes like `512K`, `100M`, `1G` (binary multiples). A bare
/// number is bytes.
pub fn parse_size_bytes(input: &str) -> Result<u64, String> {
    let s = input.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    if num.is_empty() {
        return Err(format!("invalid size {input:?}"));
    }
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid size {input:?}: number out of range"))?;
    let mult: u64 = match unit
        .to_ascii_uppercase()
        .trim_end_matches("IB")
        .trim_end_matches('B')
    {
        "" => 1,
        "K" => 1 << 10,
        "M" => 1 << 20,
        "G" => 1 << 30,
        "T" => 1 << 40,
        _ => return Err(format!("invalid size unit in {input:?} (use K, M, G, T)")),
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("size {input:?} overflows"))
}

/// Formats milliseconds as a compact human duration (`3s`, `1h05m`).
/// Single-quotes a value for POSIX shells. Every host-derived value placed
/// into a copy-paste command (names, paths) must pass through this: a
/// container or mount named `x; rm -rf ~` must stay a literal argument.
pub fn shell_quote(v: &str) -> String {
    format!("'{}'", v.replace('\'', "'\\''"))
}

pub fn fmt_duration_ms(ms: u64) -> String {
    if ms < 1_000 {
        return format!("{ms}ms");
    }
    let s = ms / 1_000;
    if s < 60 {
        let frac = (ms % 1_000) / 100;
        return if frac == 0 {
            format!("{s}s")
        } else {
            format!("{s}.{frac}s")
        };
    }
    let (h, m, sec) = (s / 3600, (s % 3600) / 60, s % 60);
    if h == 0 {
        format!("{m}m{sec:02}s")
    } else if h < 48 {
        format!("{h}h{m:02}m")
    } else {
        format!("{}d{:02}h", h / 24, h % 24)
    }
}

/// Formats a byte count with binary units.
pub fn fmt_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Formats an integer with thousands separators.
pub fn fmt_int(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Formats a rate per second compactly.
pub fn fmt_rate(r: f64) -> String {
    if r >= 100.0 {
        format!("{}/s", fmt_int(r.round() as u64))
    } else if r >= 1.0 {
        format!("{r:.1}/s")
    } else {
        format!("{r:.3}/s")
    }
}

/// Days since 1970-01-01 for a civil date (proleptic Gregorian).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Converts days since 1970-01-01 to a civil (year, month, day).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// RFC 3339 UTC timestamp with second precision.
pub fn rfc3339_utc(unix_ms: u64) -> String {
    let secs = (unix_ms / 1000) as i64;
    let (y, mo, d) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Compact sortable identifier stem: `20261224T153000Z`.
pub fn compact_utc(unix_ms: u64) -> String {
    rfc3339_utc(unix_ms).replace(['-', ':'], "")
}

/// Four random hex characters from the kernel's UUID generator, falling back
/// to clock-derived bits when unavailable (IDs are not security tokens).
pub fn short_random(root: &crate::sysroot::Sysroot) -> String {
    if root.is_host() {
        if let Ok(u) = root.read_trimmed("/proc/sys/kernel/random/uuid") {
            return u
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .take(4)
                .collect();
        }
    }
    format!("{:04x}", (root.mono_ns() ^ root.wall_unix_ms()) & 0xffff)
}

/// Parses `Key: value` / `Key value` lines (meminfo, status) into a map of
/// the first numeric token. Lines without a number are skipped.
pub fn parse_colon_numbers(text: &str) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if let Some(n) = v
            .split_whitespace()
            .next()
            .and_then(|t| t.parse::<u64>().ok())
        {
            out.insert(k.trim().to_string(), n);
        }
    }
    out
}

/// Parses an `/proc/self/status`-style field verbatim.
pub fn status_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k == key).then(|| v.trim())
    })
}

/// Parses a Linux CPU list (`0-3,8,10-11`) into the number of CPUs it names.
/// Returns `None` on malformed input or absurd ranges.
pub fn cpulist_count(list: &str) -> Option<u32> {
    let list = list.trim();
    if list.is_empty() {
        return Some(0);
    }
    let mut count: u32 = 0;
    for part in list.split(',') {
        let part = part.trim();
        let n = match part.split_once('-') {
            Some((a, b)) => {
                let (a, b): (u32, u32) = (a.parse().ok()?, b.parse().ok()?);
                if b < a || b - a > 1 << 20 {
                    return None;
                }
                b - a + 1
            }
            None => {
                part.parse::<u32>().ok()?;
                1
            }
        };
        count = count.checked_add(n)?;
    }
    Some(count)
}

#[cfg(test)]
mod tests {
    #[test]
    fn shell_quote_round_trips_through_sh() {
        // The shell must see each hostile value as one literal argument.
        for v in [
            "plain",
            "a b",
            "x; touch /nonexistent/pwned",
            "$(id)",
            "`id`",
            "it's",
            "''",
            "",
            "a\nb",
            "*",
        ] {
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("printf '%s' {}", shell_quote(v)))
                .output()
                .expect("sh");
            assert!(out.status.success(), "{v:?}");
            assert_eq!(String::from_utf8(out.stdout).unwrap(), v, "{v:?}");
        }
    }

    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration_ms("3s").unwrap(), 3000);
        assert_eq!(parse_duration_ms("500ms").unwrap(), 500);
        assert_eq!(parse_duration_ms("24h").unwrap(), 86_400_000);
        assert_eq!(parse_duration_ms("7").unwrap(), 7000);
        assert_eq!(parse_duration_ms("0s").unwrap(), 0);
        assert!(parse_duration_ms("").is_err());
        assert!(parse_duration_ms("s").is_err());
        assert!(parse_duration_ms("3x").is_err());
        assert!(parse_duration_ms("-3s").is_err());
        assert!(parse_duration_ms("99999999999999999999d").is_err());
        assert!(parse_duration_ms(&format!("{}d", u64::MAX / 86_400_000 + 1)).is_err());
        assert!(parse_duration_ms(&format!("{}d", u64::MAX / 86_400_000)).is_ok());
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size_bytes("100M").unwrap(), 100 << 20);
        assert_eq!(parse_size_bytes("1g").unwrap(), 1 << 30);
        assert_eq!(parse_size_bytes("512KiB").unwrap(), 512 << 10);
        assert_eq!(parse_size_bytes("10").unwrap(), 10);
        assert!(parse_size_bytes("M").is_err());
        assert!(parse_size_bytes("10Q").is_err());
        assert!(parse_size_bytes("17179869184T").is_err());
    }

    #[test]
    fn timestamps() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_782_400_000), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(1_798_156_800_000), "2026-12-25T00:00:00Z");
        assert_eq!(compact_utc(0), "19700101T000000Z");
    }

    #[test]
    fn cpulists() {
        assert_eq!(cpulist_count("0-3,8,10-11"), Some(7));
        assert_eq!(cpulist_count("0"), Some(1));
        assert_eq!(cpulist_count(""), Some(0));
        assert_eq!(cpulist_count("3-1"), None);
        assert_eq!(cpulist_count("a"), None);
        assert_eq!(cpulist_count("0-4294967295"), None);
    }

    #[test]
    fn formatting() {
        assert_eq!(fmt_int(14200), "14,200");
        assert_eq!(fmt_int(0), "0");
        assert_eq!(fmt_int(100), "100");
        assert_eq!(fmt_int(1000), "1,000");
        assert_eq!(fmt_bytes(1536), "1.5 KiB");
        assert_eq!(fmt_duration_ms(3000), "3s");
        assert_eq!(fmt_duration_ms(3_900_000), "1h05m");
    }
}

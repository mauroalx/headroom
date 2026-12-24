//! `--redact`: strips identifying and secret-looking data from a review so it
//! can be pasted into an issue tracker or a chat.
//!
//! Redaction operates on the serialized JSON, so every string field is
//! covered, including ones added to the model later. Removed:
//! - the hostname (wherever it appears);
//! - IP addresses that are not loopback, private, link-local, unique-local or
//!   unspecified (so `127.0.0.1:8080` and `10.0.0.5` stay readable);
//! - values of secret-looking arguments (`--password=x`, `--token x`,
//!   `API_KEY=x`) and credentials embedded in URLs (`scheme://user:pw@`).

use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::Value;

use crate::model::Review;

const HOST: &str = "<host>";
const IP: &str = "<ip>";
const SECRET: &str = "<redacted>";

const SECRET_WORDS: [&str; 10] = [
    "password",
    "passwd",
    "pass",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "credential",
    "auth",
];

pub fn redact(review: &Review) -> Result<Review, String> {
    let host = review.host.hostname.clone();
    let mut v = serde_json::to_value(review).map_err(|e| e.to_string())?;
    walk(&mut v, &host, false);
    let mut r: Review = serde_json::from_value(v)
        .map_err(|e| format!("redaction produced an invalid review: {e}"))?;
    r.host.hostname = HOST.into();
    r.redacted = true;
    Ok(r)
}

fn walk(v: &mut Value, host: &str, in_args: bool) {
    match v {
        Value::String(s) => *s = redact_str(s, host),
        Value::Array(a) => {
            // In an argument vector, a secret flag's value is the next item.
            let mut hide_next = false;
            for item in a.iter_mut() {
                if let Value::String(s) = item {
                    if in_args && hide_next {
                        *s = SECRET.into();
                        hide_next = false;
                        continue;
                    }
                    hide_next = in_args && is_secret_flag(s);
                }
                walk(item, host, in_args);
            }
        }
        Value::Object(o) => {
            for (k, item) in o.iter_mut() {
                walk(item, host, in_args || k == "cmdline" || k == "args");
            }
        }
        _ => {}
    }
}

fn is_secret_flag(tok: &str) -> bool {
    let t = tok.trim_start_matches('-').to_ascii_lowercase();
    tok.starts_with('-') && !t.contains('=') && SECRET_WORDS.iter().any(|w| t.ends_with(w))
}

/// Redacts one string.
pub fn redact_str(s: &str, host: &str) -> String {
    let mut out = s.to_string();
    if host.len() >= 3 && host != "localhost" {
        out = replace_ci(&out, host, HOST);
    }
    out = redact_url_credentials(&out);
    out = redact_secret_assignments(&out);
    redact_ips(&out)
}

fn replace_ci(s: &str, needle: &str, with: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let n = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while let Some(pos) = lower[i..].find(&n) {
        out.push_str(&s[i..i + pos]);
        out.push_str(with);
        i += pos + n.len();
    }
    out.push_str(&s[i..]);
    out
}

/// `scheme://user:pw@host` -> `scheme://<redacted>@host`.
fn redact_url_credentials(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find("://") {
        out.push_str(&rest[..p + 3]);
        rest = &rest[p + 3..];
        let end = rest
            .find(|c: char| c.is_whitespace() || c == '/')
            .unwrap_or(rest.len());
        if let Some(at) = rest[..end].rfind('@') {
            out.push_str(SECRET);
            rest = &rest[at..];
        }
    }
    out.push_str(rest);
    out
}

/// `--password=x`, `DB_PASSWORD=x`, `token: x` -> value redacted.
fn redact_secret_assignments(s: &str) -> String {
    let mut out = Vec::new();
    let tokens: Vec<&str> = s.split(' ').collect();
    let mut hide_next = false;
    for tok in tokens {
        if hide_next && !tok.is_empty() {
            out.push(SECRET.to_string());
            hide_next = false;
            continue;
        }
        if let Some(eq) = tok.find(['=', ':']) {
            let key = tok[..eq].trim_start_matches('-').to_ascii_lowercase();
            let val = &tok[eq + 1..];
            if SECRET_WORDS.iter().any(|w| key.ends_with(w)) && !key.is_empty() {
                if val.is_empty() {
                    hide_next = tok.ends_with(':');
                    out.push(tok.to_string());
                } else {
                    out.push(format!("{}{SECRET}", &tok[..=eq]));
                }
                continue;
            }
        }
        hide_next = is_secret_flag(tok);
        out.push(tok.to_string());
    }
    out.join(" ")
}

fn keep_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
}

fn keep_v6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || (seg0 & 0xfe00) == 0xfc00 // unique local
        || (seg0 & 0xffc0) == 0xfe80 // link local
        || ip.to_ipv4_mapped().is_some_and(keep_v4)
}

/// Replaces public IPv4/IPv6 literals. Candidates are maximal runs of
/// hex digits, dots and colons, validated by the standard parsers; a trailing
/// `:port` on IPv4 is preserved.
fn redact_ips(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_hexdigit() || c == b':' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_hexdigit() || b[i] == b'.' || b[i] == b':') {
                i += 1;
            }
            // Do not split identifiers like `abc123def`.
            let glued = (start > 0
                && (b[start - 1].is_ascii_alphanumeric() || b[start - 1] == b'_'))
                || (i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_'));
            let tok = &s[start..i];
            out.push_str(&if glued {
                tok.to_string()
            } else {
                redact_token(tok)
            });
        } else {
            let ch = s[i..].chars().next().unwrap_or('\u{fffd}');
            out.push(ch);
            i += ch.len_utf8().max(1);
        }
    }
    out
}

fn redact_token(tok: &str) -> String {
    let t = tok.trim_end_matches(['.', ':']);
    let tail = &tok[t.len()..];
    if let Ok(ip) = t.parse::<Ipv4Addr>() {
        return format!("{}{tail}", if keep_v4(ip) { t } else { IP });
    }
    // IPv4 with port.
    if let Some((a, port)) = t.rsplit_once(':') {
        if let (Ok(ip), true) = (
            a.parse::<Ipv4Addr>(),
            port.bytes().all(|c| c.is_ascii_digit()),
        ) {
            return format!("{}:{port}{tail}", if keep_v4(ip) { a } else { IP });
        }
    }
    if t.matches(':').count() >= 2 {
        if let Ok(ip) = t.parse::<Ipv6Addr>() {
            return format!("{}{tail}", if keep_v6(ip) { t } else { IP });
        }
    }
    tok.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ips() {
        assert_eq!(
            redact_str("from 8.8.8.8:443 and 10.0.0.5", "h"),
            "from <ip>:443 and 10.0.0.5"
        );
        assert_eq!(
            redact_str("127.0.0.1:8080 0.0.0.0", "h"),
            "127.0.0.1:8080 0.0.0.0"
        );
        assert_eq!(
            redact_str("[2001:db8::1]:80 [::1]:80 fe80::1", "h"),
            "[<ip>]:80 [::1]:80 fe80::1"
        );
        assert_eq!(redact_str("tcp [::]:7547", "h"), "tcp [::]:7547");
        assert_eq!(redact_str("::ffff:8.8.8.8", "h"), "<ip>");
        // Not addresses: versions, hex ids, times.
        assert_eq!(
            redact_str("kernel 7.0.0 id deadbeef 12:30:45 v1.2.3.4x", "h"),
            "kernel 7.0.0 id deadbeef 12:30:45 v1.2.3.4x"
        );
        assert_eq!(redact_str("ends with 1.1.1.1.", "h"), "ends with <ip>.");
    }

    #[test]
    fn hostname_case_insensitive() {
        assert_eq!(
            redact_str("prod-db-01.example and PROD-DB-01", "prod-db-01"),
            "<host>.example and <host>"
        );
        assert_eq!(
            redact_str("ab cd", "ab"),
            "ab cd",
            "too short to redact safely"
        );
    }

    #[test]
    fn secrets() {
        assert_eq!(
            redact_str("app --password=hunter2 --port=80", "h"),
            "app --password=<redacted> --port=80"
        );
        assert_eq!(
            redact_str("app --token abc --x y", "h"),
            "app --token <redacted> --x y"
        );
        assert_eq!(
            redact_str("DB_PASSWORD=x API_KEY=y", "h"),
            "DB_PASSWORD=<redacted> API_KEY=<redacted>"
        );
        assert_eq!(
            redact_str("postgres://u:pw@10.0.0.1/db", "h"),
            "postgres://<redacted>@10.0.0.1/db"
        );
        assert_eq!(
            redact_str("http://example.com/a@b", "h"),
            "http://example.com/a@b"
        );
    }

    #[test]
    fn arg_vectors() {
        let mut v = serde_json::json!({"cmdline": ["redis-server", "--requirepass", "s3cr3t", "--port", "6379"]});
        walk(&mut v, "h", false);
        assert_eq!(v["cmdline"][2], SECRET, "redis --requirepass value");
        assert_eq!(v["cmdline"][4], "6379");
        let mut v =
            serde_json::json!({"cmdline": ["app", "--db-password", "s3cr3t", "--port", "6379"]});
        walk(&mut v, "h", false);
        assert_eq!(v["cmdline"][2], SECRET);
        assert_eq!(v["cmdline"][4], "6379");
    }
}

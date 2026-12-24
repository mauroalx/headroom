//! Pressure Stall Information: `/proc/pressure/{cpu,memory,io}`.

use crate::model::Sample;
use crate::sysroot::Sysroot;

pub const RESOURCES: [&str; 3] = ["cpu", "memory", "io"];

/// One PSI line (`some` or `full`).
#[derive(Debug, Clone, PartialEq)]
pub struct PsiLine {
    pub kind: String,
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
    /// Cumulative stall time in microseconds.
    pub total_us: u64,
}

pub fn parse(text: &str) -> Vec<PsiLine> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(kind) = it.next() else { continue };
        if kind != "some" && kind != "full" {
            continue;
        }
        let mut l = PsiLine {
            kind: kind.to_string(),
            avg10: f64::NAN,
            avg60: f64::NAN,
            avg300: f64::NAN,
            total_us: 0,
        };
        let mut have_total = false;
        for tok in it {
            let Some((k, v)) = tok.split_once('=') else {
                continue;
            };
            match k {
                "avg10" => l.avg10 = v.parse().unwrap_or(f64::NAN),
                "avg60" => l.avg60 = v.parse().unwrap_or(f64::NAN),
                "avg300" => l.avg300 = v.parse().unwrap_or(f64::NAN),
                "total" => {
                    if let Ok(t) = v.parse() {
                        l.total_us = t;
                        have_total = true;
                    }
                }
                _ => {}
            }
        }
        if have_total && l.avg10.is_finite() && l.avg60.is_finite() && l.avg300.is_finite() {
            out.push(l);
        }
    }
    out
}

pub fn sample(root: &Sysroot, s: &mut Sample) {
    for res in RESOURCES {
        let path = format!("/proc/pressure/{res}");
        match root.read(&path) {
            Ok(text) => {
                for l in parse(&text) {
                    let p = format!("psi.{res}.{}", l.kind);
                    s.gauges.insert(format!("{p}.avg10"), l.avg10);
                    s.gauges.insert(format!("{p}.avg60"), l.avg60);
                    s.gauges.insert(format!("{p}.avg300"), l.avg300);
                    s.counters.insert(format!("{p}.total"), l.total_us);
                }
            }
            Err(e) => {
                s.unavailable.insert(path, e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_some_and_full() {
        let t = "some avg10=1.50 avg60=0.20 avg300=0.00 total=123456\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=7\n";
        let l = parse(t);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].avg10, 1.5);
        assert_eq!(l[0].total_us, 123_456);
        assert_eq!(l[1].kind, "full");
    }

    #[test]
    fn malformed_lines_are_dropped_not_zeroed() {
        assert!(parse("some avg10=x avg60=0 avg300=0 total=1\n").is_empty());
        assert!(parse("some avg10=0 avg60=0 avg300=0\n").is_empty());
        assert!(parse("").is_empty());
    }
}

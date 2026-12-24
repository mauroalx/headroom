//! Terminal styling: ANSI colors with text badges, so meaning never depends
//! on color alone. Colors are off when `NO_COLOR` is set, when stdout is not
//! a terminal, or with `--color never`.

use crate::model::Outcome;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy)]
pub struct Style {
    pub color: bool,
}

#[derive(Debug, Clone, Copy)]
pub enum Tone {
    Green,
    Red,
    Amber,
    Orange,
    Blue,
    Dim,
    Bold,
}

impl Style {
    pub fn detect(choice: ColorChoice) -> Style {
        let color = match choice {
            ColorChoice::Always => true,
            ColorChoice::Never => false,
            ColorChoice::Auto => {
                std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
                    // SAFETY: isatty only inspects the descriptor.
                    && unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1
                    && std::env::var("TERM").map_or(true, |t| t != "dumb")
            }
        };
        Style { color }
    }

    pub fn paint(&self, tone: Tone, text: &str) -> String {
        if !self.color {
            return text.to_string();
        }
        let code = match tone {
            Tone::Green => "32",
            Tone::Red => "1;31",
            Tone::Amber => "33",
            Tone::Orange => "38;5;208",
            Tone::Blue => "36",
            Tone::Dim => "2",
            Tone::Bold => "1",
        };
        format!("\x1b[{code}m{text}\x1b[0m")
    }
}

/// Symbol, badge and tone for an outcome.
pub fn badge(o: Outcome) -> (&'static str, &'static str, Tone) {
    match o {
        Outcome::ConfirmedIssue => ("✗", "[FAIL]", Tone::Red),
        Outcome::ProbableIssue => ("✗", "[PROBABLE]", Tone::Red),
        Outcome::StructuralRisk => ("▲", "[RISK]", Tone::Amber),
        Outcome::PermissionDenied => ("⚠", "[PERM]", Tone::Orange),
        Outcome::InsufficientData => ("⚠", "[LIMITED]", Tone::Orange),
        Outcome::Healthy => ("✓", "[OK]", Tone::Green),
        Outcome::NotApplicable => ("-", "[N/A]", Tone::Dim),
    }
}

pub fn info_badge() -> (&'static str, &'static str, Tone) {
    ("ℹ", "[INFO]", Tone::Blue)
}

/// Removes terminal control characters from untrusted text (process names,
/// unit names, interface names) before printing it.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() && c != '\n' { '?' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_when_disabled_and_badges_always_present() {
        let s = Style { color: false };
        assert_eq!(s.paint(Tone::Red, "x"), "x");
        let c = Style { color: true };
        assert_eq!(c.paint(Tone::Orange, "x"), "\x1b[38;5;208mx\x1b[0m");
        for o in Outcome::ALL {
            assert!(badge(o).1.starts_with('['));
        }
    }

    #[test]
    fn strips_escape_sequences() {
        assert_eq!(clean("evil\x1b[2Jname\r"), "evil?[2Jname?");
    }
}

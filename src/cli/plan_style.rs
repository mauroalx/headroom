//! Terminal presentation of a remediation plan.
//!
//! The planner renders plain text: that text is the contract for
//! `PLAN.txt`, pipes and `--color never`. Here it is decorated for a
//! terminal, line by line, without changing its content: step headers,
//! section headings, commands, file contents and risks get distinct
//! colors. With colors off the input is returned unchanged.

use super::style::{Style, Tone};

const HEADINGS: [&str; 6] = [
    "Why this matters:",
    "Side effects & risks:",
    "What to do:",
    "Verify:",
    "Revert:",
    "Finding:",
];

/// Decorates a rendered plan for the terminal.
pub fn colorize(text: &str, st: &Style) -> String {
    if !st.color {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + text.len() / 4);
    let mut in_heredoc = false;
    let mut in_code = false;
    for line in text.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        let trimmed = body.trim_start();
        let indent = &body[..body.len() - trimmed.len()];

        if in_heredoc {
            if trimmed == "EOF" {
                in_heredoc = false;
                out.push_str(&st.paint(Tone::Dim, body));
            } else {
                // File content to be written: shown as data, not as prose.
                out.push_str(indent);
                out.push_str(&st.paint(Tone::Blue, trimmed));
            }
            out.push_str(nl);
            continue;
        }

        if let Some(rest) = body.strip_prefix("━━ ") {
            out.push_str(&step_header(rest, st));
        } else if body.starts_with("Remediation blueprint for review") {
            out.push_str(&st.paint(Tone::Bold, body));
        } else if let Some(cmd) = trimmed.strip_prefix("$ ") {
            out.push_str(indent);
            out.push_str(&st.paint(Tone::Dim, "$ "));
            out.push_str(&command(cmd, st));
            in_heredoc = cmd.contains("<<'EOF'");
        } else if let Some(h) = HEADINGS.iter().find(|h| body.starts_with(**h)) {
            out.push_str(&heading_line(body, h, st));
        } else if body.ends_with(':') && !body.starts_with(' ') && !body.is_empty() {
            // Other section titles ("Findings without an automatic plan
            // (investigate manually):", "After applying, ...:").
            out.push_str(&st.paint(Tone::Bold, body));
        } else {
            out.push_str(&prose(body, &mut in_code, st));
        }
        out.push_str(nl);
    }
    out
}

/// `Step 3. Summary [RULE-ID]`, or a consolidated-file header.
fn step_header(rest: &str, st: &Style) -> String {
    let bar = st.paint(Tone::Blue, "━━ ");
    if let Some(after) = rest.strip_prefix("Step ") {
        if let Some((num, tail)) = after.split_once(". ") {
            let (summary, rule) = match tail.rsplit_once(" [") {
                Some((s, r)) if r.ends_with(']') => (s, Some(r)),
                _ => (tail, None),
            };
            let mut s = format!(
                "{bar}{} {}",
                st.paint(Tone::Blue, &format!("Step {num}.")),
                st.paint(Tone::Bold, summary)
            );
            if let Some(r) = rule {
                s.push(' ');
                s.push_str(&st.paint(Tone::Dim, &format!("[{r}")));
            }
            return s;
        }
    }
    format!("{bar}{}", st.paint(Tone::Bold, rest))
}

/// A heading, and for `Finding:` the outcome word in color.
fn heading_line(body: &str, heading: &str, st: &Style) -> String {
    let rest = &body[heading.len()..];
    let mut s = st.paint(Tone::Bold, heading);
    if heading == "Finding:" {
        let tone_for = |o: &str| match o {
            "confirmed" | "probable" => Some(Tone::Red),
            "structural risk" => Some(Tone::Amber),
            _ => None,
        };
        if let Some((text, outcome)) = rest.rsplit_once(" (") {
            let word = outcome.trim_end_matches(')');
            if let Some(t) = tone_for(word) {
                s.push_str(text);
                s.push_str(" (");
                s.push_str(&st.paint(t, word));
                s.push(')');
                return s;
            }
        }
    }
    s.push_str(rest);
    s
}

/// A shell command; a trailing `# comment` is dimmed.
fn command(cmd: &str, st: &Style) -> String {
    match cmd.split_once("   # ") {
        Some((c, comment)) => format!(
            "{}{}",
            st.paint(Tone::Green, c),
            st.paint(Tone::Dim, &format!("   # {comment}"))
        ),
        None => st.paint(Tone::Green, cmd),
    }
}

/// Prose: inline `code` spans in green (backticks dropped; a span may
/// continue on the next wrapped line), `[RISK]` in amber, the
/// `Application:` label dimmed.
fn prose(body: &str, in_code: &mut bool, st: &Style) -> String {
    let mut s = String::new();
    let mut text = body;
    if let Some(i) = text
        .find("- Application: ")
        .filter(|i| text[..*i].trim().is_empty())
    {
        s.push_str(&text[..i + 2]);
        s.push_str(&st.paint(Tone::Dim, "Application:"));
        s.push(' ');
        text = &text[i + "- Application: ".len()..];
    }
    // Leading indentation of a wrapped continuation stays uncolored.
    let trimmed = text.trim_start();
    s.push_str(&text[..text.len() - trimmed.len()]);
    for (i, part) in trimmed.split('`').enumerate() {
        if i > 0 {
            *in_code = !*in_code;
        }
        if part.is_empty() {
            continue;
        }
        if *in_code {
            s.push_str(&st.paint(Tone::Green, part));
        } else {
            s.push_str(&risk(part, st));
        }
    }
    s
}

fn risk(text: &str, st: &Style) -> String {
    let marked = st.paint(Tone::Amber, "[RISK]");
    text.replace("[RISK]", &marked)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAN: &str = "Remediation blueprint for review X\n\n\
━━ Step 2. Make rotation keep up in /etc/logrotate.d/rsyslog [LOG-005]\n\
Finding: /var/log/syslog: holds 9 GiB (confirmed)\n\n\
Side effects & risks:\n  - [RISK] Rotating deletes old log data.\n\n\
What to do:\n  - Application: Run `sudo logrotate -d\n      '/etc/x'` first.\n\n\
Verify:\n  $ df -h '/var/log'\n\
  $ sudo tee /etc/sysctl.d/95-headroom.conf >/dev/null <<'EOF'\n  net.core.somaxconn = 4096\n  EOF\n\
  $ sudo logrotate -d /etc/logrotate.d/headroom   # dry run, changes nothing\n";

    #[test]
    fn plain_text_is_untouched_without_color() {
        assert_eq!(colorize(PLAN, &Style { color: false }), PLAN);
    }

    #[test]
    fn colors_only_add_escapes() {
        let c = colorize(PLAN, &Style { color: true });
        // Removing the escape sequences and the dropped backticks gives the
        // plain text back: nothing is reworded or lost.
        let strip = |s: &str| {
            let mut out = String::new();
            let mut it = s.chars().peekable();
            while let Some(ch) = it.next() {
                if ch == '\x1b' {
                    for n in it.by_ref() {
                        if n == 'm' {
                            break;
                        }
                    }
                } else {
                    out.push(ch);
                }
            }
            out
        };
        assert_eq!(strip(&c), PLAN.replace('`', ""));
        assert!(c.contains("\x1b[1;31mconfirmed\x1b[0m"), "outcome colored");
        assert!(c.contains("\x1b[33m[RISK]\x1b[0m"), "risk colored");
        assert!(
            c.contains("\x1b[32mdf -h '/var/log'\x1b[0m"),
            "command colored"
        );
        assert!(
            c.contains("\x1b[36mnet.core.somaxconn = 4096\x1b[0m"),
            "file content colored"
        );
        // A code span wrapped onto the next line stays green there.
        assert!(c.contains("\x1b[32m'/etc/x'\x1b[0m"), "{c}");
        assert!(c.contains("\x1b[2m   # dry run, changes nothing\x1b[0m"));
    }
}

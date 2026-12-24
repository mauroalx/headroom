//! Command-line interface: argument parsing, command dispatch and output.

mod plan_style;
pub mod render;
pub mod style;
pub mod uninstall;
mod update;
pub mod watch;

use std::io::Write as _;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::engine::campaign::{self, NoSink, RunSpec, Source};
use crate::engine::{diff, planner, registry};
use crate::model::{Focus, Review, ReviewMode};
use crate::store::{self, Store};
use crate::util;
use style::{ColorChoice, Style};

/// Exit codes.
pub const EXIT_OK: u8 = 0;
pub const EXIT_ERROR: u8 = 1;

const AFTER_HELP: &str = "headroom is read-only: it never changes kernel, systemd or application settings.\n\
Run without sudo first to see what is visible to an ordinary user, then with sudo for full coverage.";

#[derive(Parser, Debug)]
#[command(
    name = "headroom",
    version,
    about = "Evidence-based Linux production-readiness and performance diagnostics",
    after_help = AFTER_HELP,
    propagate_version = true
)]
pub struct Cli {
    /// When to use colors (also honours NO_COLOR).
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto, global = true)]
    pub color: ColorChoice,

    /// Read a recorded snapshot tree instead of the live host (testing).
    #[arg(long, global = true, hide = true, value_name = "DIR")]
    pub sysroot: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Inspect this host now: discovery plus a short observation window.
    Inspect(InspectArgs),
    /// Run a long, low-overhead observation campaign.
    Watch(WatchCmd),
    /// List stored reviews.
    Reviews {
        /// Print the list as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show or compare stored reviews.
    #[command(subcommand)]
    Review(ReviewCmd),
    /// Print a copy-paste remediation blueprint for a review.
    Plan(PlanArgs),
    /// Browse the built-in diagnostic rules.
    #[command(subcommand)]
    Rules(RulesCmd),
    /// Delete stored reviews and finished campaigns (asks first).
    Flush(FlushArgs),
    /// Remove this headroom binary, and with --purge its stored data.
    Uninstall(UninstallArgs),
    /// Check for a newer release and install it (verified before use).
    Update(UpdateArgs),
}

#[derive(Args, Debug)]
pub struct UpdateArgs {
    /// Install this version instead of the latest (newer or older).
    #[arg(long, value_name = "X.Y.Z")]
    pub to: Option<String>,
    /// Only report what would be installed.
    #[arg(long)]
    pub check: bool,
    /// Do not ask for confirmation (required when stdin is not a terminal).
    #[arg(long, short)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct UninstallArgs {
    /// Also remove the store this invocation uses (stops running campaigns).
    #[arg(long)]
    pub purge: bool,
    /// Do not ask for confirmation (required when stdin is not a terminal).
    #[arg(long, short)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct FlushArgs {
    /// Only delete reviews and campaigns older than this, e.g. `30d`.
    #[arg(long, value_name = "DURATION", conflicts_with = "all")]
    pub older_than: Option<String>,
    /// Also stop running campaigns, then delete everything.
    #[arg(long)]
    pub all: bool,
    /// Do not ask for confirmation (required when stdin is not a terminal).
    #[arg(long, short)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct FocusArgs {
    /// Focus on one systemd unit (e.g. `api.service`).
    #[arg(long, value_name = "UNIT")]
    pub service: Option<String>,
    /// Focus on one listening TCP port.
    #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
    pub port: Option<u16>,
}

impl FocusArgs {
    fn focus(&self) -> Result<Focus, String> {
        if let Some(s) = &self.service {
            if s.is_empty() || s.len() > 255 || s.chars().any(|c| c.is_control() || c == '/') {
                return Err(format!("invalid --service {s:?}"));
            }
        }
        Ok(Focus {
            service: self.service.clone(),
            port: self.port,
        })
    }
}

#[derive(Args, Debug)]
pub struct InspectArgs {
    /// Observation window between the two samples (1s..10m).
    #[arg(
        long,
        default_value = "3s",
        value_name = "DURATION",
        conflicts_with = "instant"
    )]
    pub window: String,
    /// Single snapshot, no observation window (rates and drops not measured).
    #[arg(long)]
    pub instant: bool,
    #[command(flatten)]
    pub focus: FocusArgs,
    /// Print the review as JSON.
    #[arg(long)]
    pub json: bool,
    /// Remove hostnames, public IPs and secret-looking values from the output.
    #[arg(long)]
    pub redact: bool,
    /// Show every finding, all evidence and not-applicable checks.
    #[arg(long, short)]
    pub verbose: bool,
    /// Do not save the review.
    #[arg(long)]
    pub no_save: bool,
    /// Label stored with the review.
    #[arg(long, value_name = "LABEL")]
    pub tag: Option<String>,
}

#[derive(Args, Debug)]
#[command(args_conflicts_with_subcommands = true)]
pub struct WatchCmd {
    #[command(subcommand)]
    pub action: Option<WatchAction>,
    #[command(flatten)]
    pub run: WatchRunArgs,
}

#[derive(Args, Debug)]
pub struct WatchRunArgs {
    /// Total campaign duration (10s..30d), e.g. `1h`, `24h`.
    #[arg(long, default_value = "1h", value_name = "DURATION")]
    pub duration: String,
    /// Time between samples (1s..1h).
    #[arg(long, default_value = "10s", value_name = "DURATION")]
    pub interval: String,
    /// Run in the background; use `watch status` / `watch stop`.
    #[arg(long)]
    pub detach: bool,
    /// Upper bound for stored raw samples (1M..10G).
    #[arg(long, default_value = "100M", value_name = "SIZE")]
    pub max_storage: String,
    /// Label stored with the review.
    #[arg(long, value_name = "LABEL")]
    pub tag: Option<String>,
    #[command(flatten)]
    pub focus: FocusArgs,
}

#[derive(Subcommand, Debug)]
pub enum WatchAction {
    /// Show campaigns and their progress.
    Status,
    /// Stop a running campaign and produce its review.
    Stop {
        /// Campaign id (defaults to the only running campaign).
        id: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ReviewCmd {
    /// Display a stored review (`latest` for the newest).
    Show {
        /// Review ID, unique prefix or suffix, or `latest`.
        id: String,
        /// Print the review as JSON.
        #[arg(long)]
        json: bool,
        /// Remove hostnames, public IPs and secret-looking values from the output.
        #[arg(long)]
        redact: bool,
        /// Show every finding, all evidence and not-applicable checks.
        #[arg(long, short)]
        verbose: bool,
    },
    /// Compare two reviews (before → after).
    Diff {
        /// The earlier review (ID, prefix, suffix or `latest`).
        before: String,
        /// The later review (ID, prefix, suffix or `latest`).
        after: String,
        /// Print the comparison as JSON.
        #[arg(long)]
        json: bool,
        /// Also list findings whose outcome did not change.
        #[arg(long, short)]
        verbose: bool,
    },
}

#[derive(Args, Debug)]
pub struct PlanArgs {
    /// Review ID, unique prefix or suffix, or `latest`.
    pub id: String,
    /// Also write config snippets and a read-only verify script here
    /// (never touches /etc). Must not exist or be empty.
    #[arg(long, value_name = "DIR")]
    pub output_dir: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum RulesCmd {
    /// List all rules.
    List {
        /// Print the catalogue as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Explain one rule in detail.
    Explain {
        /// Rule ID, e.g. `NET-001` (case-insensitive).
        id: String,
        /// Print the rule as JSON.
        #[arg(long)]
        json: bool,
    },
}

pub(crate) fn out(text: &str) -> Result<(), String> {
    let mut so = std::io::stdout().lock();
    match so.write_all(text.as_bytes()).and_then(|_| so.flush()) {
        // A closed pipe (`| head`) is not an error worth reporting.
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        r => r.map_err(|e| format!("stdout: {e}")),
    }
}

fn json<T: serde::Serialize>(v: &T) -> Result<(), String> {
    let mut s = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    s.push('\n');
    out(&s)
}

pub(crate) fn euid_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

fn store_for_write() -> Result<Store, String> {
    Store::open(store::default_dir(euid_root())?)
}

fn store_for_read() -> Result<Store, String> {
    Store::existing(store::default_dir(euid_root())?)
}

fn duration_in(name: &str, v: &str, min: u64, max: u64) -> Result<u64, String> {
    let ms = util::parse_duration_ms(v).map_err(|e| format!("--{name}: {e}"))?;
    if ms < min || ms > max {
        return Err(format!(
            "--{name} must be between {} and {}",
            util::fmt_duration_ms(min),
            util::fmt_duration_ms(max)
        ));
    }
    Ok(ms)
}

fn check_tag(tag: &Option<String>) -> Result<(), String> {
    match tag {
        Some(t) if t.is_empty() || t.len() > 64 || t.chars().any(char::is_control) => {
            Err("--tag must be 1..64 printable characters".into())
        }
        _ => Ok(()),
    }
}

pub fn run(cli: Cli) -> Result<u8, String> {
    // The update notice is for people at a terminal running a real host
    // inspection or browsing results: never for JSON, fixtures, or the
    // update and removal commands themselves.
    let json = match &cli.command {
        Command::Inspect(a) => a.json,
        Command::Reviews { json } => *json,
        Command::Review(ReviewCmd::Show { json, .. })
        | Command::Review(ReviewCmd::Diff { json, .. }) => *json,
        Command::Rules(RulesCmd::List { json })
        | Command::Rules(RulesCmd::Explain { json, .. }) => *json,
        _ => false,
    };
    let notify = cli.sysroot.is_none()
        && !matches!(
            cli.command,
            Command::Update(_) | Command::Uninstall(_) | Command::Flush(_)
        );
    let res = run_command(cli);
    if notify && matches!(res, Ok(EXIT_OK)) {
        update::notice(json);
    }
    res
}

fn run_command(cli: Cli) -> Result<u8, String> {
    let st = Style::detect(cli.color);
    match cli.command {
        Command::Inspect(a) => inspect(&cli.sysroot, a, &st),
        Command::Watch(w) => watch_cmd(&cli.sysroot, w, &st),
        Command::Reviews { json: as_json } => {
            let store = store_for_read()?;
            let list = store.list()?;
            if as_json {
                let v: Vec<_> = list
                    .iter()
                    .map(|(id, h)| match h {
                        Ok(h) => serde_json::json!({"id": id, "review": h}),
                        Err(e) => serde_json::json!({"id": id, "error": e}),
                    })
                    .collect();
                json(&v)?;
            } else {
                out(&render::reviews(&list, &st))?;
            }
            Ok(EXIT_OK)
        }
        Command::Review(ReviewCmd::Show {
            id,
            json: as_json,
            redact,
            verbose,
        }) => {
            let mut r = store_for_read()?.load(&id)?;
            if redact {
                r = crate::redact::redact(&r)?;
            }
            if as_json {
                json(&r)?;
            } else {
                out(&render::review(&r, &st, verbose))?;
                out(&render::footer(&r, false, &st))?;
            }
            Ok(EXIT_OK)
        }
        Command::Review(ReviewCmd::Diff {
            before,
            after,
            json: as_json,
            verbose,
        }) => {
            let store = store_for_read()?;
            let (a, b) = (store.load(&before)?, store.load(&after)?);
            if a.id == b.id {
                return Err(format!("both arguments resolve to review {}", a.id));
            }
            let d = diff::diff(&a, &b);
            if as_json {
                json(&d)?
            } else {
                out(&render::diff(&d, &st, verbose))?
            }
            Ok(EXIT_OK)
        }
        Command::Plan(a) => plan(a, &st),
        Command::Flush(a) => flush(a),
        Command::Uninstall(a) => uninstall::run(a),
        Command::Update(a) => update::run(a),
        Command::Rules(RulesCmd::List { json: as_json }) => {
            if as_json {
                let v: Vec<_> = registry::all().iter().map(|r| r.meta()).collect();
                json(&v)?;
            } else {
                out(&render::rules_list(&st))?;
            }
            Ok(EXIT_OK)
        }
        Command::Rules(RulesCmd::Explain { id, json: as_json }) => {
            let r = registry::find(&id)
                .ok_or_else(|| format!("unknown rule {id:?} (see `headroom rules list`)"))?;
            if as_json {
                json(r.meta())?
            } else {
                out(&render::rule_explain(r.meta(), &st))?
            }
            Ok(EXIT_OK)
        }
    }
}

fn inspect(sysroot: &Option<PathBuf>, a: InspectArgs, st: &Style) -> Result<u8, String> {
    check_tag(&a.tag)?;
    let window = if a.instant {
        0
    } else {
        duration_in("window", &a.window, 1_000, 600_000)?
    };
    let source = Source::open(sysroot.as_deref())?;
    // Open the store first so a storage problem is reported before waiting
    // for the observation window.
    let store = if a.no_save {
        None
    } else {
        Some(store_for_write()?)
    };
    let spec = RunSpec {
        mode: if a.instant {
            ReviewMode::Instant
        } else {
            ReviewMode::Inspect
        },
        duration_ms: window,
        interval_ms: window,
        focus: a.focus.focus()?,
        tag: a.tag.clone(),
        inventory: Default::default(),
        id: None,
    };
    if !a.json && window > 0 && matches!(source, Source::Host(_)) {
        eprintln!("Observing for {}…", util::fmt_duration_ms(window));
    }
    campaign::install_stop_handlers();
    let mut res = campaign::run(&source, &spec, &mut NoSink)?;
    let saved = match &store {
        Some(s) => {
            let n = s.save(&mut res)?;
            res.overhead.storage_bytes = n;
            true
        }
        None => false,
    };
    let shown: Review = if a.redact {
        crate::redact::redact(&res)?
    } else {
        res
    };
    if a.json {
        json(&shown)?;
    } else {
        out(&render::review(&shown, st, a.verbose))?;
        out(&render::footer(&shown, saved, st))?;
    }
    Ok(EXIT_OK)
}

fn watch_cmd(sysroot: &Option<PathBuf>, w: WatchCmd, st: &Style) -> Result<u8, String> {
    match w.action {
        Some(WatchAction::Status) => {
            let store = store_for_read()?;
            let list = watch::list(&store)?;
            if list.is_empty() {
                out("No campaigns. Start one with `headroom watch --duration 1h`.\n")?;
                return Ok(EXIT_OK);
            }
            let mut s = format!(
                "{:<22} {:<9} {:>8} {:>10} {:>8} {:>10}  REVIEW / NOTE\n",
                "ID", "STATUS", "PID", "PROGRESS", "SAMPLES", "STORAGE"
            );
            let now = crate::sysroot::Sysroot::host().wall_unix_ms();
            for (id, c) in list {
                match c {
                    Ok(c) => {
                        let (status, note) = match c.status {
                            watch::Status::Running if watch::owner_alive(&c) => ("running", c.tag.clone().unwrap_or_default()),
                            watch::Status::Running => ("stale", "owner process is gone; `headroom watch stop` concludes it from its stored samples".to_string()),
                            watch::Status::Finished => ("finished", c.review_id.clone().unwrap_or_default()),
                            watch::Status::Failed => ("failed", c.error.clone().unwrap_or_default()),
                        };
                        let elapsed = now.saturating_sub(c.started_unix_ms).min(c.duration_ms);
                        let progress = if c.status == watch::Status::Running {
                            format!(
                                "{:.0}%",
                                elapsed as f64 * 100.0 / c.duration_ms.max(1) as f64
                            )
                        } else {
                            "-".into()
                        };
                        let status = match status {
                            "running" => st.paint(style::Tone::Green, &format!("{status:<9}")),
                            "finished" => format!("{status:<9}"),
                            _ => st.paint(style::Tone::Orange, &format!("{status:<9}")),
                        };
                        s.push_str(&format!(
                            "{:<22} {} {:>8} {:>10} {:>8} {:>10}  {}{}\n",
                            id,
                            status,
                            c.pid,
                            progress,
                            c.samples,
                            util::fmt_bytes(c.storage_bytes),
                            style::clean(&note),
                            if c.storage_capped {
                                " (storage cap reached)"
                            } else {
                                ""
                            }
                        ));
                    }
                    Err(e) => s.push_str(&format!(
                        "{id:<22} {}\n",
                        st.paint(style::Tone::Red, &format!("unreadable: {e}"))
                    )),
                }
            }
            out(&s)?;
            Ok(EXIT_OK)
        }
        Some(WatchAction::Stop { id }) => {
            let store = store_for_read()?;
            match watch::stop(&store, id.as_deref())? {
                watch::StopResult::Stopped(r) => out(&format!(
                    "Campaign stopped. Review saved: {r}\nNext: headroom review show {r}\n"
                ))?,
                watch::StopResult::Recovered(r) => out(&format!(
                    "The campaign process had already exited; review {r} was rebuilt from its stored samples.\nNext: headroom review show {r}\n"
                ))?,
                watch::StopResult::AlreadyDone(r) => out(&format!(
                    "Campaign is not running{}.\n",
                    r.map(|r| format!("; its review is {r}"))
                        .unwrap_or_default()
                ))?,
            }
            Ok(EXIT_OK)
        }
        None => {
            let r = w.run;
            check_tag(&r.tag)?;
            let duration = duration_in("duration", &r.duration, 10_000, 30 * 86_400_000)?;
            let interval = duration_in("interval", &r.interval, 1_000, 3_600_000)?;
            if interval > duration {
                return Err("--interval must not exceed --duration".into());
            }
            let max_storage = util::parse_size_bytes(&r.max_storage)
                .map_err(|e| format!("--max-storage: {e}"))?;
            if !(1 << 20..=10 << 30).contains(&max_storage) {
                return Err("--max-storage must be between 1M and 10G".into());
            }
            let source = Source::open(sysroot.as_deref())?;
            let store = store_for_write()?;
            let mut args = watch::WatchArgs {
                spec: RunSpec {
                    mode: ReviewMode::Watch,
                    duration_ms: duration,
                    interval_ms: interval,
                    focus: r.focus.focus()?,
                    tag: r.tag.clone(),
                    inventory: Default::default(),
                    id: None,
                },
                max_storage,
                detach: r.detach,
            };
            let (id, paths) = watch::prepare(&store, &mut args)?;
            if args.detach {
                let pid = watch::detach(&store, &source, &args, paths)?;
                out(&format!(
                    "Campaign {id} running in the background (pid {pid}) for {}.\n  headroom watch status\n  headroom watch stop {id}\n",
                    util::fmt_duration_ms(duration)
                ))?;
                return Ok(EXIT_OK);
            }
            eprintln!(
                "Campaign {id}: sampling every {} for {} (Ctrl-C stops early and still saves the review)…",
                util::fmt_duration_ms(interval),
                util::fmt_duration_ms(duration)
            );
            let review = watch::run_campaign(&store, &source, &args)?;
            out(&render::review(&review, st, false))?;
            out(&render::footer(&review, true, st))?;
            Ok(EXIT_OK)
        }
    }
}

fn plan(a: PlanArgs, st: &Style) -> Result<u8, String> {
    let r = store_for_read()?.load(&a.id)?;
    let p = planner::build(&r);
    let text = planner::render(&r, &p);
    if let Some(dir) = &a.output_dir {
        // Never mix generated files into an existing tree.
        match std::fs::read_dir(dir) {
            Ok(mut it) => {
                if it.next().is_some() {
                    return Err(format!("{} exists and is not empty", dir.display()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        }
        // Files get the plain text; only the terminal gets colors.
        let files = p.write_to(dir, &text)?;
        out(&plan_style::colorize(&text, st))?;
        let mut s = format!(
            "\nWrote {} file(s) to {} (nothing was installed):\n",
            files.len(),
            dir.display()
        );
        for f in files {
            s.push_str(&format!("  {f}\n"));
        }
        out(&s)?;
    } else {
        out(&plan_style::colorize(&text, st))?;
    }
    Ok(EXIT_OK)
}

/// Whether a confirmation answer means yes (`y` or `yes`, any case).
fn confirmed(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Asks on stderr and reads one line from stdin. `Ok(false)` on anything
/// but yes, including end of input. Refuses without a terminal so that a
/// deletion never depends on whatever happens to be piped in.
pub(crate) fn ask(question: &str) -> Result<bool, String> {
    // SAFETY: isatty only inspects the descriptor.
    if unsafe { libc::isatty(0) } != 1 {
        return Err(
            "standard input is not a terminal; pass --yes to confirm non-interactively".into(),
        );
    }
    eprint!("{question} [y/N] ");
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the answer: {e}"))?;
    Ok(confirmed(&line))
}

fn flush(a: FlushArgs) -> Result<u8, String> {
    let dir = store::default_dir(euid_root())?;
    match store::presence(&dir) {
        store::Presence::Present => {}
        store::Presence::Absent => {
            out(&format!(
                "Nothing to delete: no store in {} ({}).\n",
                dir.display(),
                store::other_store_hint()
            ))?;
            return Ok(EXIT_OK);
        }
        store::Presence::Inaccessible(e) => return Err(store::inaccessible(&dir, &e)),
    }
    let store = Store::existing(dir)?;
    let cutoff = match &a.older_than {
        Some(v) => {
            let age = duration_in("older-than", v, 1_000, 3650 * 86_400_000)?;
            Some(
                crate::sysroot::Sysroot::host()
                    .wall_unix_ms()
                    .saturating_sub(age),
            )
        }
        None => None,
    };
    let keep = |_: &str, state: Option<&str>| !a.all && watch::keep_on_flush(state);
    let plan = store.flush_plan(cutoff, &keep)?;
    let running = if a.all {
        watch::running_campaigns(&store)?
    } else {
        Vec::new()
    };
    let mut summary = format!(
        "Store: {}\nTo delete: {} review(s), {} campaign(s), {} stored\n",
        store.dir().display(),
        plan.reviews.len(),
        plan.campaigns.len(),
        util::fmt_bytes(plan.bytes)
    );
    if !running.is_empty() {
        summary.push_str(&format!(
            "Running campaigns to stop first: {}\n",
            running.join(", ")
        ));
    }
    if !plan.kept_campaigns.is_empty() {
        summary.push_str(&format!(
            "Kept (running or not yet concluded; use --all to include): {}\n",
            plan.kept_campaigns.join(", ")
        ));
    }
    if plan.is_empty() && running.is_empty() {
        out(&summary)?;
        out("Nothing to delete.\n")?;
        return Ok(EXIT_OK);
    }
    eprint!("{summary}");
    if !a.yes && !ask("Delete?")? {
        eprintln!("Aborted; nothing was deleted.");
        return Ok(EXIT_ERROR);
    }
    let plan = if a.all {
        watch::stop_all(&store, &running)?;
        // Stopped campaigns just saved their final reviews: --all deletes
        // everything that exists now.
        store.flush_plan(None, &|_, _| false)?
    } else {
        plan
    };
    let freed = store.flush(&plan)?;
    out(&format!(
        "Deleted {} review(s) and {} campaign(s); the database shrank by {}.\n",
        plan.reviews.len(),
        plan.campaigns.len(),
        util::fmt_bytes(freed)
    ))?;
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn only_y_or_yes_confirms() {
        for yes in ["y", "Y", "yes", "YES", " yes\n", "y\r\n"] {
            assert!(confirmed(yes), "{yes:?}");
        }
        for no in ["", "\n", "n", "no", "ye", "yess", "yes please", "s", "sim"] {
            assert!(!confirmed(no), "{no:?}");
        }
    }

    /// clap's own consistency checks (duplicate names, conflicting flags)
    /// run only when a command is parsed; run them for the whole tree.
    #[test]
    fn command_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    /// Every command and every visible argument carries help text, so
    /// `--help` is a complete reference.
    #[test]
    fn every_command_and_argument_is_documented() {
        fn walk(cmd: &clap::Command, path: &str, missing: &mut Vec<String>) {
            for a in cmd.get_arguments() {
                let id = a.get_id().as_str();
                if a.is_hide_set() || id == "help" || id == "version" {
                    continue;
                }
                if a.get_help().is_none() {
                    missing.push(format!("{path} <{id}>"));
                }
            }
            for sub in cmd.get_subcommands() {
                if sub.get_name() == "help" {
                    continue;
                }
                let p = format!("{path} {}", sub.get_name());
                if sub.get_about().is_none() {
                    missing.push(p.clone());
                }
                walk(sub, &p, missing);
            }
        }
        let mut missing = Vec::new();
        walk(&Cli::command(), "headroom", &mut missing);
        assert!(missing.is_empty(), "undocumented: {missing:?}");
    }
}

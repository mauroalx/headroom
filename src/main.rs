//! headroom: evidence-based Linux production-readiness and performance
//! diagnostics. See `docs/architecture.md`.

mod cli;
mod collectors;
mod discovery;
mod engine;
mod model;
mod plugins;
mod privileges;
mod redact;
mod rules;
mod store;
mod sysroot;
#[cfg(test)]
mod testutil;
mod util;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
    match cli::run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("headroom: error: {}", cli::style::clean(&e));
            ExitCode::from(cli::EXIT_ERROR)
        }
    }
}

//! depot — command-line frontend for Depot package management.
//!
//! NOTE: libdepot is not published yet, so package operations report as
//! unavailable rather than pretending to work. Real functionality lands once
//! `depot-core` is released and wired in here.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "depot",
    version,
    about = "Depot package manager CLI",
    long_about = "Depot is a general-purpose package manager. This CLI is a work in progress; \
                  most operations are not implemented yet."
)]
struct Cli {
    /// Machine-readable output where supported.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect a .dpk package
    Inspect { path: PathBuf },
    /// Validate a .dpk package
    Validate { path: PathBuf },
    /// Print environment diagnostics
    Doctor,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if json {
                let _ = writeln!(std::io::stderr(), "{{\"error\":\"{err}\"}}");
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Some(Commands::Inspect { path }) => unsupported("inspect", &path),
        Some(Commands::Validate { path }) => unsupported("validate", &path),
        Some(Commands::Doctor) => {
            if cli.json {
                println!("{{\"status\":\"ok\",\"implemented\":false}}");
            } else {
                println!("depot doctor: not yet implemented");
            }
            Ok(())
        }
        None => {
            use clap::CommandFactory;
            Cli::command().print_help()?;
            println!();
            Ok(())
        }
    }
}

fn unsupported(op: &str, path: &Path) -> anyhow::Result<()> {
    if !path.exists() {
        anyhow::bail!("path does not exist: {}", path.display());
    }
    anyhow::bail!(
        "'depot {op}' is not available yet: libdepot has not been integrated. \
         Track progress in the depot repository roadmap."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_path_is_rejected() {
        let err = unsupported("inspect", &PathBuf::from("/definitely/not/here.dpk")).unwrap_err();
        assert!(format!("{err}").contains("does not exist"));
    }

}

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "depot", version, about = "Depot package manager CLI", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect a .dpk package
    Inspect { path: String },
    /// Validate a .dpk package
    Validate { path: String },
    /// Print environment diagnostics
    Doctor,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Some(Commands::Inspect { path }) => {
            println!("inspect {path}: not yet implemented (libdepot integration pending)");
        }
        Some(Commands::Validate { path }) => {
            println!("validate {path}: not yet implemented");
        }
        Some(Commands::Doctor) => {
            println!("depot doctor: not yet implemented");
        }
        None => {
            use clap::CommandFactory;
            Cli::command().print_help()?;
            println!();
        }
    }
    Ok(())
}

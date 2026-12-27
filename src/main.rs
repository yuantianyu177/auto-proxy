mod application;

use auto_proxy::{
    askpass,
    cli::Cli,
    error::{ApError, Result},
    ssh,
};
use clap::Parser;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(error) = auto_proxy::process_security::disable_core_dumps() {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }

    if ssh::watchdog_mode_requested() {
        return match ssh::run_ssh_watchdog_from_env().await {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }

    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    if askpass::maybe_run_from_env()? {
        return Ok(());
    }

    let action = Cli::parse()
        .resolve()
        .map_err(|error| ApError::coded("AP_USAGE", error.to_string()))?;
    application::execute(action).await
}

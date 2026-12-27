//! Dispatch CLI actions after process setup. Each operation owns its preflight checks.
mod connect;
mod doctor;
mod restart;

use auto_proxy::{
    cli::{Action, ConnectionScope},
    config::{AppPaths, ConfigStore},
    error::Result,
    presentation::{print_environment, render_table},
    supervisor::{self, ConnectionPhase, StartResult},
};
use connect::connect;
use doctor::diagnose;
use restart::restart;

pub(super) async fn execute(action: Action) -> Result<()> {
    let paths = AppPaths::discover()?;
    let store = ConfigStore::new(paths.clone());

    match action {
        Action::Connect {
            connection,
            foreground,
        } => connect(&store, &paths, &connection, foreground).await,
        Action::Doctor { connection } => diagnose(&store, &paths, &connection).await,
        Action::Restart(scope) => restart(&store, &paths, scope).await,
        Action::Close(scope) => close(&paths, scope).await,
        Action::List => list(&paths).await,
        Action::InternalSupervisor { connection } => {
            supervisor::run_internal_supervisor(&connection, paths).await
        }
    }
}

async fn close(paths: &AppPaths, scope: ConnectionScope) -> Result<()> {
    match scope {
        ConnectionScope::One(name) => {
            if supervisor::close_one(&name, paths).await? {
                println!("Closed: {name}");
            } else {
                println!("Connection {name:?} is not active.");
            }
        }
        ConnectionScope::All => {
            let count = supervisor::close_all(paths).await?;
            if count == 0 {
                println!("No active connections.");
            } else {
                println!("Closed {count} connection(s).");
            }
        }
    }
    Ok(())
}

async fn list(paths: &AppPaths) -> Result<()> {
    let active = supervisor::list_active(paths).await?;
    if active.is_empty() {
        println!("No active connections.");
        return Ok(());
    }

    let rows = active
        .into_iter()
        .map(|connection| {
            [
                connection.name,
                phase_name(connection.phase).to_owned(),
                connection
                    .ssh_pid
                    .map(|pid| pid.to_string())
                    .unwrap_or_else(|| "-".to_owned()),
                connection.proxy_count.to_string(),
                connection.error_code.unwrap_or_else(|| "-".to_owned()),
            ]
        })
        .collect::<Vec<_>>();
    let table = render_table(["NAME", "STATUS", "SSH_PID", "PROXIES", "ERROR"], &rows);
    print!("{table}");
    Ok(())
}

fn print_start_result(result: &StartResult, started: bool) {
    let name = &result.description.name;
    let phase = phase_name(result.description.phase);
    if started && result.description.phase == ConnectionPhase::Connected {
        println!("# Connected: {name}");
    } else if let Some(error) = result.description.error_code.as_deref() {
        println!("# Connection {name} is {phase} ({error}).");
    } else {
        println!("# Connection {name} is {phase}.");
    }
    print_environment(&result.environment);
}

fn phase_name(phase: ConnectionPhase) -> &'static str {
    match phase {
        ConnectionPhase::Connecting => "connecting",
        ConnectionPhase::Connected => "connected",
        ConnectionPhase::Reconnecting => "reconnecting",
        ConnectionPhase::Failed => "failed",
        ConnectionPhase::Closing => "closing",
    }
}

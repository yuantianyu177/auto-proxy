//! Complete all potentially interactive checks before disrupting any tunnel.
use super::{connect::prepare_connection, print_start_result};
use auto_proxy::{
    cli::ConnectionScope,
    config::{AppPaths, ConfigStore},
    error::{ApError, Result},
    supervisor,
};

pub(super) async fn restart(
    store: &ConfigStore,
    paths: &AppPaths,
    scope: ConnectionScope,
) -> Result<()> {
    let active = match scope {
        ConnectionScope::One(name) => {
            let description = supervisor::describe_one(&name, paths)
                .await?
                .ok_or_else(|| {
                    ApError::coded(
                        "AP_CONNECTION_NOT_ACTIVE",
                        format!("Connection {name:?} is not active"),
                    )
                })?;
            vec![description]
        }
        ConnectionScope::All => {
            let active = supervisor::list_active(paths).await?;
            if active.is_empty() {
                println!("No active connections.");
                return Ok(());
            }
            active
        }
    };

    // Resolve every new snapshot before stopping anything. A malformed edit
    // must never disrupt an existing connection.
    let names = active
        .iter()
        .map(|description| description.name.clone())
        .collect::<Vec<_>>();
    let snapshots = store.load_selected_connections(&names)?;

    // Verify every host key and collect passwords before closing anything.
    // Declining trust or cancelling a password prompt keeps active tunnels alive.
    let mut prepared = Vec::with_capacity(snapshots.len());
    for snapshot in snapshots {
        let ssh_password = prepare_connection(&snapshot, paths).await?;
        prepared.push((snapshot, ssh_password));
    }

    let mut failures = Vec::new();
    for ((snapshot, ssh_password), previous) in prepared.into_iter().zip(active) {
        let name = snapshot.name.clone();
        match supervisor::close_instance(&previous, paths).await {
            Ok(true) => {}
            Ok(false) => {
                failures.push(format!("{name}: no longer active"));
                continue;
            }
            Err(error) => {
                failures.push(format!("{name}: {}", error.code()));
                continue;
            }
        }
        match supervisor::start_background(snapshot, ssh_password, paths).await {
            Ok(started) => print_start_result(&started, true),
            Err(error) => failures.push(format!("{name}: {}", error.code())),
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(ApError::coded(
            "AP_RESTART_FAILED",
            format!("Failed to restart {}", failures.join(", ")),
        ))
    }
}

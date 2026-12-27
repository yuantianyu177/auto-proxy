//! Start new connections or await an existing instance without reloading it.
use super::print_start_result;
use auto_proxy::{
    config::{AppPaths, ConfigStore},
    error::{ApError, Result, SupervisorError},
    model::{ResolvedConnection, ResolvedSshAuth},
    secrets::SshPassword,
    ssh, supervisor,
};

pub(super) async fn connect(
    store: &ConfigStore,
    paths: &AppPaths,
    name: &str,
    foreground: bool,
) -> Result<()> {
    if foreground {
        if supervisor::describe_one(name, paths).await?.is_some() {
            return Err(
                SupervisorError::Active(format!("Connection {name:?} is already active")).into(),
            );
        }
        let snapshot = store.load_connection(name)?;
        let ssh_password = prepare_connection(&snapshot, paths).await?;
        return supervisor::start_foreground(snapshot, ssh_password, paths).await;
    }

    if let Some(existing) = supervisor::environment_one(name, paths).await? {
        print_start_result(&existing, false);
        return Ok(());
    }

    let snapshot = store.load_connection(name)?;
    let ssh_password = prepare_connection(&snapshot, paths).await?;
    let started = supervisor::start_background(snapshot, ssh_password, paths).await?;
    print_start_result(&started, true);
    Ok(())
}

pub(super) async fn prepare_connection(
    snapshot: &ResolvedConnection,
    paths: &AppPaths,
) -> Result<Option<SshPassword>> {
    ssh::ensure_host_key(snapshot, paths).await?;
    prompt_ssh_password(snapshot)
}

pub(super) fn prompt_ssh_password(snapshot: &ResolvedConnection) -> Result<Option<SshPassword>> {
    match &snapshot.ssh.auth {
        ResolvedSshAuth::Key { .. } => Ok(None),
        ResolvedSshAuth::Password => {
            let password = rpassword::prompt_password(format!("Password for {}: ", snapshot.name))
                .map_err(|error| {
                    ApError::coded(
                        "AP_PASSWORD_READ_FAILED",
                        format!("Unable to read SSH password from /dev/tty: {error}"),
                    )
                })?;
            SshPassword::new(password).map(Some)
        }
    }
}

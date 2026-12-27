//! Commands sent to an existing supervisor; these never reload configuration.
use super::ipc::{
    IPC_TIMEOUT, RESPONSE_LIMIT, SupervisorReply, SupervisorRequest, connection_identity_mismatch,
    is_owned_socket, read_json_frame, supervisor_socket_path, write_json_frame,
};
use super::{ConnectionDescription, ConnectionPhase, StartResult};
use crate::timeouts::ConnectionTimeouts;
use crate::{
    config::AppPaths,
    error::{ApError, Result},
};
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    time::Duration,
};
use tokio::{
    net::UnixStream,
    time::{sleep, timeout},
};

pub async fn describe_one(name: &str, paths: &AppPaths) -> Result<Option<ConnectionDescription>> {
    match send_request(
        name,
        paths,
        SupervisorRequest::Describe {
            expected_name: Some(name.to_owned()),
        },
    )
    .await?
    {
        None => Ok(None),
        Some(SupervisorReply::Description { description }) if description.name == name => {
            Ok(Some(description))
        }
        Some(SupervisorReply::Description { .. }) => Err(connection_identity_mismatch()),
        Some(SupervisorReply::Error { error }) => Err(error.into_error()),
        Some(_) => Err(ApError::coded(
            "AP_SUPERVISOR_PROTOCOL",
            "Supervisor returned an unexpected response",
        )),
    }
}

pub async fn list_active(paths: &AppPaths) -> Result<Vec<ConnectionDescription>> {
    paths.ensure_runtime()?;
    let mut descriptions = Vec::new();
    for entry in fs::read_dir(&paths.runtime_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with("s-") || !name.ends_with(".sock") {
            continue;
        }
        let path = entry.path();
        match is_owned_socket(&path) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(ApError::Io(error)) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
        match send_request_to_path(
            &path,
            SupervisorRequest::Describe {
                expected_name: None,
            },
        )
        .await?
        {
            None => {}
            Some(SupervisorReply::Description { description }) => {
                descriptions.push(description);
            }
            Some(SupervisorReply::Error { error }) => return Err(error.into_error()),
            Some(_) => {
                return Err(ApError::coded(
                    "AP_SUPERVISOR_PROTOCOL",
                    format!(
                        "Supervisor socket returned an unexpected response: {}",
                        path.display()
                    ),
                ));
            }
        }
    }
    descriptions.sort_by(|left, right| left.name.cmp(&right.name));
    descriptions.dedup_by(|left, right| left.name == right.name);
    Ok(descriptions)
}

pub async fn close_one(name: &str, paths: &AppPaths) -> Result<bool> {
    let Some(description) = describe_one(name, paths).await? else {
        return Ok(false);
    };
    close_instance(&description, paths).await
}

/// Close exactly the supervisor generation represented by `description`.
/// A replacement with the same connection name is never closed accidentally.
pub async fn close_instance(description: &ConnectionDescription, paths: &AppPaths) -> Result<bool> {
    let name = &description.name;
    let instance_id = description.instance_id;
    let socket = supervisor_socket_path(paths, name);
    let reply = send_request_to_path(
        &socket,
        SupervisorRequest::Close {
            expected_name: name.to_owned(),
            expected_instance_id: instance_id,
        },
    )
    .await?;
    match reply {
        None => Ok(false),
        Some(SupervisorReply::Closing {
            name: closed_name,
            instance_id: closed_instance_id,
        }) if closed_name == *name && closed_instance_id == instance_id => {
            wait_until_inactive(description, paths).await?;
            Ok(true)
        }
        Some(SupervisorReply::Closing { .. }) => Err(connection_identity_mismatch()),
        Some(SupervisorReply::Error { error }) => Err(error.into_error()),
        Some(_) => Err(ApError::coded(
            "AP_SUPERVISOR_PROTOCOL",
            "Supervisor returned an unexpected response",
        )),
    }
}

/// Wait until this exact supervisor generation has released its runtime
/// socket. A replacement generation satisfies the wait without being stopped.
pub async fn wait_until_inactive(
    description: &ConnectionDescription,
    paths: &AppPaths,
) -> Result<()> {
    let name = &description.name;
    let instance_id = description.instance_id;
    let socket = supervisor_socket_path(paths, name);
    timeout(ConnectionTimeouts::CLOSE, async {
        loop {
            // The listener stops accepting requests before the supervisor
            // releases its socket. Shutdown can interrupt a Describe that
            // raced with cancellation. Only retry these probes, never Close.
            match describe_one(name, paths).await {
                Ok(Some(current)) if current.instance_id != instance_id => break Ok(()),
                Ok(None) if !socket.try_exists()? => break Ok(()),
                Ok(_) => {}
                Err(ApError::Io(error))
                    if matches!(
                        error.kind(),
                        ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::BrokenPipe
                            | ErrorKind::NotConnected
                            | ErrorKind::UnexpectedEof
                    ) => {}
                Err(error) if error.code() == "AP_SUPERVISOR_IPC_TIMEOUT" => {}
                Err(error) => break Err(error),
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| {
        ApError::coded(
            "AP_CONNECTION_CLOSE_TIMEOUT",
            format!("Timed out closing connection {name:?}"),
        )
    })??;
    Ok(())
}

pub async fn close_all(paths: &AppPaths) -> Result<usize> {
    let active = list_active(paths).await?;
    let mut closed = 0;
    let mut failures = Vec::new();
    for connection in active {
        match close_instance(&connection, paths).await {
            Ok(true) => closed += 1,
            Ok(false) => {}
            Err(error) => failures.push(format!("{}: {}", connection.name, error.code())),
        }
    }
    if failures.is_empty() {
        Ok(closed)
    } else {
        Err(ApError::coded(
            "AP_CLOSE_FAILED",
            format!("Failed to close {}", failures.join(", ")),
        ))
    }
}

/// Retrieve the current environment without reading the configuration file.
/// This remains available even if an active connection was removed from, or
/// outlived a malformed, user configuration.
pub async fn environment_one(name: &str, paths: &AppPaths) -> Result<Option<StartResult>> {
    wait_for_environment(name, paths, ConnectionTimeouts::MAX_READINESS).await
}

pub(super) async fn wait_for_environment(
    name: &str,
    paths: &AppPaths,
    budget: Duration,
) -> Result<Option<StartResult>> {
    timeout(budget, async {
        let mut waiting_for = None;
        loop {
            let Some(result) = request_environment(name, paths).await? else {
                if waiting_for.is_some() {
                    return Err(ApError::coded(
                        "AP_CONNECTION_FAILED",
                        format!("Connection {name:?} stopped before becoming ready"),
                    ));
                }
                return Ok(None);
            };
            let current = &result.description;
            if waiting_for.is_some_and(|id| id != current.instance_id) {
                return Err(connection_identity_mismatch());
            }
            match current.phase {
                ConnectionPhase::Connected => return Ok(Some(result)),
                ConnectionPhase::Connecting | ConnectionPhase::Reconnecting => {
                    waiting_for = Some(current.instance_id);
                    drop(result);
                    sleep(Duration::from_millis(100)).await;
                }
                ConnectionPhase::Failed => {
                    let code = current.error_code.as_deref().unwrap_or("AP_SSH_FAILED");
                    return Err(ApError::coded(
                        "AP_CONNECTION_FAILED",
                        format!(
                            "Connection {name:?} failed ({code}); restart it with `ap {name} -r`"
                        ),
                    ));
                }
                ConnectionPhase::Closing if waiting_for.is_none() => {
                    wait_until_inactive(current, paths).await?;
                    return Ok(None);
                }
                ConnectionPhase::Closing => return Err(ApError::cancelled()),
            }
        }
    })
    .await
    .map_err(|_| {
        ApError::coded(
            "AP_SUPERVISOR_START_TIMEOUT",
            format!("Timed out waiting for connection {name:?} to become ready"),
        )
    })?
}

async fn request_environment(name: &str, paths: &AppPaths) -> Result<Option<StartResult>> {
    match send_request(
        name,
        paths,
        SupervisorRequest::Environment {
            expected_name: name.to_owned(),
        },
    )
    .await?
    {
        None => Ok(None),
        Some(SupervisorReply::Environment {
            description,
            environment,
        }) if description.name == name => Ok(Some(StartResult {
            description,
            environment,
        })),
        Some(SupervisorReply::Environment { .. }) => Err(connection_identity_mismatch()),
        Some(SupervisorReply::Error { error }) => Err(error.into_error()),
        Some(_) => Err(ApError::coded(
            "AP_SUPERVISOR_PROTOCOL",
            "Supervisor returned an unexpected response",
        )),
    }
}

async fn send_request(
    name: &str,
    paths: &AppPaths,
    request: SupervisorRequest,
) -> Result<Option<SupervisorReply>> {
    send_request_to_path(&supervisor_socket_path(paths, name), request).await
}

pub(super) async fn send_request_to_path(
    path: &Path,
    request: SupervisorRequest,
) -> Result<Option<SupervisorReply>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.file_type().is_socket()
                || metadata.uid() != unsafe { libc::geteuid() } =>
        {
            return Err(ApError::coded(
                "AP_SUPERVISOR_SOCKET_UNSAFE",
                format!(
                    "Supervisor socket is not a user-owned Unix socket: {}",
                    path.display()
                ),
            ));
        }
        Ok(_) => {}
    }

    let mut stream = match timeout(IPC_TIMEOUT, UnixStream::connect(path)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error))
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None);
        }
        Ok(Err(error)) => return Err(error.into()),
        Err(_) => {
            return Err(ApError::coded(
                "AP_SUPERVISOR_IPC_TIMEOUT",
                format!(
                    "Timed out connecting to supervisor socket {}",
                    path.display()
                ),
            ));
        }
    };
    timeout(IPC_TIMEOUT, write_json_frame(&mut stream, &request))
        .await
        .map_err(|_| ApError::coded("AP_SUPERVISOR_IPC_TIMEOUT", "Supervisor write timed out"))??;
    let reply = timeout(
        IPC_TIMEOUT,
        read_json_frame::<_, SupervisorReply>(&mut stream, RESPONSE_LIMIT),
    )
    .await
    .map_err(|_| ApError::coded("AP_SUPERVISOR_IPC_TIMEOUT", "Supervisor response timed out"))??;
    Ok(Some(reply))
}

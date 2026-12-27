//! Render a diagnostic report without launching a detached supervisor.
use super::connect::prompt_ssh_password;
use auto_proxy::{
    config::{AppPaths, ConfigStore},
    doctor::{self, CheckStatus},
    error::{ApError, Result, SupervisorError},
    supervisor,
};

pub(super) async fn diagnose(store: &ConfigStore, paths: &AppPaths, name: &str) -> Result<()> {
    if supervisor::describe_one(name, paths).await?.is_some() {
        return Err(SupervisorError::Active(format!(
            "Close connection {name:?} before running diagnostics"
        ))
        .into());
    }
    let snapshot = store.load_connection(name)?;
    let ssh_password = prompt_ssh_password(&snapshot)?;
    let report = doctor::diagnose(&snapshot, ssh_password, paths).await;
    for check in &report.checks {
        let status = match check.status {
            CheckStatus::Passed => "PASS",
            CheckStatus::Failed => "FAIL",
        };
        println!("[{status}] {}: {}", check.name, check.message);
    }
    if report.is_healthy() {
        println!("Diagnostics passed: {name}");
        Ok(())
    } else {
        Err(ApError::coded(
            "AP_DOCTOR_FAILED",
            "One or more diagnostic checks failed",
        ))
    }
}

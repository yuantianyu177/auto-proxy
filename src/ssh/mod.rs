//! System OpenSSH process and multiplex-control lifecycle.
mod control;
mod error;
mod host_key;
mod master;
mod options;
#[cfg(test)]
mod tests;
mod watchdog;

pub use crate::model::RemoteForward;
pub use error::SshError;
pub use host_key::ensure_host_key;
pub use master::SshMaster;
pub(crate) use options::remove_loader_environment;
pub use options::{SshAuth, SshOptions, SshTarget, build_master_args, system_ssh_executable};
pub use watchdog::{run_ssh_watchdog_from_env, watchdog_mode_requested};

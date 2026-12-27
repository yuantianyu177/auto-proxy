//! Configuration loading, XDG paths and local file checks.
mod paths;
mod store;
#[cfg(test)]
mod tests;
mod validation;

pub use paths::AppPaths;
pub use store::ConfigStore;
pub(crate) use validation::{ensure_control_dir, validate_resolved_auth};

const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_IDENTITY_BYTES: u64 = 4 * 1024 * 1024;

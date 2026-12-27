//! Time budgets shared by diagnostics, the supervisor and OpenSSH.
use crate::model::MAX_CONNECT_TIMEOUT_SECONDS;
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnectionTimeouts {
    pub connect: Duration,
    pub startup: Duration,
    pub readiness: Duration,
}

impl ConnectionTimeouts {
    // An existing instance may outlive its configuration file. Never reload
    // the file to decide how long a second caller may wait for that instance.
    pub const MAX_READINESS: Duration = Duration::from_secs(MAX_CONNECT_TIMEOUT_SECONDS + 20);
    pub const CLOSE: Duration = Duration::from_secs(20);
    pub const HOST_KEY_CONFIRM: Duration = Duration::from_secs(300);

    pub fn new(seconds: u64) -> Self {
        let seconds = seconds.clamp(1, MAX_CONNECT_TIMEOUT_SECONDS);
        Self {
            connect: Duration::from_secs(seconds),
            startup: Duration::from_secs((seconds + 10).max(15)),
            readiness: Duration::from_secs((seconds + 20).max(30)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_always_leaves_time_for_forwarding_and_ipc() {
        for (seconds, startup, readiness) in
            [(1, 15, 30), (15, 25, 35), (60, 70, 80), (300, 310, 320)]
        {
            let budget = ConnectionTimeouts::new(seconds);
            assert_eq!(budget.connect.as_secs(), seconds);
            assert_eq!(budget.startup.as_secs(), startup);
            assert_eq!(budget.readiness.as_secs(), readiness);
            assert!(budget.readiness <= ConnectionTimeouts::MAX_READINESS);
        }
    }
}

//! Kernel credentials and process paths for Linux AskPass connections.

use super::PeerIdentity;
use crate::error::Result;
use std::{fs, os::fd::AsRawFd, path::PathBuf};
use tokio::net::UnixStream;

pub(super) fn peer_identity(stream: &UnixStream) -> Result<PeerIdentity> {
    let fd = stream.as_raw_fd();
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(credentials).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let pid = u32::try_from(credentials.pid).ok();
    Ok(PeerIdentity {
        uid: credentials.uid,
        pid,
        parent_pid: pid.and_then(linux_parent_pid),
    })
}

fn linux_parent_pid(pid: u32) -> Option<u32> {
    // /proc/<pid>/stat starts with "pid (comm) state ppid"; comm may contain
    // spaces and parentheses, so split only after its final closing parenthesis.
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_name = stat.rsplit_once(") ")?.1;
    after_name.split_whitespace().nth(1)?.parse().ok()
}

pub(super) fn process_executable_path(pid: u32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/exe")).ok()
}

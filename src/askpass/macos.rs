//! Socket audit tokens, process paths and code identity checks on macOS.

use super::PeerIdentity;
use crate::error::{ApError, Result};
use core_foundation::{
    base::TCFType,
    data::CFData,
    dictionary::{CFDictionary, CFDictionaryGetValue, CFDictionaryRef},
    string::CFStringRef,
};
use security_framework::os::macos::code_signing::{
    Flags as CodeFlags, GuestAttributes, SecCode, SecRequirement,
};
use std::{os::fd::AsRawFd, path::PathBuf};
use tokio::net::UnixStream;

pub(super) fn peer_identity(stream: &UnixStream) -> Result<PeerIdentity> {
    let mut uid = 0;
    let mut gid = 0;
    let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut pid: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            std::ptr::addr_of_mut!(pid).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let pid = u32::try_from(pid).ok();

    // Unlike a pid, an audit token includes the kernel's pid-version and
    // therefore cannot be redirected to a reused pid between the peer check
    // and Security.framework's dynamic-code lookup.
    let mut audit_token = [0_u32; 8];
    let mut token_length = std::mem::size_of_val(&audit_token) as libc::socklen_t;
    let token_result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            audit_token.as_mut_ptr().cast(),
            &mut token_length,
        )
    };
    if token_result != 0 || token_length as usize != std::mem::size_of_val(&audit_token) {
        return Err(ApError::coded(
            "AP_ASKPASS_PEER",
            "Cannot read the AskPass peer audit token",
        ));
    }
    Ok(PeerIdentity {
        uid,
        pid,
        parent_pid: pid.and_then(macos_parent_pid),
        audit_token,
    })
}

fn macos_parent_pid(pid: u32) -> Option<u32> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let expected = std::mem::size_of::<libc::proc_bsdinfo>();
    let read = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            expected as libc::c_int,
        )
    };
    if read as usize != expected {
        return None;
    }
    Some(unsafe { info.assume_init() }.pbi_ppid)
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecCodeCopyDesignatedRequirement(
        code: *mut std::ffi::c_void,
        flags: u32,
        requirement: *mut *mut std::ffi::c_void,
    ) -> i32;
    fn SecCodeCopySigningInformation(
        code: *mut std::ffi::c_void,
        flags: u32,
        information: *mut CFDictionaryRef,
    ) -> i32;
    static kSecCodeInfoUnique: CFStringRef;
}

const CS_OPS_CDHASH: libc::c_uint = 5;
const CS_CDHASH_LEN: usize = 20;

#[repr(C)]
struct AuditToken {
    value: [u32; 8],
}

unsafe extern "C" {
    fn csops(
        pid: libc::pid_t,
        operations: libc::c_uint,
        user_address: *mut std::ffi::c_void,
        user_size: libc::size_t,
    ) -> libc::c_int;
    fn csops_audittoken(
        pid: libc::pid_t,
        operations: libc::c_uint,
        user_address: *mut std::ffi::c_void,
        user_size: libc::size_t,
        token: *mut AuditToken,
    ) -> libc::c_int;
}

/// Bind a macOS AskPass peer to the code-signing identity of the already
/// running broker, rather than only to a replaceable pathname. Both the
/// designated requirement and the exact CDHash must match. Thus replacing
/// `ap` after supervisor startup cannot turn a different binary at the same path
/// into an authorized helper, including an older legitimately signed release.
pub(super) fn audit_token_code_matches_current(audit_token: &[u32; 8]) -> bool {
    let Some(peer_running_hash) = audit_token_running_code_hash(audit_token) else {
        return false;
    };
    let token_bytes = unsafe {
        std::slice::from_raw_parts(
            audit_token.as_ptr().cast::<u8>(),
            std::mem::size_of_val(audit_token),
        )
    };
    let token = CFData::from_buffer(token_bytes);
    let mut attributes = GuestAttributes::new();
    attributes.set_audit_token(token.as_concrete_TypeRef());
    guest_code_matches_current(&attributes, &peer_running_hash)
}

/// Validate a just-spawned internal `ap` process against both the designated
/// code requirement and exact CDHash of this already-running process.
/// `SshMaster` applies this when production uses its own executable as the
/// watchdog path.
pub(crate) fn process_code_matches_current(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    let Some(peer_running_hash) = process_running_code_hash(pid) else {
        return false;
    };
    let mut attributes = GuestAttributes::new();
    attributes.set_pid(pid);
    guest_code_matches_current(&attributes, &peer_running_hash)
}

fn guest_code_matches_current(
    attributes: &GuestAttributes,
    peer_running_hash: &[u8; CS_CDHASH_LEN],
) -> bool {
    let Ok(current) = SecCode::for_self(CodeFlags::NONE) else {
        return false;
    };
    let mut raw_requirement = std::ptr::null_mut();
    let status = unsafe {
        SecCodeCopyDesignatedRequirement(
            current.as_CFTypeRef().cast_mut(),
            CodeFlags::NONE.bits(),
            &mut raw_requirement,
        )
    };
    if status != 0 || raw_requirement.is_null() {
        return false;
    }
    let requirement = unsafe { SecRequirement::wrap_under_create_rule(raw_requirement.cast()) };
    let Ok(peer) = SecCode::copy_guest_with_attribues(None, attributes, CodeFlags::NONE) else {
        return false;
    };
    let validation_flags = CodeFlags::STRICT_VALIDATE | CodeFlags::NO_NETWORK_ACCESS;
    if current
        .check_validity(validation_flags, &requirement)
        .is_err()
        || peer.check_validity(validation_flags, &requirement).is_err()
    {
        return false;
    }

    // SecCodeCopySigningInformation obtains kSecCodeInfoUnique from the static
    // code on disk, so this comparison is only an additional fail-closed
    // consistency check. The authoritative comparison below uses cdhashes from
    // the kernel's running-process state; the peer lookup is pinned by its
    // socket audit token (including pid-version) and cannot be redirected by a
    // same-path replacement or pid reuse.
    let (Some(current_static_hash), Some(peer_static_hash)) =
        (code_unique_hash(&current), code_unique_hash(&peer))
    else {
        return false;
    };
    let Some(current_running_hash) = process_running_code_hash(unsafe { libc::getpid() }) else {
        return false;
    };
    constant_time_bytes_eq(&current_static_hash, &peer_static_hash)
        && constant_time_bytes_eq(&current_running_hash, peer_running_hash)
}

fn code_unique_hash(code: &SecCode) -> Option<Vec<u8>> {
    let mut raw_information = std::ptr::null();
    let status = unsafe {
        SecCodeCopySigningInformation(
            code.as_CFTypeRef().cast_mut(),
            CodeFlags::NONE.bits(),
            &mut raw_information,
        )
    };
    if status != 0 || raw_information.is_null() {
        return None;
    }
    let information: CFDictionary<*const std::ffi::c_void, *const std::ffi::c_void> =
        unsafe { CFDictionary::wrap_under_create_rule(raw_information) };
    let value = unsafe {
        CFDictionaryGetValue(information.as_concrete_TypeRef(), kSecCodeInfoUnique.cast())
    };
    if value.is_null() {
        return None;
    }
    let hash = unsafe { CFData::wrap_under_get_rule(value.cast()) };
    (!hash.is_empty()).then(|| hash.bytes().to_vec())
}

fn process_running_code_hash(pid: libc::pid_t) -> Option<[u8; CS_CDHASH_LEN]> {
    let mut hash = [0_u8; CS_CDHASH_LEN];
    let status = unsafe { csops(pid, CS_OPS_CDHASH, hash.as_mut_ptr().cast(), hash.len()) };
    (status == 0).then_some(hash)
}

fn audit_token_running_code_hash(audit_token: &[u32; 8]) -> Option<[u8; CS_CDHASH_LEN]> {
    // audit_token_t stores pid and pid-version in fields 5 and 7. The kernel
    // validates both through csops_audittoken before returning the loaded
    // process's cdhash.
    let pid = libc::pid_t::try_from(audit_token[5]).ok()?;
    let mut token = AuditToken {
        value: *audit_token,
    };
    let mut hash = [0_u8; CS_CDHASH_LEN];
    let status = unsafe {
        csops_audittoken(
            pid,
            CS_OPS_CDHASH,
            hash.as_mut_ptr().cast(),
            hash.len(),
            &mut token,
        )
    };
    (status == 0).then_some(hash)
}

fn constant_time_bytes_eq(left: &[u8], right: &[u8]) -> bool {
    subtle::ConstantTimeEq::ct_eq(left, right).into()
}

pub(super) fn process_executable_path(pid: u32) -> Option<PathBuf> {
    let mut buffer = vec![0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let length = unsafe {
        libc::proc_pidpath(
            pid as libc::c_int,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
        )
    };
    if length <= 0 {
        return None;
    }
    buffer.truncate(length as usize);
    let Ok(path) = std::str::from_utf8(&buffer) else {
        return None;
    };
    Some(PathBuf::from(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_code_identity_accepts_self_and_rejects_different_binary() {
        assert!(process_code_matches_current(std::process::id()));

        let mut other = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn differently signed process");
        let other_pid = other.id();
        let self_hash = process_running_code_hash(unsafe { libc::getpid() })
            .expect("kernel reports current running CDHash");
        let other_hash = process_running_code_hash(other_pid as libc::pid_t)
            .expect("kernel reports child running CDHash");
        assert!(!constant_time_bytes_eq(&self_hash, &other_hash));
        assert!(!process_code_matches_current(other_pid));
        let _ = other.kill();
        let _ = other.wait();
    }

    #[test]
    fn macos_current_static_and_running_hashes_are_nonempty_and_stable() {
        let current = SecCode::for_self(CodeFlags::NONE).expect("resolve current dynamic code");
        let first_static = code_unique_hash(&current).expect("current code has a static CDHash");
        let second_static =
            code_unique_hash(&current).expect("current code still has a static CDHash");
        let first_running = process_running_code_hash(unsafe { libc::getpid() })
            .expect("kernel reports current running CDHash");
        let second_running = process_running_code_hash(unsafe { libc::getpid() })
            .expect("kernel still reports current running CDHash");

        assert!(!first_static.is_empty());
        assert_eq!(first_static, second_static);
        assert_ne!(first_running, [0_u8; CS_CDHASH_LEN]);
        assert!(constant_time_bytes_eq(&first_running, &second_running));

        let mut different = first_running;
        different[0] ^= 1;
        assert!(!constant_time_bytes_eq(&first_running, &different));
        assert!(!constant_time_bytes_eq(
            &first_running,
            &different[..CS_CDHASH_LEN - 1],
        ));
    }
}

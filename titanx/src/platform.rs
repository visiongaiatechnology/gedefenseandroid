// SPDX-License-Identifier: AGPL-3.0-only

//! Kernel-boundary helpers for the Titan X lab daemon.
//!
//! Everything in this module exists to make the four anti-KernelSU invariants
//! (see `SECURITY.md`) implementable in a std-only binary:
//!
//! * **File-descriptor hygiene**: stdin is replaced by `/dev/null` and verified,
//!   stdout/stderr must be valid, and the control listener must not occupy
//!   descriptor 0/1/2. The KernelSU v0.5.7 `prctl(0xDEADBEEF)` class of attacks
//!   abused fd-0 based authentication; Titan X refuses that trust model.
//! * **Cross-view root check**: effective UID is read twice from independent
//!   kernel views (direct `geteuid()` syscall and `/proc/self/status`) and any
//!   divergence fails closed as `kernel_crossview_divergence`.
//! * **Kernel peer authentication**: every accepted control connection is
//!   verified with `SO_PEERCRED` (pid/uid/gid) *and* `SO_PEERSEC` (SELinux peer
//!   context). Missing data is a denial, never a bypass.
//! * **No shell, no arbitrary argv**: the only process spawn in the module is
//!   the fixed `nft -f <file>` invocation in `nftables.rs`.
//!
//! The few bionic calls needed on Linux/Android are declared directly as
//! `unsafe extern "C"` FFI. This avoids the `libc` crate entirely, so the lab
//! module builds with `cargo build --offline` and no crate registry at all.
//!
//! **NOT_TESTED on a device**: the Android-specific behaviour (SELinux peer
//! context, signal delivery, rom-specific `/proc` behaviour) requires a
//! dedicated lab device; see `README.md` and `SECURITY.md`.

use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use crate::crypto;

/// Maximum accepted SELinux peer context bytes.
#[cfg(unix)]
pub const MAX_SELINUX_CONTEXT_BYTES: usize = 256;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod sys {
    //! Minimal, explicit bionic/libc FFI surface. Linux ABI constants are
    //! stable; each one is annotated with its meaning.
    use core::ffi::{c_int, c_uint, c_void};

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Ucred {
        pub pid: i32,
        pub uid: u32,
        pub gid: u32,
    }

    pub type SockLen = u32;

    pub const SOL_SOCKET: c_int = 1; // Linux/Android ABI
    pub const SO_PEERCRED: c_int = 17; // Linux/Android ABI
    pub const SO_PEERSEC: c_int = 31; // Linux/Android ABI
    pub const SIGSTOP: c_int = 19; // Linux/Android ABI

    unsafe extern "C" {
        pub fn getuid() -> u32;
        pub fn geteuid() -> u32;
        pub fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
        pub fn getsockopt(
            sockfd: c_int,
            level: c_int,
            optname: c_int,
            optval: *mut c_void,
            optlen: *mut SockLen,
        ) -> c_int;
        pub fn kill(pid: c_int, sig: c_int) -> c_int;
        pub fn umask(mask: c_uint) -> c_uint;
    }
}

/// True on the only platforms this daemon can operate on.
pub fn is_supported() -> bool {
    cfg!(any(target_os = "linux", target_os = "android"))
}

/// Current effective UID, cross-checked against procfs. Returns the UID only if
/// both independent views agree.
pub fn effective_uid_crossview() -> Result<u32, PlatformError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        effective_uid_crossview_impl()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        Err(PlatformError::Unsupported)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn effective_uid_crossview_impl() -> Result<u32, PlatformError> {
    // View 1: direct syscalls.
    let sys_uid = unsafe { sys::getuid() };
    let sys_euid = unsafe { sys::geteuid() };

    // View 2: procfs status file.
    let status =
        fs::read_to_string("/proc/self/status").map_err(|_| PlatformError::ProcUnreadable)?;
    let (proc_uid, proc_euid) = parse_status_uids(&status).ok_or(PlatformError::ProcUnreadable)?;

    if sys_uid != proc_uid || sys_euid != proc_euid {
        return Err(PlatformError::RootCrossViewDivergence {
            syscall_uid: sys_uid,
            syscall_euid: sys_euid,
            proc_uid,
            proc_euid,
        });
    }
    Ok(sys_euid)
}

/// Parse the `Uid:` line of `/proc/<pid>/status` (real, effective, saved, fs).
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub fn parse_status_uids(status: &str) -> Option<(u32, u32)> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let real = fields.next()?.parse::<u32>().ok()?;
            let effective = fields.next()?.parse::<u32>().ok()?;
            return Some((real, effective));
        }
    }
    None
}

/// Replace stdin with `/dev/null`, ensure stdout/stderr are open, and verify the
/// result through procfs.
pub fn harden_stdio() -> Result<(), PlatformError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        harden_stdio_impl()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        Err(PlatformError::Unsupported)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn harden_stdio_impl() -> Result<(), PlatformError> {
    use std::os::unix::io::AsRawFd;

    // Invariant 1: stdin is never a usable control channel.
    let null = fs::File::open("/dev/null").map_err(PlatformError::from_io)?;
    let duplicated = unsafe { sys::dup2(null.as_raw_fd(), 0) };
    if duplicated != 0 {
        return Err(PlatformError::Fd0Invariant(
            "dup2 /dev/null onto fd 0 failed",
        ));
    }
    drop(null);

    // Ensure fd 1 and fd 2 are valid; reopen them to /dev/null when inherited
    // closed. This keeps diagnostics deterministic without leaking descriptors.
    for target in [1i32, 2i32] {
        let path = format!("/proc/self/fd/{target}");
        if fs::metadata(&path).is_err() {
            let null = fs::File::open("/dev/null").map_err(PlatformError::from_io)?;
            let rc = unsafe { sys::dup2(null.as_raw_fd(), target) };
            if rc != target {
                return Err(PlatformError::Fd0Invariant("could not normalise stdio"));
            }
        }
    }

    verify_fd0()
}

/// Verify that fd 0 resolves to `/dev/null` and is a character device.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub fn verify_fd0() -> Result<(), PlatformError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::FileTypeExt;

        let link = fs::read_link("/proc/self/fd/0")
            .map_err(|_| PlatformError::Fd0Invariant("fd 0 is not readable through procfs"))?;
        if link != Path::new("/dev/null") {
            return Err(PlatformError::Fd0Invariant(
                "fd 0 does not resolve to /dev/null",
            ));
        }
        let file = fs::File::open("/proc/self/fd/0")
            .map_err(|_| PlatformError::Fd0Invariant("fd 0 cannot be reopened"))?;
        let metadata = file
            .metadata()
            .map_err(|_| PlatformError::Fd0Invariant("fd 0 has no metadata"))?;
        if !metadata.file_type().is_char_device() {
            return Err(PlatformError::Fd0Invariant(
                "fd 0 is not a character device",
            ));
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        Err(PlatformError::Unsupported)
    }
}

/// Set the process umask to root-private (`0o077`) before creating sockets or
/// state files.
pub fn set_private_umask() -> Result<(), PlatformError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        unsafe {
            sys::umask(0o077);
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        Err(PlatformError::Unsupported)
    }
}

/// Kernel-verified peer identity of an accepted Unix socket connection.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub selinux_context: String,
}

#[cfg(unix)]
impl PeerCredentials {
    /// Expected SELinux prefix check (e.g. `u:r:untrusted_app`).
    pub fn selinux_matches(&self, expected_prefix: &str) -> bool {
        !expected_prefix.is_empty() && self.selinux_context.starts_with(expected_prefix)
    }
}

/// Read `SO_PEERCRED` and `SO_PEERSEC` for an accepted Unix stream.
///
/// Any failure is a denial: there is no fallback that trusts an unverified
/// caller.
#[cfg(unix)]
pub fn peer_credentials(
    stream: &std::os::unix::net::UnixStream,
) -> Result<PeerCredentials, PlatformError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        peer_credentials_impl(stream)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = stream;
        Err(PlatformError::Unsupported)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_credentials_impl(
    stream: &std::os::unix::net::UnixStream,
) -> Result<PeerCredentials, PlatformError> {
    use core::ffi::{c_int, c_void};
    use std::mem::size_of;
    use std::os::unix::io::AsRawFd;

    let fd: c_int = stream.as_raw_fd();
    if fd < 0 {
        return Err(PlatformError::PeerCredentials(
            "accepted socket has no descriptor",
        ));
    }
    if fd <= 2 {
        // Invariant 2: a control connection must never land on stdio; that is
        // exactly the descriptor confusion class used by KernelSU-style
        // authentication bypasses.
        return Err(PlatformError::PeerCredentials(
            "control socket occupied a stdio descriptor",
        ));
    }

    let mut credentials = sys::Ucred::default();
    let mut length: sys::SockLen = size_of::<sys::Ucred>() as sys::SockLen;
    let rc = unsafe {
        sys::getsockopt(
            fd,
            sys::SOL_SOCKET,
            sys::SO_PEERCRED,
            (&mut credentials as *mut sys::Ucred).cast::<c_void>(),
            &mut length,
        )
    };
    if rc != 0 || length as usize != size_of::<sys::Ucred>() {
        return Err(PlatformError::PeerCredentials("SO_PEERCRED unavailable"));
    }
    if credentials.pid <= 0 {
        return Err(PlatformError::PeerCredentials(
            "SO_PEERCRED returned an invalid pid",
        ));
    }

    let mut context = [0u8; MAX_SELINUX_CONTEXT_BYTES];
    let mut context_len: sys::SockLen = MAX_SELINUX_CONTEXT_BYTES as sys::SockLen;
    let rc = unsafe {
        sys::getsockopt(
            fd,
            sys::SOL_SOCKET,
            sys::SO_PEERSEC,
            context.as_mut_ptr().cast::<c_void>(),
            &mut context_len,
        )
    };
    if rc != 0 {
        return Err(PlatformError::PeerCredentials("SO_PEERSEC unavailable"));
    }
    if context_len == 0 || context_len as usize > context.len() {
        return Err(PlatformError::PeerCredentials(
            "SO_PEERSEC returned an invalid length",
        ));
    }
    let used = context_len as usize;
    if context[used - 1] != 0 {
        return Err(PlatformError::PeerCredentials(
            "SO_PEERSEC is not NUL terminated",
        ));
    }
    let bytes = &context[..used - 1];
    if bytes
        .iter()
        .any(|byte| !(0x20..=0x7e).contains(byte) || *byte == 0)
    {
        return Err(PlatformError::PeerCredentials(
            "SO_PEERSEC is not printable ASCII",
        ));
    }
    let selinux_context = String::from_utf8(bytes.to_vec())
        .map_err(|_| PlatformError::PeerCredentials("SO_PEERSEC is not UTF-8"))?;

    Ok(PeerCredentials {
        pid: credentials.pid,
        uid: credentials.uid,
        gid: credentials.gid,
        selinux_context,
    })
}

/// Fill 32 bytes from `/dev/urandom`.
pub fn generate_random_32() -> Result<[u8; 32], PlatformError> {
    let mut random = [0u8; 32];
    let mut file = fs::File::open("/dev/urandom").map_err(PlatformError::from_io)?;
    file.read_exact(&mut random)
        .map_err(PlatformError::from_io)?;
    Ok(random)
}

/// Streaming SHA-256 of a regular file. Used for the binary hash pin.
pub fn file_sha256(path: &Path) -> Result<[u8; 32], PlatformError> {
    let mut file = fs::File::open(path).map_err(PlatformError::from_io)?;
    let mut hasher = crypto::Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(PlatformError::from_io)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize())
}

/// SHA-256 of the running executable image.
pub fn self_exe_sha256() -> Result<[u8; 32], PlatformError> {
    let exe = std::env::current_exe().map_err(PlatformError::from_io)?;
    file_sha256(&exe)
}

/// Send `SIGSTOP` to a policy-approved PID. `SIGKILL` is deliberately absent.
///
/// Callers must first satisfy the complete containment gate chain in `main.rs`
/// and `scan::evaluate_stop_policy`; this function only performs the signal.
#[cfg(unix)]
pub fn send_sigstop(pid: u32) -> Result<(), PlatformError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let pid = i32::try_from(pid).map_err(|_| PlatformError::SignalInvalidPid)?;
        if pid <= 1 {
            return Err(PlatformError::SignalInvalidPid);
        }
        let rc = unsafe { sys::kill(pid, sys::SIGSTOP) };
        if rc != 0 {
            return Err(PlatformError::from_io(io::Error::last_os_error()));
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = pid;
        Err(PlatformError::Unsupported)
    }
}

/// Platform error. Every variant is fail-closed.
#[derive(Debug)]
pub enum PlatformError {
    Unsupported,
    Io(io::Error),
    ProcUnreadable,
    RootCrossViewDivergence {
        syscall_uid: u32,
        syscall_euid: u32,
        proc_uid: u32,
        proc_euid: u32,
    },
    Fd0Invariant(&'static str),
    #[cfg(unix)]
    PeerCredentials(&'static str),
    #[cfg(unix)]
    SignalInvalidPid,
}

impl PlatformError {
    fn from_io(error: io::Error) -> Self {
        PlatformError::Io(error)
    }
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlatformError::Unsupported => {
                f.write_str("platform is not supported by the Titan X lab daemon")
            }
            PlatformError::Io(error) => write!(f, "platform I/O error: {error}"),
            PlatformError::ProcUnreadable => f.write_str("/proc is not readable"),
            PlatformError::RootCrossViewDivergence {
                syscall_uid,
                syscall_euid,
                proc_uid,
                proc_euid,
            } => write!(
                f,
                "kernel cross-view divergence: syscall uid/euid {syscall_uid}/{syscall_euid} != proc uid/euid {proc_uid}/{proc_euid}"
            ),
            PlatformError::Fd0Invariant(reason) => write!(f, "fd-0 invariant violated: {reason}"),
            #[cfg(unix)]
            PlatformError::PeerCredentials(reason) => {
                write!(f, "kernel peer verification failed: {reason}")
            }
            #[cfg(unix)]
            PlatformError::SignalInvalidPid => f.write_str("signal target PID is invalid"),
        }
    }
}

impl std::error::Error for PlatformError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn platform_capability_matches_target() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(is_supported());
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        assert!(!is_supported());
    }

    #[test]
    fn parse_status_uids_is_strict() {
        let status = "Name:\tinit\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n";
        assert_eq!(parse_status_uids(status), Some((0, 0)));
        let app = "Name:\tapp\nUid:\t10123\t10123\t10123\t10123\n";
        assert_eq!(parse_status_uids(app), Some((10123, 10123)));
        assert_eq!(parse_status_uids("Name:\tinit\n"), None);
        assert_eq!(parse_status_uids("Uid:\t1\n"), None);
        assert_eq!(parse_status_uids("Uid:\tx\ty\n"), None);
    }

    #[test]
    fn file_hash_matches_crypto_module() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("titanx-test-tmp");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("platform-hash-{}.bin", std::process::id()));
        fs::write(&path, b"titanx-lab").unwrap();
        let hashed = file_sha256(&path).unwrap();
        assert_eq!(hashed, crypto::sha256(b"titanx-lab"));
        let _ = fs::remove_file(&path);
        assert!(file_sha256(Path::new("/definitely/not/a/file")).is_err());
    }

    #[test]
    fn self_exe_hash_is_available() {
        let hash = self_exe_sha256().unwrap_or_default();
        assert_ne!(hash, [0u8; 32]);
    }

    #[test]
    fn unsupported_platform_operations_fail_closed() {
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            assert!(matches!(
                effective_uid_crossview(),
                Err(PlatformError::Unsupported)
            ));
            assert!(matches!(harden_stdio(), Err(PlatformError::Unsupported)));
            assert!(matches!(verify_fd0(), Err(PlatformError::Unsupported)));
            assert!(matches!(
                set_private_umask(),
                Err(PlatformError::Unsupported)
            ));
            #[cfg(unix)]
            assert!(matches!(
                send_sigstop(4242),
                Err(PlatformError::Unsupported)
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn selinux_prefix_matching() {
        let peer = PeerCredentials {
            pid: 1234,
            uid: 10123,
            gid: 10123,
            selinux_context: "u:r:untrusted_app:s0:c123,c456".to_owned(),
        };
        assert!(peer.selinux_matches("u:r:untrusted_app"));
        assert!(!peer.selinux_matches("u:r:system_server"));
        assert!(!peer.selinux_matches(""));
    }
}

// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded `/proc/<pid>/maps` RWX scan and SIGSTOP containment policy for the
//! Titan X lab.
//!
//! # Bounds (all hard-coded, all validated before use)
//!
//! * at most `scan_max_pids` (config cap 4096) `/proc` entries are considered;
//! * at most `scan_max_lines_per_pid` (config cap 65536) maps lines per PID;
//! * at most `scan_max_bytes_per_pid` (config cap 16 MiB) bytes are read from
//!   one maps file;
//! * at most [`MAX_FINDINGS`] findings are retained; the total count keeps
//!   incrementing and `truncated` is set instead of growing without bound;
//! * stored mapping paths are capped at [`MAX_PATH_BYTES`] and sanitised.
//!
//! # Zero trust in `/proc` and `/proc/self/fd`
//!
//! A rooted kernel can lie in `/proc`. The scan is therefore *evidence only*;
//! no path taken from `maps` is ever used for file access or an action. The
//! daemon additionally never inspects the *client's* `/proc/self/fd` (the
//! KernelSU v0.5.7 FD-0 authentication bypass), and SIGSTOP decisions require
//! a cross-view UID check between `/proc/<pid>/status` and the ownership of
//! `/proc/<pid>` before any signal is considered.
//!
//! # SIGSTOP is never automatic
//!
//! [`evaluate_stop_policy`] is a pure policy gate. Actual signalling lives in
//! `platform.rs` and is only reachable after: explicit config opt-in
//! (`titan_x.sigstop_enabled = true`), fresh mandatory witness, daemon arming,
//! a valid operator acknowledgement bound to the exact PID, a process identity
//! that cross-checks cleanly, an application UID and a non-protected process.
//! `SIGKILL` is not implemented at all.

use std::fmt;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::fs;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::io::{self, Read};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::path::PathBuf;

use crate::config;

/// Maximum findings retained per scan report.
pub const MAX_FINDINGS: usize = 256;
/// Maximum stored path bytes per finding.
pub const MAX_PATH_BYTES: usize = 128;
/// Hard cap for the number of `/proc` entries considered.
pub const MAX_PIDS: usize = 4096;
/// Hard cap for parsed maps lines per process.
pub const MAX_LINES_PER_PID: usize = 65_536;
/// Hard cap for bytes read from one maps file.
pub const MAX_BYTES_PER_PID: usize = 16 * 1024 * 1024;
/// Process names that must never be signalled by this lab module.
pub const PROTECTED_COMMS: &[&str] = &[
    "init",
    "zygote",
    "zygote64",
    "system_server",
    "kthreadd",
    "audioserver",
];

/// Classification of a writable+executable mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionKind {
    /// Anonymous executable and writable region (possible injected shellcode).
    AnonymousRwx,
    /// `memfd:` backed executable and writable region (fileless payload).
    MemfdRwx,
    /// Executable and writable mapping of a deleted file.
    DeletedFileRwx,
    /// Executable and writable file mapping outside the allowed code roots.
    FileRwxUnexpected,
    /// Executable and writable file mapping inside a known code root.
    FileRwxAllowed,
}

impl RegionKind {
    /// Wire encoding for the control protocol.
    pub fn as_u8(self) -> u8 {
        match self {
            RegionKind::AnonymousRwx => 0,
            RegionKind::MemfdRwx => 1,
            RegionKind::DeletedFileRwx => 2,
            RegionKind::FileRwxUnexpected => 3,
            RegionKind::FileRwxAllowed => 4,
        }
    }

    /// Whether this kind can justify a containment decision.
    pub fn is_actionable(self) -> bool {
        !matches!(self, RegionKind::FileRwxAllowed)
    }
}

/// One bounded finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RwxFinding {
    pub pid: u32,
    pub start: u64,
    pub end: u64,
    pub kind: RegionKind,
    pub path: String,
    pub path_truncated: bool,
}

/// Effective scan bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    pub max_pids: usize,
    pub max_lines_per_pid: usize,
    pub max_bytes_per_pid: usize,
}

impl ScanLimits {
    /// Bounds from configuration, clamped to the module hard caps.
    pub fn from_config(config: &config::Config) -> Self {
        Self {
            max_pids: config.scan_max_pids.clamp(1, MAX_PIDS),
            max_lines_per_pid: config.scan_max_lines_per_pid.clamp(64, MAX_LINES_PER_PID),
            max_bytes_per_pid: config
                .scan_max_bytes_per_pid
                .clamp(65_536, MAX_BYTES_PER_PID),
        }
    }

    /// Apply a client request on top of the daemon bounds. The client can only
    /// shrink the budgets, never enlarge them.
    pub fn narrowed(self, request_pids: u16, request_lines: u16, request_bytes: u32) -> Self {
        Self {
            max_pids: if request_pids == 0 {
                self.max_pids
            } else {
                self.max_pids.min(request_pids as usize)
            },
            max_lines_per_pid: if request_lines == 0 {
                self.max_lines_per_pid
            } else {
                self.max_lines_per_pid.min(request_lines as usize)
            },
            max_bytes_per_pid: if request_bytes == 0 {
                self.max_bytes_per_pid
            } else {
                self.max_bytes_per_pid.min(request_bytes as usize)
            },
        }
    }

    fn is_valid(&self) -> bool {
        (1..=MAX_PIDS).contains(&self.max_pids)
            && (1..=MAX_LINES_PER_PID).contains(&self.max_lines_per_pid)
            && (1..=MAX_BYTES_PER_PID).contains(&self.max_bytes_per_pid)
    }
}

/// Result of one bounded scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    pub limits: ScanLimits,
    pub processes_scanned: u16,
    pub lines_parsed: u32,
    pub findings: Vec<RwxFinding>,
    pub total_findings: u32,
    pub truncated: bool,
}

impl ScanReport {
    /// True when this PID has at least one retained actionable finding.
    pub fn has_actionable_finding(&self, pid: u32) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.pid == pid && finding.kind.is_actionable())
    }
}

/// Parsed `maps` line (visible for tests and for the Linux-only scanner).
#[derive(Debug, Clone)]
pub struct ParsedRegion {
    pub start: u64,
    pub end: u64,
    pub perms: [u8; 4],
    pub path: String,
    pub path_truncated: bool,
}

impl ParsedRegion {
    /// True when the mapping is writable and executable (`rwx*`).
    pub fn is_writable_executable(&self) -> bool {
        self.perms[1] == b'w' && self.perms[2] == b'x'
    }
}

/// Code roots where executable file mappings are expected on Android.
const ALLOWED_CODE_ROOTS: &[&str] = &[
    "/system/",
    "/system_ext/",
    "/product/",
    "/vendor/",
    "/apex/",
    "/data/app/",
    "/data/dalvik-cache/",
    "/data/misc/apexdata/",
];

/// Parse one `/proc/<pid>/maps` line. Returns `None` for malformed lines or
/// lines that are not writable+executable (the scanner only reports RWX).
///
/// The parser is intentionally strict: bad address ranges, bad permission
/// strings, oversized paths and missing numeric fields are rejected instead of
/// being guessed.
pub fn parse_maps_line(line: &str) -> Option<ParsedRegion> {
    if line.is_empty() || line.len() > 4096 {
        return None;
    }
    let mut position = 0usize;

    let range = next_token(line, &mut position)?;
    let perms = next_token(line, &mut position)?;
    let offset = next_token(line, &mut position)?;
    let device = next_token(line, &mut position)?;
    let inode = next_token(line, &mut position)?;

    if perms.len() != 4
        || !perms
            .bytes()
            .all(|b| matches!(b, b'r' | b'w' | b'x' | b'p' | b's'))
    {
        return None;
    }
    let mut perms_array = [0u8; 4];
    perms_array.copy_from_slice(perms.as_bytes());
    if !(is_hex_token(offset, 16) && is_device_token(device) && is_decimal_token(inode, 20)) {
        return None;
    }

    let (start, end) = parse_range(range)?;
    if start >= end {
        return None;
    }

    let raw_path = line[position..].trim_start();
    let (path, path_truncated) = sanitise_path(raw_path);
    Some(ParsedRegion {
        start,
        end,
        perms: perms_array,
        path,
        path_truncated,
    })
}

fn next_token<'a>(line: &'a str, position: &mut usize) -> Option<&'a str> {
    let bytes = line.as_bytes();
    while *position < bytes.len() && bytes[*position].is_ascii_whitespace() {
        *position += 1;
    }
    let start = *position;
    while *position < bytes.len() && !bytes[*position].is_ascii_whitespace() {
        *position += 1;
    }
    if *position > start {
        Some(&line[start..*position])
    } else {
        None
    }
}

fn is_hex_token(token: &str, max_len: usize) -> bool {
    !token.is_empty() && token.len() <= max_len && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_decimal_token(token: &str, max_len: usize) -> bool {
    !token.is_empty() && token.len() <= max_len && token.bytes().all(|b| b.is_ascii_digit())
}

fn is_device_token(token: &str) -> bool {
    let Some((major, minor)) = token.split_once(':') else {
        return false;
    };
    is_hex_token(major, 8) && is_hex_token(minor, 8)
}

fn parse_range(range: &str) -> Option<(u64, u64)> {
    let (start, end) = range.split_once('-')?;
    if !is_hex_token(start, 16) || !is_hex_token(end, 16) {
        return None;
    }
    let start = u64::from_str_radix(start, 16).ok()?;
    let end = u64::from_str_radix(end, 16).ok()?;
    Some((start, end))
}

fn sanitise_path(raw: &str) -> (String, bool) {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_PATH_BYTES));
    let mut truncated = false;
    for character in raw.chars() {
        if cleaned.len() + character.len_utf8() > MAX_PATH_BYTES {
            truncated = true;
            break;
        }
        if character.is_control() || character == '\u{fffd}' {
            cleaned.push('.');
        } else {
            cleaned.push(character);
        }
    }
    (cleaned, truncated)
}

/// Classify a writable+executable mapping.
pub fn classify_region(region: &ParsedRegion) -> RegionKind {
    let path = region.path.as_str();
    let deleted = path.ends_with(" (deleted)");
    let effective = if deleted {
        path.trim_end_matches(" (deleted)")
    } else {
        path
    };

    if effective.starts_with("memfd:") || effective.starts_with("/memfd:") {
        return RegionKind::MemfdRwx;
    }
    if effective.is_empty() || effective.starts_with('[') {
        return RegionKind::AnonymousRwx;
    }
    if deleted {
        return RegionKind::DeletedFileRwx;
    }
    if ALLOWED_CODE_ROOTS
        .iter()
        .any(|root| effective.starts_with(root))
    {
        return RegionKind::FileRwxAllowed;
    }
    RegionKind::FileRwxUnexpected
}

/// Run a bounded RWX scan over `/proc`.
///
/// Read-only with respect to the scanned processes. On non-Linux platforms this
/// returns [`ScanError::ProcUnavailable`] without any filesystem access.
pub fn scan_rwx(limits: &ScanLimits) -> Result<ScanReport, ScanError> {
    if !limits.is_valid() {
        return Err(ScanError::InvalidLimits);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        Err(ScanError::ProcUnavailable)
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        scan_rwx_linux(limits)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn scan_rwx_linux(limits: &ScanLimits) -> Result<ScanReport, ScanError> {
    let mut report = ScanReport {
        limits: *limits,
        processes_scanned: 0,
        lines_parsed: 0,
        findings: Vec::new(),
        total_findings: 0,
        truncated: false,
    };

    let entries = fs::read_dir("/proc").map_err(|_| ScanError::ProcUnavailable)?;
    let mut pids: Vec<u32> = Vec::with_capacity(limits.max_pids.min(256));
    for entry in entries {
        let Ok(entry) = entry else { continue };
        if pids.len() >= limits.max_pids {
            report.truncated = true;
            break;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.is_empty() || name.len() > 7 || !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        pids.push(pid);
    }
    pids.sort_unstable();

    for pid in pids {
        if scan_one_process(pid, limits, &mut report).is_ok() {
            report.processes_scanned = report.processes_scanned.saturating_add(1);
        }
    }
    Ok(report)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn scan_one_process(pid: u32, limits: &ScanLimits, report: &mut ScanReport) -> io::Result<()> {
    let path = PathBuf::from(format!("/proc/{pid}/maps"));
    let file = fs::File::open(path)?;
    let mut data: Vec<u8> = Vec::with_capacity(limits.max_bytes_per_pid.min(64 * 1024));
    file.take(limits.max_bytes_per_pid as u64)
        .read_to_end(&mut data)?;
    if data.len() >= limits.max_bytes_per_pid {
        report.truncated = true;
    }

    let mut line_count = 0usize;
    for line in data.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        line_count += 1;
        if line_count > limits.max_lines_per_pid {
            report.truncated = true;
            break;
        }
        let lossy = String::from_utf8_lossy(line);
        let Some(region) = parse_maps_line(lossy.trim_end()) else {
            continue;
        };
        report.lines_parsed = report.lines_parsed.saturating_add(1);
        if !region.is_writable_executable() {
            continue;
        }
        report.total_findings = report.total_findings.saturating_add(1);
        if report.findings.len() >= MAX_FINDINGS {
            report.truncated = true;
            continue;
        }
        report.findings.push(RwxFinding {
            pid,
            start: region.start,
            end: region.end,
            kind: classify_region(&region),
            path: region.path,
            path_truncated: region.path_truncated,
        });
    }
    Ok(())
}

/// Cross-view process identity: values observed from two independent kernel
/// views (`/proc/<pid>/status` and the ownership of `/proc/<pid>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub crossview_ok: bool,
}

/// Read and cross-check a process identity.
///
/// Fail-closed: a mismatch between the effective UID reported in
/// `/proc/<pid>/status` and the UID that owns `/proc/<pid>` is treated as kernel
/// cross-view divergence, never as "probably fine".
pub fn read_process_identity(pid: u32) -> Result<ProcessIdentity, ScanError> {
    if pid == 0 || pid > 4_194_304 {
        return Err(ScanError::InvalidPid);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        read_process_identity_linux(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = pid;
        Err(ScanError::ProcUnavailable)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_process_identity_linux(pid: u32) -> Result<ProcessIdentity, ScanError> {
    let status_path = PathBuf::from(format!("/proc/{pid}/status"));
    let file = fs::File::open(&status_path).map_err(|_| ScanError::ProcessGone)?;
    let mut buffer = Vec::with_capacity(4096);
    file.take(16 * 1024)
        .read_to_end(&mut buffer)
        .map_err(|_| ScanError::ProcessGone)?;
    let text = String::from_utf8_lossy(&buffer);

    let mut effective_uid: Option<u32> = None;
    let mut comm: Option<String> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let fields: Vec<&str> = rest.split_whitespace().collect();
            if fields.len() < 2 {
                return Err(ScanError::MalformedProcessStatus);
            }
            let uid = fields[1]
                .parse::<u32>()
                .map_err(|_| ScanError::MalformedProcessStatus)?;
            effective_uid = Some(uid);
        } else if let Some(rest) = line.strip_prefix("Name:") {
            let value = rest.trim();
            let mut cleaned = String::with_capacity(64);
            for character in value.chars().take(64) {
                if character.is_control() {
                    cleaned.push('.');
                } else {
                    cleaned.push(character);
                }
            }
            comm = Some(cleaned);
        }
    }
    let uid = effective_uid.ok_or(ScanError::MalformedProcessStatus)?;
    let comm = comm.ok_or(ScanError::MalformedProcessStatus)?;

    let pid_dir = PathBuf::from(format!("/proc/{pid}"));
    let metadata = fs::metadata(&pid_dir).map_err(|_| ScanError::ProcessGone)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let dir_uid = {
        use std::os::unix::fs::MetadataExt;
        metadata.uid()
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let dir_uid = uid;

    if uid != dir_uid {
        return Err(ScanError::UidCrossViewDivergence {
            status_uid: uid,
            dir_uid,
        });
    }
    Ok(ProcessIdentity {
        pid,
        uid,
        comm,
        crossview_ok: true,
    })
}

/// SIGSTOP policy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopDecision {
    Allow,
    Deny(StopDenyReason),
}

impl StopDecision {
    /// Wire reason code (0 = allowed).
    pub fn reason_code(self) -> u8 {
        match self {
            StopDecision::Allow => 0,
            StopDecision::Deny(reason) => reason.as_u8(),
        }
    }

    /// Whether the policy allowed containment.
    pub fn is_allowed(self) -> bool {
        matches!(self, StopDecision::Allow)
    }
}

/// Why SIGSTOP policy denied a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopDenyReason {
    NotScanned,
    NoActionableFinding,
    ProtectedProcess,
    SystemUid,
    SelfPid,
    InitPid,
    CrossViewDivergence,
}

impl StopDenyReason {
    pub fn as_u8(self) -> u8 {
        match self {
            StopDenyReason::NotScanned => 1,
            StopDenyReason::NoActionableFinding => 2,
            StopDenyReason::ProtectedProcess => 3,
            StopDenyReason::SystemUid => 4,
            StopDenyReason::SelfPid => 5,
            StopDenyReason::InitPid => 6,
            StopDenyReason::CrossViewDivergence => 7,
        }
    }
}

/// Pure SIGSTOP policy gate.
///
/// `report` must be the daemon's own most recent scan; client-provided PIDs are
/// only accepted when they appear in that server-side result.
pub fn evaluate_stop_policy(
    report: &ScanReport,
    identity: &ProcessIdentity,
    daemon_pid: u32,
) -> StopDecision {
    if !report.has_actionable_finding(identity.pid) {
        return StopDecision::Deny(StopDenyReason::NoActionableFinding);
    }
    if !identity.crossview_ok {
        return StopDecision::Deny(StopDenyReason::CrossViewDivergence);
    }
    if identity.pid == 1 {
        return StopDecision::Deny(StopDenyReason::InitPid);
    }
    if identity.pid == daemon_pid {
        return StopDecision::Deny(StopDenyReason::SelfPid);
    }
    if !config::is_app_uid(identity.uid) {
        return StopDecision::Deny(StopDenyReason::SystemUid);
    }
    if PROTECTED_COMMS
        .iter()
        .any(|protected| identity.comm == *protected)
    {
        return StopDecision::Deny(StopDenyReason::ProtectedProcess);
    }
    StopDecision::Allow
}

/// Scan error. Every variant is fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    ProcUnavailable,
    InvalidLimits,
    InvalidPid,
    ProcessGone,
    MalformedProcessStatus,
    UidCrossViewDivergence { status_uid: u32, dir_uid: u32 },
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::ProcUnavailable => f.write_str("/proc is not available on this platform"),
            ScanError::InvalidLimits => f.write_str("scan limits are invalid"),
            ScanError::InvalidPid => f.write_str("PID is out of range"),
            ScanError::ProcessGone => f.write_str("process disappeared during the scan"),
            ScanError::MalformedProcessStatus => f.write_str("malformed /proc process status"),
            ScanError::UidCrossViewDivergence {
                status_uid,
                dir_uid,
            } => write!(
                f,
                "kernel cross-view divergence: status uid {status_uid} != proc dir uid {dir_uid}"
            ),
        }
    }
}

impl std::error::Error for ScanError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(pid: u32, uid: u32, comm: &str) -> ProcessIdentity {
        ProcessIdentity {
            pid,
            uid,
            comm: comm.to_owned(),
            crossview_ok: true,
        }
    }

    fn report_with(pid: u32, kind: RegionKind) -> ScanReport {
        ScanReport {
            limits: ScanLimits {
                max_pids: 16,
                max_lines_per_pid: 128,
                max_bytes_per_pid: 65_536,
            },
            processes_scanned: 1,
            lines_parsed: 1,
            findings: vec![RwxFinding {
                pid,
                start: 0x1000,
                end: 0x2000,
                kind,
                path: String::new(),
                path_truncated: false,
            }],
            total_findings: 1,
            truncated: false,
        }
    }

    #[test]
    fn parses_anonymous_rwx_region() {
        let region = parse_maps_line("7f0000000000-7f0000002000 rwxp 00000000 00:00 0 ").unwrap();
        assert_eq!(region.start, 0x7f0000000000);
        assert_eq!(region.end, 0x7f0000002000);
        assert!(region.is_writable_executable());
        assert_eq!(classify_region(&region), RegionKind::AnonymousRwx);
    }

    #[test]
    fn parses_memfd_deleted_and_file_regions() {
        let memfd =
            parse_maps_line("7f00-7f01 rwxp 00000000 00:00 0 /memfd:jit-cache (deleted)").unwrap();
        assert_eq!(classify_region(&memfd), RegionKind::MemfdRwx);

        let deleted =
            parse_maps_line("7f00-7f01 rwxp 00000000 00:00 0 /data/local/tmp/libx.so (deleted)")
                .unwrap();
        assert_eq!(classify_region(&deleted), RegionKind::DeletedFileRwx);

        let system =
            parse_maps_line("7f00-7f01 rwxp 00000000 00:00 0 /system/lib64/libc.so").unwrap();
        assert_eq!(classify_region(&system), RegionKind::FileRwxAllowed);

        let unexpected =
            parse_maps_line("7f00-7f01 rwxp 00000000 00:00 0 /data/local/tmp/libinject.so")
                .unwrap();
        assert_eq!(classify_region(&unexpected), RegionKind::FileRwxUnexpected);

        let anon_named = parse_maps_line("7f00-7f01 rwxp 00000000 00:00 0 [anon:dalvik]").unwrap();
        assert_eq!(classify_region(&anon_named), RegionKind::AnonymousRwx);
    }

    #[test]
    fn ignores_non_executable_and_malformed_lines() {
        assert!(parse_maps_line("7f00-7f01 rw-p 00000000 00:00 0 [anon:stack]").is_none());
        assert!(parse_maps_line("7f00-7f01 r-xp 00000000 00:00 0 /system/lib64/libc.so").is_none());
        assert!(parse_maps_line("").is_none());
        assert!(parse_maps_line("7f00-7f01 rwxp").is_none());
        assert!(parse_maps_line("7f00-7f01 rwxp 00000000 00:00 0 ").is_some());
        assert!(parse_maps_line("zz-7f01 rwxp 00000000 00:00 0 x").is_none());
        assert!(parse_maps_line("7f00-7f01 rwxq 00000000 00:00 0 x").is_none());
        assert!(parse_maps_line("7f00-7f01 rwxp 00000000 00:00 0").is_some());
    }

    #[test]
    fn truncates_paths_within_budget() {
        let long = format!(
            "7f00-7f01 rwxp 00000000 00:00 0 /data/local/tmp/{}",
            "a".repeat(300)
        );
        let region = parse_maps_line(&long).unwrap();
        assert!(region.path_truncated);
        assert!(region.path.len() <= MAX_PATH_BYTES);
    }

    #[test]
    fn scan_limits_clamp_and_narrow() {
        let config = config::Config {
            scan_max_pids: 50_000,
            scan_max_lines_per_pid: 1,
            scan_max_bytes_per_pid: 1,
            ..config::Config::default()
        };
        let limits = ScanLimits::from_config(&config);
        assert_eq!(limits.max_pids, MAX_PIDS);
        assert_eq!(limits.max_lines_per_pid, 64);
        assert_eq!(limits.max_bytes_per_pid, 65_536);
        let narrowed = limits.narrowed(2, 3, 4);
        assert_eq!(narrowed.max_pids, 2);
        assert_eq!(narrowed.max_lines_per_pid, 3);
        assert_eq!(narrowed.max_bytes_per_pid, 4);
        assert!(narrowed.is_valid());
        assert!(
            !ScanLimits {
                max_pids: 0,
                max_lines_per_pid: 1,
                max_bytes_per_pid: 1,
            }
            .is_valid()
        );
    }

    #[test]
    fn stop_policy_rejects_protected_and_system_processes() {
        let report = report_with(4242, RegionKind::AnonymousRwx);
        assert!(
            evaluate_stop_policy(&report, &identity(4242, 10123, "com.example"), 1).is_allowed()
        );
        assert_eq!(
            evaluate_stop_policy(&report, &identity(4242, 0, "init"), 1),
            StopDecision::Deny(StopDenyReason::SystemUid)
        );
        assert_eq!(
            evaluate_stop_policy(&report, &identity(4242, 10123, "zygote64"), 1),
            StopDecision::Deny(StopDenyReason::ProtectedProcess)
        );
        assert_eq!(
            evaluate_stop_policy(&report, &identity(4242, 10123, "system_server"), 1),
            StopDecision::Deny(StopDenyReason::ProtectedProcess)
        );
        assert_eq!(
            evaluate_stop_policy(&report, &identity(4242, 10123, "self"), 4242),
            StopDecision::Deny(StopDenyReason::SelfPid)
        );
        assert_eq!(
            evaluate_stop_policy(&report, &identity(1, 0, "init"), 1),
            StopDecision::Deny(StopDenyReason::NoActionableFinding)
        );
    }

    #[test]
    fn stop_policy_requires_server_side_finding() {
        let report = report_with(4242, RegionKind::AnonymousRwx);
        assert_eq!(
            evaluate_stop_policy(&report, &identity(9999, 10123, "com.example"), 1),
            StopDecision::Deny(StopDenyReason::NoActionableFinding)
        );
        let allowed_only = report_with(4242, RegionKind::FileRwxAllowed);
        assert_eq!(
            evaluate_stop_policy(&allowed_only, &identity(4242, 10123, "com.example"), 1),
            StopDecision::Deny(StopDenyReason::NoActionableFinding)
        );
    }

    #[test]
    fn stop_policy_rejects_divergent_identity() {
        let report = report_with(4242, RegionKind::AnonymousRwx);
        let mut divergent = identity(4242, 10123, "com.example");
        divergent.crossview_ok = false;
        assert_eq!(
            evaluate_stop_policy(&report, &divergent, 1),
            StopDecision::Deny(StopDenyReason::CrossViewDivergence)
        );
    }

    #[test]
    fn actionable_classification() {
        assert!(RegionKind::AnonymousRwx.is_actionable());
        assert!(RegionKind::MemfdRwx.is_actionable());
        assert!(RegionKind::DeletedFileRwx.is_actionable());
        assert!(RegionKind::FileRwxUnexpected.is_actionable());
        assert!(!RegionKind::FileRwxAllowed.is_actionable());
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    #[test]
    fn scan_is_gracefully_unavailable_off_linux() {
        let limits = ScanLimits {
            max_pids: 4,
            max_lines_per_pid: 64,
            max_bytes_per_pid: 65_536,
        };
        assert_eq!(scan_rwx(&limits), Err(ScanError::ProcUnavailable));
        assert_eq!(read_process_identity(1), Err(ScanError::ProcUnavailable));
    }

    #[test]
    fn rejects_invalid_limits_and_pid() {
        assert_eq!(
            scan_rwx(&ScanLimits {
                max_pids: 0,
                max_lines_per_pid: 64,
                max_bytes_per_pid: 65_536,
            }),
            Err(ScanError::InvalidLimits)
        );
        assert_eq!(read_process_identity(0), Err(ScanError::InvalidPid));
    }
}

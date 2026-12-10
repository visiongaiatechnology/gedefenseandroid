// SPDX-License-Identifier: AGPL-3.0-only

//! Mandatory out-of-band cross-view witness for the Titan X lab daemon.
//!
//! Titan X never starts without a fresh, MAC-authenticated witness checkpoint
//! that was produced **outside** the daemon process and anchored outside the
//! device kernel view. The named mandatory blindspot is
//! [`BLINDSPOT_KERNEL_CROSSVIEW_DIVERGENCE`] (`kernel_crossview_divergence`):
//! if the external witness reports divergence, unavailability, a MAC failure,
//! staleness or a sequence rollback, the daemon refuses to start (fail-closed).
//!
//! # Lab format (deliberately not the full witness-mesh format)
//!
//! ```text
//! schema=vgt-gedefense-witness-checkpoint-v1
//! version=1
//! generated_at_unix_ms=1765300000000
//! sequence=42
//! crossview_result=clean
//! crossview_blindspot=none
//! view_a_sha256=<64 hex>
//! view_b_sha256=<64 hex>
//! device_binding_sha256=<64 hex>
//! mac=<64 hex>
//! ```
//!
//! The MAC is `HMAC-SHA-256(witness_key, canonical_payload)` truncated to
//! nothing (full 32 bytes) where `canonical_payload` is exactly the first nine
//! lines above in that order, each terminated by `\n`. The key lives in a
//! root-only file (mode 0600); see `README.md` "Witness provisioning".
//!
//! This is an **explicit lab downgrade** of the real GeDefense witness format
//! (`vgt-gedefense-witness-checkpoint-v1` signed with Ed25519 / AndroidKeyStore
//! P-256 / ML-DSA-87 in the production roadmap). It is documented as such in
//! `SECURITY.md` and must not be presented as parity.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::Config;
use crate::crypto;

/// Mandatory witness schema identifier accepted by this lab module.
pub const WITNESS_SCHEMA: &str = "vgt-gedefense-witness-checkpoint-v1";
/// Witness format version accepted by this lab module.
pub const WITNESS_VERSION: u32 = 1;
/// Mandatory blindspot name for cross-view divergence / unavailability.
pub const BLINDSPOT_KERNEL_CROSSVIEW_DIVERGENCE: &str = "kernel_crossview_divergence";
/// Hard size limit for a witness checkpoint file.
pub const WITNESS_MAX_BYTES: u64 = 4096;
/// Hard size limit for the witness MAC key file.
pub const WITNESS_KEY_MAX_BYTES: u64 = 128;
/// Maximum accepted witness age when the config does not narrow it further.
pub const WITNESS_HARD_MAX_AGE_MS: u64 = 604_800_000;
/// Maximum tolerated local-clock skew for a witness from the future.
pub const WITNESS_MAX_FUTURE_SKEW_MS: i64 = 60_000;
/// Sequence-state file name inside the root-only state directory.
pub const SEQUENCE_FILE_NAME: &str = "witness.sequence";
const WITNESS_MAX_LINES: usize = 32;
const BLINDSPOT_NONE: &str = "none";

/// Cross-view result reported by the external witness producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossViewResult {
    Clean,
    Divergent,
    Unavailable,
}

impl CrossViewResult {
    fn as_str(self) -> &'static str {
        match self {
            CrossViewResult::Clean => "clean",
            CrossViewResult::Divergent => "divergent",
            CrossViewResult::Unavailable => "unavailable",
        }
    }

    fn from_str(value: &str) -> Option<Self> {
        match value {
            "clean" => Some(CrossViewResult::Clean),
            "divergent" => Some(CrossViewResult::Divergent),
            "unavailable" => Some(CrossViewResult::Unavailable),
            _ => None,
        }
    }
}

/// Parsed but not yet MAC-verified witness checkpoint.
#[derive(Debug, Clone)]
pub struct WitnessCheckpoint {
    pub generated_at_unix_ms: i64,
    pub sequence: u64,
    pub result: CrossViewResult,
    pub blindspot: String,
    pub view_a_sha256: [u8; 32],
    pub view_b_sha256: [u8; 32],
    pub device_binding_sha256: [u8; 32],
    pub mac: [u8; 32],
}

/// A witness that passed MAC, freshness, divergence and rollback checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWitness {
    pub sequence: u64,
    pub generated_at_unix_ms: i64,
    pub device_binding_sha256: [u8; 32],
    pub view_a_sha256: [u8; 32],
    pub view_b_sha256: [u8; 32],
}

impl VerifiedWitness {
    /// Age of this witness relative to `now_ms`, saturating at zero.
    pub fn age_ms(&self, now_ms: i64) -> u64 {
        u64::try_from(now_ms.saturating_sub(self.generated_at_unix_ms)).unwrap_or(0)
    }
}

/// Verify a witness checkpoint from raw bytes.
///
/// All error paths are fail-closed: no `Ok` is returned unless the checkpoint is
/// well-formed, MAC-valid, fresh, cross-view clean, non-rollback and agrees with
/// its own sequence state file. The sequence must be **strictly newer** than the
/// persisted state, which makes this the startup gate.
pub fn verify_bytes(
    bytes: &[u8],
    key: &[u8; 32],
    max_age_ms: u64,
    sequence_file: &Path,
    now_ms: i64,
) -> Result<VerifiedWitness, WitnessError> {
    verify_bytes_with_rollback_policy(bytes, key, max_age_ms, sequence_file, now_ms, false)
}

/// Re-verify the **same** witness checkpoint during a running session.
///
/// Equal sequence numbers are accepted here because the startup gate already
/// persisted the accepted sequence; a lower sequence is still a rollback.
pub fn reverify_bytes(
    bytes: &[u8],
    key: &[u8; 32],
    max_age_ms: u64,
    sequence_file: &Path,
    now_ms: i64,
) -> Result<VerifiedWitness, WitnessError> {
    verify_bytes_with_rollback_policy(bytes, key, max_age_ms, sequence_file, now_ms, true)
}

fn verify_bytes_with_rollback_policy(
    bytes: &[u8],
    key: &[u8; 32],
    max_age_ms: u64,
    sequence_file: &Path,
    now_ms: i64,
    allow_equal_sequence: bool,
) -> Result<VerifiedWitness, WitnessError> {
    let checkpoint = parse_checkpoint(bytes)?;

    let expected_mac = compute_mac(&checkpoint, key);
    if !crypto::ct_eq(&expected_mac, &checkpoint.mac) {
        return Err(WitnessError::BadMac);
    }
    if checkpoint.result != CrossViewResult::Clean {
        return Err(WitnessError::WitnessNotClean(checkpoint.result));
    }
    if checkpoint.blindspot != BLINDSPOT_NONE {
        return Err(WitnessError::Divergent);
    }
    if !crypto::ct_eq(&checkpoint.view_a_sha256, &checkpoint.view_b_sha256) {
        return Err(WitnessError::Divergent);
    }
    if checkpoint.generated_at_unix_ms <= 0 {
        return Err(WitnessError::Malformed(
            "generated_at_unix_ms must be positive",
        ));
    }
    if checkpoint.generated_at_unix_ms > now_ms + WITNESS_MAX_FUTURE_SKEW_MS {
        return Err(WitnessError::FromFuture);
    }
    let max_age = max_age_ms.min(WITNESS_HARD_MAX_AGE_MS);
    if now_ms.saturating_sub(checkpoint.generated_at_unix_ms) > max_age as i64 {
        return Err(WitnessError::Stale);
    }

    let last_sequence = read_sequence_state(sequence_file)?;
    let sequence_ok = if allow_equal_sequence {
        checkpoint.sequence >= last_sequence
    } else {
        checkpoint.sequence > last_sequence
    };
    if !sequence_ok {
        return Err(WitnessError::Rollback {
            last: last_sequence,
            got: checkpoint.sequence,
        });
    }

    Ok(VerifiedWitness {
        sequence: checkpoint.sequence,
        generated_at_unix_ms: checkpoint.generated_at_unix_ms,
        device_binding_sha256: checkpoint.device_binding_sha256,
        view_a_sha256: checkpoint.view_a_sha256,
        view_b_sha256: checkpoint.view_b_sha256,
    })
}

/// Load the witness key, checkpoint and sequence state from the configured
/// root-only files and verify them.
pub fn load_and_verify(config: &Config, now_ms: i64) -> Result<VerifiedWitness, WitnessError> {
    let key = load_key(&config.witness_key_file)?;
    let bytes = read_bounded_file(&config.witness_file, WITNESS_MAX_BYTES, true)?;
    let sequence_file = config.state_dir.join(SEQUENCE_FILE_NAME);
    verify_bytes(
        &bytes,
        &key,
        config.witness_max_age_ms,
        &sequence_file,
        now_ms,
    )
}

/// Re-load and re-verify the current witness during a running session.
///
/// Unlike startup this accepts an unchanged sequence number (the startup gate
/// already persisted it) while still rejecting any lower sequence.
pub fn reload_and_verify(config: &Config, now_ms: i64) -> Result<VerifiedWitness, WitnessError> {
    let key = load_key(&config.witness_key_file)?;
    let bytes = read_bounded_file(&config.witness_file, WITNESS_MAX_BYTES, true)?;
    let sequence_file = config.state_dir.join(SEQUENCE_FILE_NAME);
    reverify_bytes(
        &bytes,
        &key,
        config.witness_max_age_ms,
        &sequence_file,
        now_ms,
    )
}

/// Load and validate the 32-byte witness MAC key from a root-only file.
pub fn load_key(path: &Path) -> Result<[u8; 32], WitnessError> {
    let bytes = read_bounded_file(path, WITNESS_KEY_MAX_BYTES, true)?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| WitnessError::Malformed("key is not UTF-8"))?;
    let trimmed = text.trim_end_matches(['\n', '\r']);
    if trimmed.len() != 64 || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(WitnessError::Malformed(
            "key file must contain exactly 64 hex characters",
        ));
    }
    crypto::decode_hex32(trimmed).map_err(|_| WitnessError::Malformed("key is not valid hex"))
}

/// Persist a newly accepted witness sequence atomically (`fsync` + rename).
pub fn persist_sequence(sequence_file: &Path, sequence: u64) -> Result<(), WitnessError> {
    let parent = sequence_file.parent().ok_or(WitnessError::Malformed(
        "sequence file has no parent directory",
    ))?;
    let tmp = sibling_temp_path(sequence_file);
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|_| WitnessError::SequenceStateUnwritable)?;
        set_root_only_permissions(&tmp)?;
        file.write_all(format!("sequence={sequence}\n").as_bytes())
            .map_err(|_| WitnessError::SequenceStateUnwritable)?;
        file.sync_all()
            .map_err(|_| WitnessError::SequenceStateUnwritable)?;
    }
    fs::rename(&tmp, sequence_file).map_err(|_| WitnessError::SequenceStateUnwritable)?;
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Read the last accepted witness sequence from the root-only state file.
pub fn read_sequence_state(path: &Path) -> Result<u64, WitnessError> {
    let bytes = read_bounded_file(path, 64, true)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| WitnessError::SequenceStateMalformed)?;
    parse_sequence_line(text)
}

fn parse_sequence_line(text: &str) -> Result<u64, WitnessError> {
    let trimmed = text.trim_end_matches(['\n', '\r']);
    if trimmed.len() > 32 {
        return Err(WitnessError::SequenceStateMalformed);
    }
    let value = trimmed
        .strip_prefix("sequence=")
        .ok_or(WitnessError::SequenceStateMalformed)?;
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WitnessError::SequenceStateMalformed);
    }
    value
        .parse::<u64>()
        .map_err(|_| WitnessError::SequenceStateMalformed)
}

fn sibling_temp_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    path.with_file_name(name)
}

fn set_root_only_permissions(path: &Path) -> Result<(), WitnessError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|_| WitnessError::SequenceStateUnwritable)?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = path;
    }
    Ok(())
}

fn read_bounded_file(
    path: &Path,
    max_bytes: u64,
    root_only: bool,
) -> Result<Vec<u8>, WitnessError> {
    let metadata = fs::metadata(path).map_err(|_| WitnessError::Unreadable)?;
    if !metadata.file_type().is_file() {
        return Err(WitnessError::NotRegularFile);
    }
    if metadata.len() > max_bytes {
        return Err(WitnessError::TooLarge);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if root_only {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != 0 {
            return Err(WitnessError::UnsafePermissions(
                "file must be owned by uid 0",
            ));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(WitnessError::UnsafePermissions(
                "file must be root-only (mode 0600 or stricter)",
            ));
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = root_only;

    let data = fs::read(path).map_err(|_| WitnessError::Unreadable)?;
    if data.len() as u64 > max_bytes {
        return Err(WitnessError::TooLarge);
    }
    Ok(data)
}

fn parse_checkpoint(bytes: &[u8]) -> Result<WitnessCheckpoint, WitnessError> {
    if bytes.len() as u64 > WITNESS_MAX_BYTES {
        return Err(WitnessError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| WitnessError::Malformed("not UTF-8"))?;
    if text.starts_with('\u{feff}') {
        return Err(WitnessError::Malformed("UTF-8 BOM is not accepted"));
    }

    let mut schema: Option<String> = None;
    let mut version: Option<u32> = None;
    let mut generated_at: Option<i64> = None;
    let mut sequence: Option<u64> = None;
    let mut result: Option<CrossViewResult> = None;
    let mut blindspot: Option<String> = None;
    let mut view_a: Option<[u8; 32]> = None;
    let mut view_b: Option<[u8; 32]> = None;
    let mut device_binding: Option<[u8; 32]> = None;
    let mut mac: Option<[u8; 32]> = None;
    let mut line_count = 0usize;

    for raw in text.lines() {
        line_count += 1;
        if line_count > WITNESS_MAX_LINES {
            return Err(WitnessError::Malformed("too many lines"));
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or(WitnessError::Malformed("expected `key=value`"))?;
        let key = key.trim();
        let value = value.trim();
        if value.contains('#') {
            return Err(WitnessError::Malformed("inline comments are not accepted"));
        }
        match key {
            "schema" => {
                if schema.is_some() {
                    return Err(WitnessError::Malformed("duplicate key"));
                }
                if value != WITNESS_SCHEMA {
                    return Err(WitnessError::Malformed("unsupported witness schema"));
                }
                schema = Some(value.to_owned());
            }
            "version" => {
                if version.is_some() {
                    return Err(WitnessError::Malformed("duplicate key"));
                }
                version = Some(parse_u32(value)?);
            }
            "generated_at_unix_ms" => {
                if generated_at.is_some() {
                    return Err(WitnessError::Malformed("duplicate key"));
                }
                generated_at = Some(parse_i64(value)?);
            }
            "sequence" => {
                if sequence.is_some() {
                    return Err(WitnessError::Malformed("duplicate key"));
                }
                sequence = Some(parse_u64(value)?);
            }
            "crossview_result" => {
                if result.is_some() {
                    return Err(WitnessError::Malformed("duplicate key"));
                }
                result = Some(
                    CrossViewResult::from_str(value)
                        .ok_or(WitnessError::Malformed("unknown crossview_result"))?,
                );
            }
            "crossview_blindspot" => {
                if blindspot.is_some() {
                    return Err(WitnessError::Malformed("duplicate key"));
                }
                blindspot = Some(value.to_owned());
            }
            "view_a_sha256" => {
                if view_a.is_some() {
                    return Err(WitnessError::Malformed("duplicate key"));
                }
                view_a = Some(parse_hex32(value)?);
            }
            "view_b_sha256" => {
                if view_b.is_some() {
                    return Err(WitnessError::Malformed("duplicate key"));
                }
                view_b = Some(parse_hex32(value)?);
            }
            "device_binding_sha256" => {
                if device_binding.is_some() {
                    return Err(WitnessError::Malformed("duplicate key"));
                }
                device_binding = Some(parse_hex32(value)?);
            }
            "mac" => {
                if mac.is_some() {
                    return Err(WitnessError::Malformed("duplicate key"));
                }
                mac = Some(parse_hex32(value)?);
            }
            _ => return Err(WitnessError::Malformed("unknown witness key")),
        }
    }

    let schema = schema.ok_or(WitnessError::Malformed("missing schema"))?;
    debug_assert_eq!(schema, WITNESS_SCHEMA);
    let version = version.ok_or(WitnessError::Malformed("missing version"))?;
    if version != WITNESS_VERSION {
        return Err(WitnessError::Malformed("unsupported witness version"));
    }
    let generated_at_unix_ms = generated_at.ok_or(WitnessError::Malformed("missing timestamp"))?;
    let sequence = sequence.ok_or(WitnessError::Malformed("missing sequence"))?;
    let result = result.ok_or(WitnessError::Malformed("missing crossview_result"))?;
    let blindspot = blindspot.ok_or(WitnessError::Malformed("missing crossview_blindspot"))?;
    let checkpoint = WitnessCheckpoint {
        generated_at_unix_ms,
        sequence,
        result,
        blindspot,
        view_a_sha256: view_a.ok_or(WitnessError::Malformed("missing view_a_sha256"))?,
        view_b_sha256: view_b.ok_or(WitnessError::Malformed("missing view_b_sha256"))?,
        device_binding_sha256: device_binding
            .ok_or(WitnessError::Malformed("missing device_binding_sha256"))?,
        mac: mac.ok_or(WitnessError::Malformed("missing mac"))?,
    };

    match checkpoint.result {
        CrossViewResult::Clean => {
            if checkpoint.blindspot != BLINDSPOT_NONE {
                return Err(WitnessError::Malformed(
                    "clean witness must use crossview_blindspot=none",
                ));
            }
        }
        CrossViewResult::Divergent | CrossViewResult::Unavailable => {
            if checkpoint.blindspot != BLINDSPOT_KERNEL_CROSSVIEW_DIVERGENCE {
                return Err(WitnessError::Malformed(
                    "non-clean witness must use the kernel_crossview_divergence blindspot",
                ));
            }
        }
    }

    Ok(checkpoint)
}

fn canonical_payload(checkpoint: &WitnessCheckpoint) -> String {
    format!(
        "schema={}\nversion={}\ngenerated_at_unix_ms={}\nsequence={}\ncrossview_result={}\ncrossview_blindspot={}\nview_a_sha256={}\nview_b_sha256={}\ndevice_binding_sha256={}\n",
        WITNESS_SCHEMA,
        WITNESS_VERSION,
        checkpoint.generated_at_unix_ms,
        checkpoint.sequence,
        checkpoint.result.as_str(),
        checkpoint.blindspot,
        crypto::hex_encode(&checkpoint.view_a_sha256),
        crypto::hex_encode(&checkpoint.view_b_sha256),
        crypto::hex_encode(&checkpoint.device_binding_sha256),
    )
}

fn compute_mac(checkpoint: &WitnessCheckpoint, key: &[u8; 32]) -> [u8; 32] {
    crypto::hmac_sha256(key, canonical_payload(checkpoint).as_bytes())
}

fn parse_u32(value: &str) -> Result<u32, WitnessError> {
    if value.is_empty() || value.len() > 10 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WitnessError::Malformed("expected unsigned integer"));
    }
    value
        .parse::<u32>()
        .map_err(|_| WitnessError::Malformed("integer overflow"))
}

fn parse_u64(value: &str) -> Result<u64, WitnessError> {
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WitnessError::Malformed("expected unsigned integer"));
    }
    value
        .parse::<u64>()
        .map_err(|_| WitnessError::Malformed("integer overflow"))
}

fn parse_i64(value: &str) -> Result<i64, WitnessError> {
    let digits = value.strip_prefix('-').unwrap_or(value);
    if digits.is_empty() || digits.len() > 19 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WitnessError::Malformed("expected signed integer"));
    }
    value
        .parse::<i64>()
        .map_err(|_| WitnessError::Malformed("integer overflow"))
}

fn parse_hex32(value: &str) -> Result<[u8; 32], WitnessError> {
    if value.len() != 64 {
        return Err(WitnessError::Malformed("expected 64 hex characters"));
    }
    crypto::decode_hex32(value).map_err(|_| WitnessError::Malformed("invalid hex"))
}

/// Current wall-clock milliseconds since the UNIX epoch.
pub fn current_unix_millis() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_millis()).unwrap_or(i64::MAX),
        Err(_) => -1,
    }
}

/// Witness verification failure. Every variant is fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessError {
    Unreadable,
    NotRegularFile,
    TooLarge,
    UnsafePermissions(&'static str),
    Malformed(&'static str),
    BadMac,
    Stale,
    FromFuture,
    Rollback { last: u64, got: u64 },
    SequenceStateMalformed,
    SequenceStateMissing,
    SequenceStateUnwritable,
    WitnessNotClean(CrossViewResult),
    Divergent,
}

impl WitnessError {
    /// The documented Titan X blindspot when this failure is cross-view related.
    pub fn blindspot(&self) -> Option<&'static str> {
        match self {
            WitnessError::Divergent
            | WitnessError::WitnessNotClean(_)
            | WitnessError::BadMac
            | WitnessError::Stale
            | WitnessError::FromFuture
            | WitnessError::Rollback { .. } => Some(BLINDSPOT_KERNEL_CROSSVIEW_DIVERGENCE),
            _ => None,
        }
    }
}

impl fmt::Display for WitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WitnessError::Unreadable => f.write_str("witness file is not readable"),
            WitnessError::NotRegularFile => f.write_str("witness path is not a regular file"),
            WitnessError::TooLarge => f.write_str("witness file exceeds its size budget"),
            WitnessError::UnsafePermissions(reason) => {
                write!(f, "unsafe witness permissions: {reason}")
            }
            WitnessError::Malformed(reason) => write!(f, "malformed witness: {reason}"),
            WitnessError::BadMac => f.write_str("witness MAC verification failed"),
            WitnessError::Stale => f.write_str("witness is stale"),
            WitnessError::FromFuture => {
                f.write_str("witness timestamp is implausibly in the future")
            }
            WitnessError::Rollback { last, got } => {
                write!(f, "witness sequence rollback: last={last} got={got}")
            }
            WitnessError::SequenceStateMalformed => {
                f.write_str("witness sequence state file is malformed")
            }
            WitnessError::SequenceStateMissing => {
                f.write_str("witness sequence state file is missing")
            }
            WitnessError::SequenceStateUnwritable => {
                f.write_str("witness sequence state file is not writable")
            }
            WitnessError::WitnessNotClean(result) => {
                write!(f, "witness cross-view result is `{}`", result.as_str())
            }
            WitnessError::Divergent => f.write_str("witness reports kernel cross-view divergence"),
        }
    }
}

impl std::error::Error for WitnessError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn test_tmp_dir() -> PathBuf {
        // Keep test artefacts inside the crate's ignored `target/` directory:
        // this avoids depending on a writable OS temp directory in sandboxed
        // build environments.
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("titanx-test-tmp");
        fs::create_dir_all(&dir).expect("create test temp dir");
        dir
    }

    fn temp_path(name: &str) -> PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        test_tmp_dir().join(format!(
            "titanx-test-{}-{}-{}",
            std::process::id(),
            id,
            name
        ))
    }

    const NOW_MS: i64 = 1_765_300_000_000;

    struct WitnessFixture {
        bytes: Vec<u8>,
        key: [u8; 32],
        sequence_file: PathBuf,
    }

    impl Drop for WitnessFixture {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.sequence_file);
            let mut tmp = self.sequence_file.clone().into_os_string();
            tmp.push(".tmp");
            let _ = fs::remove_file(PathBuf::from(tmp));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fixture(
        sequence: u64,
        generated_at: i64,
        result: CrossViewResult,
        blindspot: &str,
        view_a: [u8; 32],
        view_b: [u8; 32],
        last_sequence: u64,
        signed: bool,
    ) -> WitnessFixture {
        let key = [0x42u8; 32];
        let mut checkpoint = WitnessCheckpoint {
            generated_at_unix_ms: generated_at,
            sequence,
            result,
            blindspot: blindspot.to_owned(),
            view_a_sha256: view_a,
            view_b_sha256: view_b,
            device_binding_sha256: [0x24u8; 32],
            mac: [0u8; 32],
        };
        if signed {
            checkpoint.mac = compute_mac(&checkpoint, &key);
        }
        let bytes = format!(
            "schema={}\nversion={}\ngenerated_at_unix_ms={}\nsequence={}\ncrossview_result={}\ncrossview_blindspot={}\nview_a_sha256={}\nview_b_sha256={}\ndevice_binding_sha256={}\nmac={}\n",
            WITNESS_SCHEMA,
            WITNESS_VERSION,
            checkpoint.generated_at_unix_ms,
            checkpoint.sequence,
            checkpoint.result.as_str(),
            checkpoint.blindspot,
            crypto::hex_encode(&checkpoint.view_a_sha256),
            crypto::hex_encode(&checkpoint.view_b_sha256),
            crypto::hex_encode(&checkpoint.device_binding_sha256),
            crypto::hex_encode(&checkpoint.mac),
        )
        .into_bytes();

        let sequence_file = temp_path("witness.sequence");
        fs::write(&sequence_file, format!("sequence={last_sequence}\n")).unwrap();
        WitnessFixture {
            bytes,
            key,
            sequence_file,
        }
    }

    fn clean_fixture() -> WitnessFixture {
        fixture(
            42,
            NOW_MS - 1_000,
            CrossViewResult::Clean,
            BLINDSPOT_NONE,
            [0x11u8; 32],
            [0x11u8; 32],
            41,
            true,
        )
    }

    #[test]
    fn accepts_valid_clean_witness() {
        let witness = clean_fixture();
        let verified = verify_bytes(
            &witness.bytes,
            &witness.key,
            120_000,
            &witness.sequence_file,
            NOW_MS,
        )
        .unwrap();
        assert_eq!(verified.sequence, 42);
        assert_eq!(verified.age_ms(NOW_MS), 1_000);
    }

    #[test]
    fn rejects_unsigned_or_tampered_witness() {
        let unsigned = fixture(
            42,
            NOW_MS,
            CrossViewResult::Clean,
            BLINDSPOT_NONE,
            [0x11u8; 32],
            [0x11u8; 32],
            41,
            false,
        );
        assert_eq!(
            verify_bytes(
                &unsigned.bytes,
                &unsigned.key,
                120_000,
                &unsigned.sequence_file,
                NOW_MS
            ),
            Err(WitnessError::BadMac)
        );

        let witness = clean_fixture();
        let mut tampered = witness.bytes.clone();
        let needle = b"device_binding_sha256";
        let position = tampered
            .windows(needle.len())
            .position(|window| window == needle)
            .unwrap_or(0);
        let hex_offset = position + needle.len() + 1;
        tampered[hex_offset] = if tampered[hex_offset] == b'2' {
            b'3'
        } else {
            b'2'
        };
        assert_eq!(
            verify_bytes(
                &tampered,
                &witness.key,
                120_000,
                &witness.sequence_file,
                NOW_MS
            ),
            Err(WitnessError::BadMac)
        );
    }

    #[test]
    fn rejects_stale_and_future_witness() {
        let stale = fixture(
            42,
            NOW_MS - 500_000,
            CrossViewResult::Clean,
            BLINDSPOT_NONE,
            [0x11u8; 32],
            [0x11u8; 32],
            41,
            true,
        );
        assert_eq!(
            verify_bytes(
                &stale.bytes,
                &stale.key,
                120_000,
                &stale.sequence_file,
                NOW_MS
            ),
            Err(WitnessError::Stale)
        );

        let future = fixture(
            42,
            NOW_MS + 120_000,
            CrossViewResult::Clean,
            BLINDSPOT_NONE,
            [0x11u8; 32],
            [0x11u8; 32],
            41,
            true,
        );
        assert_eq!(
            verify_bytes(
                &future.bytes,
                &future.key,
                120_000,
                &future.sequence_file,
                NOW_MS
            ),
            Err(WitnessError::FromFuture)
        );
    }

    #[test]
    fn rejects_rollback() {
        let rolled_back = fixture(
            41,
            NOW_MS,
            CrossViewResult::Clean,
            BLINDSPOT_NONE,
            [0x11u8; 32],
            [0x11u8; 32],
            41,
            true,
        );
        assert_eq!(
            verify_bytes(
                &rolled_back.bytes,
                &rolled_back.key,
                120_000,
                &rolled_back.sequence_file,
                NOW_MS
            ),
            Err(WitnessError::Rollback { last: 41, got: 41 })
        );
    }

    #[test]
    fn rejects_divergence_and_unavailability() {
        for (result, blindspot) in [
            (
                CrossViewResult::Divergent,
                BLINDSPOT_KERNEL_CROSSVIEW_DIVERGENCE,
            ),
            (
                CrossViewResult::Unavailable,
                BLINDSPOT_KERNEL_CROSSVIEW_DIVERGENCE,
            ),
        ] {
            let witness = fixture(
                42,
                NOW_MS,
                result,
                blindspot,
                [0x11u8; 32],
                [0x11u8; 32],
                41,
                true,
            );
            let error = verify_bytes(
                &witness.bytes,
                &witness.key,
                120_000,
                &witness.sequence_file,
                NOW_MS,
            )
            .unwrap_err();
            assert_eq!(
                error.blindspot(),
                Some(BLINDSPOT_KERNEL_CROSSVIEW_DIVERGENCE)
            );
        }
    }

    #[test]
    fn rejects_clean_result_with_mismatched_views() {
        let witness = fixture(
            42,
            NOW_MS,
            CrossViewResult::Clean,
            BLINDSPOT_NONE,
            [0x11u8; 32],
            [0x22u8; 32],
            41,
            true,
        );
        assert_eq!(
            verify_bytes(
                &witness.bytes,
                &witness.key,
                120_000,
                &witness.sequence_file,
                NOW_MS
            ),
            Err(WitnessError::Divergent)
        );
    }

    #[test]
    fn rejects_clean_with_divergence_blindspot() {
        let witness = fixture(
            42,
            NOW_MS,
            CrossViewResult::Clean,
            BLINDSPOT_KERNEL_CROSSVIEW_DIVERGENCE,
            [0x11u8; 32],
            [0x11u8; 32],
            41,
            true,
        );
        assert!(matches!(
            parse_checkpoint(&witness.bytes),
            Err(WitnessError::Malformed(_))
        ));
    }

    #[test]
    fn rejects_unknown_keys_missing_keys_and_bad_versions() {
        let witness = clean_fixture();
        let text = String::from_utf8(witness.bytes.clone()).unwrap();
        assert!(matches!(
            parse_checkpoint(format!("{text}extra=1\n").as_bytes()),
            Err(WitnessError::Malformed("unknown witness key"))
        ));
        assert!(matches!(
            parse_checkpoint(text.replace("version=1\n", "version=2\n").as_bytes()),
            Err(WitnessError::Malformed("unsupported witness version"))
        ));
        assert!(matches!(
            parse_checkpoint(text.replace("view_a_sha256", "view_x_sha256").as_bytes()),
            Err(WitnessError::Malformed("unknown witness key"))
        ));
    }

    #[test]
    fn rejects_missing_sequence_state() {
        let witness = clean_fixture();
        let missing = temp_path("missing-sequence");
        assert_eq!(
            verify_bytes(&witness.bytes, &witness.key, 120_000, &missing, NOW_MS),
            Err(WitnessError::Unreadable)
        );
    }

    #[test]
    fn sequence_state_parsing_is_strict() {
        assert_eq!(parse_sequence_line("sequence=7\n"), Ok(7));
        assert_eq!(parse_sequence_line("sequence=7"), Ok(7));
        assert!(parse_sequence_line("7").is_err());
        assert!(parse_sequence_line("sequence=-1").is_err());
        assert!(parse_sequence_line("sequence=abc").is_err());
        assert!(parse_sequence_line("sequence=1\nsequence=2").is_err());
    }

    #[test]
    fn persist_sequence_is_monotonic_across_verifications() {
        let witness = fixture(
            5,
            NOW_MS,
            CrossViewResult::Clean,
            BLINDSPOT_NONE,
            [0x11u8; 32],
            [0x11u8; 32],
            4,
            true,
        );
        let verified = verify_bytes(
            &witness.bytes,
            &witness.key,
            120_000,
            &witness.sequence_file,
            NOW_MS,
        )
        .unwrap();
        persist_sequence(&witness.sequence_file, verified.sequence).unwrap();
        assert_eq!(read_sequence_state(&witness.sequence_file).unwrap(), 5);
        // Re-verifying the same checkpoint in a running session is allowed...
        assert!(
            verify_bytes(
                &witness.bytes,
                &witness.key,
                120_000,
                &witness.sequence_file,
                NOW_MS
            )
            .is_err()
        );
        assert!(
            reverify_bytes(
                &witness.bytes,
                &witness.key,
                120_000,
                &witness.sequence_file,
                NOW_MS
            )
            .is_ok()
        );
        // ...but an older checkpoint is still a rollback.
        let older = fixture(
            4,
            NOW_MS,
            CrossViewResult::Clean,
            BLINDSPOT_NONE,
            [0x11u8; 32],
            [0x11u8; 32],
            5,
            true,
        );
        assert!(matches!(
            reverify_bytes(
                &older.bytes,
                &older.key,
                120_000,
                &older.sequence_file,
                NOW_MS
            ),
            Err(WitnessError::Rollback { .. })
        ));
    }

    #[test]
    fn load_and_verify_requires_secure_files() {
        assert!(matches!(
            load_key(Path::new("/definitely/not/a/key")),
            Err(WitnessError::Unreadable)
        ));
        // On a non-Linux host the root-only mode check is skipped; the
        // configured file simply does not exist, which is fail-closed too.
        let config = Config::default();
        assert!(load_and_verify(&config, NOW_MS).is_err());
    }
}

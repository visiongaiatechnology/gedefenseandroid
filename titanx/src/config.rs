// SPDX-License-Identifier: AGPL-3.0-only

//! Strict, bounded configuration for the Titan X lab daemon.
//!
//! The file format is deliberately **not** general TOML: it is a flat,
//! line-oriented `key = value` subset that can be parsed without any external
//! crate. Unknown keys, duplicate keys, inline comments, sections, arrays,
//! escapes and control characters are rejected so that a typo can never
//! silently disable a safety gate.
//!
//! Default is `titan_x.enabled = false`. A missing config, an absent key or a
//! malformed file all leave Titan X disabled.
//!
//! ```text
//! # /data/adb/titanx/titanx.conf   (root:root, mode 0600)
//! titan_x.enabled = false
//! titan_x.state_dir = "/data/adb/titanx"
//! titan_x.allowed_client_uids = "10123"
//! titan_x.caller_pin_sha256 = "0000...0000"   # 64 hex chars
//! titan_x.self_pin_sha256   = "0000...0000"   # 64 hex chars
//! ```

use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::crypto;

/// Hard size limit for the configuration file.
pub const CONFIG_MAX_BYTES: u64 = 64 * 1024;
/// Hard line limit for the configuration file.
pub const CONFIG_MAX_LINES: usize = 256;
/// Default root-only Titan X state directory.
pub const DEFAULT_TITANX_DIR: &str = "/data/adb/titanx";
/// Default configuration path.
pub const DEFAULT_CONFIG_PATH: &str = "/data/adb/titanx/titanx.conf";
/// Lowest Android application UID accepted by the lab module.
pub const MIN_APP_UID: u32 = 10_000;
/// Highest UID accepted (covers multi-user `userId * 100_000 + appId`).
pub const MAX_APP_UID: u32 = 2_000_000;
/// Maximum number of client UIDs provisioned in the lab config.
pub const MAX_ALLOWED_UIDS: usize = 8;

const MAX_PATH_LEN: usize = 200;
const MAX_SOCKET_PATH_LEN: usize = 100; // Linux `sun_path` is 108 bytes incl. NUL.
const MAX_SELINUX_PREFIX_LEN: usize = 64;
const MAX_LIST_VALUE_LEN: usize = 160;

/// Validated, still-to-be-security-checked Titan X configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Master opt-in. Default `false`; the daemon refuses to start otherwise.
    pub enabled: bool,
    /// Root-only state directory (socket, token, witness state, nft rules).
    pub state_dir: PathBuf,
    /// Unix domain control socket path (must stay below `sun_path` limits).
    pub socket_path: PathBuf,
    /// Root-only 32-byte control token file (hex).
    pub token_file: PathBuf,
    /// SHA-256 pin of the control client identity material.
    pub caller_pin_sha256: Option<[u8; 32]>,
    /// SHA-256 pin of the daemon binary itself (`/proc/self/exe`).
    pub self_pin_sha256: Option<[u8; 32]>,
    /// Mandatory out-of-band witness checkpoint file.
    pub witness_file: PathBuf,
    /// Root-only HMAC key for the lab witness checkpoint.
    pub witness_key_file: PathBuf,
    /// Maximum accepted witness age in milliseconds.
    pub witness_max_age_ms: u64,
    /// UIDs allowed to connect to the control socket (checked via SO_PEERCRED).
    pub allowed_client_uids: Vec<u32>,
    /// Required SELinux prefix for the peer (checked via SO_PEERSEC).
    pub expected_peer_selinux_prefix: String,
    /// SIGSTOP containment policy switch. Default `false` (observe only).
    pub sigstop_enabled: bool,
    /// Root-only 32-byte arming token file (hex) for response actions.
    pub arming_token_file: PathBuf,
    /// Maximum `/proc` entries considered per scan.
    pub scan_max_pids: usize,
    /// Maximum maps lines parsed per process.
    pub scan_max_lines_per_pid: usize,
    /// Maximum bytes read from one `/proc/<pid>/maps` file.
    pub scan_max_bytes_per_pid: usize,
    /// Apply generated nftables rules. Default `false` (render/dry-run only).
    pub nftables_apply: bool,
    /// Absolute path to the `nft` binary used for the argv invocation.
    pub nft_path: Option<PathBuf>,
    /// Socket read/write timeout for control frames.
    pub protocol_io_timeout_ms: u64,
}

impl Default for Config {
    fn default() -> Self {
        let state_dir = PathBuf::from(DEFAULT_TITANX_DIR);
        Self {
            enabled: false,
            socket_path: state_dir.join("control.sock"),
            token_file: state_dir.join("control.token"),
            caller_pin_sha256: None,
            self_pin_sha256: None,
            witness_file: state_dir.join("witness.conf"),
            witness_key_file: state_dir.join("witness.key"),
            witness_max_age_ms: 120_000,
            allowed_client_uids: Vec::new(),
            expected_peer_selinux_prefix: String::from("u:r:untrusted_app"),
            sigstop_enabled: false,
            arming_token_file: state_dir.join("arming.token"),
            scan_max_pids: 1024,
            scan_max_lines_per_pid: 8192,
            scan_max_bytes_per_pid: 4 * 1024 * 1024,
            nftables_apply: false,
            nft_path: None,
            protocol_io_timeout_ms: 5_000,
            state_dir,
        }
    }
}

impl Config {
    /// Parse configuration text. Structural validation is included; filesystem
    /// ownership/mode checks happen in [`Config::load`].
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        if text.len() as u64 > CONFIG_MAX_BYTES {
            return Err(ConfigError::TooLarge);
        }
        if text.starts_with('\u{feff}') {
            return Err(ConfigError::Malformed {
                line: 1,
                reason: "UTF-8 BOM is not accepted",
            });
        }

        let mut defaults = Config::default();
        let mut values: Vec<(String, String)> = Vec::new();
        let mut line_no = 0usize;

        for raw in text.lines() {
            line_no += 1;
            if line_no > CONFIG_MAX_LINES {
                return Err(ConfigError::TooManyLines);
            }
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line.split_once('=').ok_or(ConfigError::Malformed {
                line: line_no,
                reason: "expected `key = value`",
            })?;
            let key = key.trim();
            let value = value.trim();
            if key.is_empty() || value.is_empty() {
                return Err(ConfigError::Malformed {
                    line: line_no,
                    reason: "empty key or value",
                });
            }
            if !is_valid_key(key) {
                return Err(ConfigError::Malformed {
                    line: line_no,
                    reason: "key contains unsupported characters",
                });
            }
            if value.contains('#') {
                return Err(ConfigError::Malformed {
                    line: line_no,
                    reason: "inline comments are not accepted",
                });
            }
            if values.iter().any(|(existing, _)| existing == key) {
                return Err(ConfigError::DuplicateKey(key.to_owned()));
            }
            values.push((key.to_owned(), value.to_owned()));
        }

        let mut state_dir: Option<PathBuf> = None;
        let mut socket_path: Option<PathBuf> = None;
        let mut token_file: Option<PathBuf> = None;
        let mut witness_file: Option<PathBuf> = None;
        let mut witness_key_file: Option<PathBuf> = None;
        let mut arming_token_file: Option<PathBuf> = None;
        let mut nft_path: Option<PathBuf> = None;

        for (key, value) in &values {
            match key.as_str() {
                "titan_x.enabled" => defaults.enabled = parse_bool(value)?,
                "titan_x.state_dir" => state_dir = Some(parse_path(value)?),
                "titan_x.socket_path" => socket_path = Some(parse_path(value)?),
                "titan_x.token_file" => token_file = Some(parse_path(value)?),
                "titan_x.caller_pin_sha256" => {
                    defaults.caller_pin_sha256 = Some(parse_hex32(value)?);
                }
                "titan_x.self_pin_sha256" => {
                    defaults.self_pin_sha256 = Some(parse_hex32(value)?);
                }
                "titan_x.witness_file" => witness_file = Some(parse_path(value)?),
                "titan_x.witness_key_file" => witness_key_file = Some(parse_path(value)?),
                "titan_x.witness_max_age_ms" => {
                    defaults.witness_max_age_ms = parse_u64(value)?;
                }
                "titan_x.allowed_client_uids" => {
                    defaults.allowed_client_uids = parse_uid_list(value)?;
                }
                "titan_x.expected_peer_selinux_prefix" => {
                    defaults.expected_peer_selinux_prefix = parse_string(value)?;
                }
                "titan_x.sigstop_enabled" => defaults.sigstop_enabled = parse_bool(value)?,
                "titan_x.arming_token_file" => arming_token_file = Some(parse_path(value)?),
                "titan_x.scan_max_pids" => {
                    defaults.scan_max_pids = usize::try_from(parse_u64(value)?).map_err(|_| {
                        ConfigError::InvalidValue {
                            key: key.clone(),
                            reason: "value does not fit in usize",
                        }
                    })?;
                }
                "titan_x.scan_max_lines_per_pid" => {
                    defaults.scan_max_lines_per_pid =
                        usize::try_from(parse_u64(value)?).map_err(|_| {
                            ConfigError::InvalidValue {
                                key: key.clone(),
                                reason: "value does not fit in usize",
                            }
                        })?;
                }
                "titan_x.scan_max_bytes_per_pid" => {
                    defaults.scan_max_bytes_per_pid =
                        usize::try_from(parse_u64(value)?).map_err(|_| {
                            ConfigError::InvalidValue {
                                key: key.clone(),
                                reason: "value does not fit in usize",
                            }
                        })?;
                }
                "titan_x.nftables_apply" => defaults.nftables_apply = parse_bool(value)?,
                "titan_x.nft_path" => nft_path = Some(parse_path(value)?),
                "titan_x.protocol_io_timeout_ms" => {
                    defaults.protocol_io_timeout_ms = parse_u64(value)?;
                }
                other => return Err(ConfigError::UnknownKey(other.to_owned())),
            }
        }

        if let Some(dir) = state_dir {
            defaults.state_dir = dir;
        }
        defaults.socket_path =
            socket_path.unwrap_or_else(|| defaults.state_dir.join("control.sock"));
        defaults.token_file =
            token_file.unwrap_or_else(|| defaults.state_dir.join("control.token"));
        defaults.witness_file =
            witness_file.unwrap_or_else(|| defaults.state_dir.join("witness.conf"));
        defaults.witness_key_file =
            witness_key_file.unwrap_or_else(|| defaults.state_dir.join("witness.key"));
        defaults.arming_token_file =
            arming_token_file.unwrap_or_else(|| defaults.state_dir.join("arming.token"));
        defaults.nft_path = nft_path;
        defaults.validate()?;
        Ok(defaults)
    }

    /// Load and parse the configuration file, enforcing root-only file safety
    /// on Linux/Android (`uid == 0`, not group/world writable).
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let metadata = fs::metadata(path).map_err(|_| ConfigError::Unreadable)?;
        if !metadata.file_type().is_file() {
            return Err(ConfigError::NotRegularFile);
        }
        if metadata.len() > CONFIG_MAX_BYTES {
            return Err(ConfigError::TooLarge);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != 0 {
                return Err(ConfigError::UnsafePermissions(
                    "configuration file must be owned by uid 0",
                ));
            }
            if metadata.mode() & 0o022 != 0 {
                return Err(ConfigError::UnsafePermissions(
                    "configuration file must not be group/world writable",
                ));
            }
        }
        let mut file = fs::File::open(path).map_err(|_| ConfigError::Unreadable)?;
        let mut text = String::new();
        let read_limit = CONFIG_MAX_BYTES + 1;
        file.by_ref()
            .take(read_limit)
            .read_to_string(&mut text)
            .map_err(|_| ConfigError::InvalidUtf8)?;
        if text.len() as u64 > CONFIG_MAX_BYTES {
            return Err(ConfigError::TooLarge);
        }
        Self::parse(&text)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let state_dir = self.state_dir.to_str().ok_or(ConfigError::InvalidValue {
            key: "titan_x.state_dir".to_owned(),
            reason: "path is not valid UTF-8",
        })?;
        if !is_posix_absolute(&self.state_dir) || state_dir.len() > MAX_PATH_LEN {
            return Err(ConfigError::InvalidValue {
                key: "titan_x.state_dir".to_owned(),
                reason: "must be an absolute path of bounded length",
            });
        }
        let socket = self.socket_path.to_str().ok_or(ConfigError::InvalidValue {
            key: "titan_x.socket_path".to_owned(),
            reason: "path is not valid UTF-8",
        })?;
        if !is_posix_absolute(&self.socket_path)
            || socket.len() > MAX_SOCKET_PATH_LEN
            || socket.len() > MAX_PATH_LEN
        {
            return Err(ConfigError::InvalidValue {
                key: "titan_x.socket_path".to_owned(),
                reason: "must be an absolute path of at most 100 bytes",
            });
        }
        for (key, path) in [
            ("titan_x.token_file", &self.token_file),
            ("titan_x.witness_file", &self.witness_file),
            ("titan_x.witness_key_file", &self.witness_key_file),
            ("titan_x.arming_token_file", &self.arming_token_file),
        ] {
            if !is_posix_absolute(path) || path.as_os_str().len() > MAX_PATH_LEN {
                return Err(ConfigError::InvalidValue {
                    key: key.to_owned(),
                    reason: "must be an absolute path of bounded length",
                });
            }
        }
        if !(30_000..=604_800_000).contains(&self.witness_max_age_ms) {
            return Err(ConfigError::InvalidValue {
                key: "titan_x.witness_max_age_ms".to_owned(),
                reason: "must be within 30000..=604800000",
            });
        }
        if !(1_000..=60_000).contains(&self.protocol_io_timeout_ms) {
            return Err(ConfigError::InvalidValue {
                key: "titan_x.protocol_io_timeout_ms".to_owned(),
                reason: "must be within 1000..=60000",
            });
        }
        if !(1..=4096).contains(&self.scan_max_pids) {
            return Err(ConfigError::InvalidValue {
                key: "titan_x.scan_max_pids".to_owned(),
                reason: "must be within 1..=4096",
            });
        }
        if !(64..=65_536).contains(&self.scan_max_lines_per_pid) {
            return Err(ConfigError::InvalidValue {
                key: "titan_x.scan_max_lines_per_pid".to_owned(),
                reason: "must be within 64..=65536",
            });
        }
        if !(65_536..=16 * 1024 * 1024).contains(&self.scan_max_bytes_per_pid) {
            return Err(ConfigError::InvalidValue {
                key: "titan_x.scan_max_bytes_per_pid".to_owned(),
                reason: "must be within 65536..=16777216",
            });
        }
        if self.allowed_client_uids.len() > MAX_ALLOWED_UIDS {
            return Err(ConfigError::InvalidValue {
                key: "titan_x.allowed_client_uids".to_owned(),
                reason: "at most 8 UIDs are accepted",
            });
        }
        if !self.expected_peer_selinux_prefix.is_empty()
            && (!self.expected_peer_selinux_prefix.starts_with("u:r:")
                || self.expected_peer_selinux_prefix.len() > MAX_SELINUX_PREFIX_LEN
                || !self
                    .expected_peer_selinux_prefix
                    .bytes()
                    .all(|b| (0x20..=0x7e).contains(&b)))
        {
            return Err(ConfigError::InvalidValue {
                key: "titan_x.expected_peer_selinux_prefix".to_owned(),
                reason: "must be a printable SELinux domain prefix starting with `u:r:`",
            });
        }
        if let Some(path) = &self.nft_path {
            let raw = path.to_str().ok_or(ConfigError::InvalidValue {
                key: "titan_x.nft_path".to_owned(),
                reason: "path is not valid UTF-8",
            })?;
            if !is_posix_absolute(path)
                || raw.len() > MAX_PATH_LEN
                || !raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
            {
                return Err(ConfigError::InvalidValue {
                    key: "titan_x.nft_path".to_owned(),
                    reason: "must be a plain absolute path",
                });
            }
        }

        if !self.enabled {
            // Safe defaults: a disabled config may omit all opt-in secrets.
            return Ok(());
        }

        if self.caller_pin_sha256.is_none() {
            return Err(ConfigError::MissingRequired("titan_x.caller_pin_sha256"));
        }
        if self.self_pin_sha256.is_none() {
            return Err(ConfigError::MissingRequired("titan_x.self_pin_sha256"));
        }
        if self.allowed_client_uids.is_empty() {
            return Err(ConfigError::MissingRequired("titan_x.allowed_client_uids"));
        }
        if self.expected_peer_selinux_prefix.is_empty() {
            return Err(ConfigError::MissingRequired(
                "titan_x.expected_peer_selinux_prefix",
            ));
        }
        if self.nftables_apply && self.nft_path.is_none() {
            return Err(ConfigError::MissingRequired("titan_x.nft_path"));
        }
        Ok(())
    }

    /// Short human-readable summary used by `--check` (no secrets).
    pub fn summary(&self) -> String {
        format!(
            "enabled={} state_dir={} socket={} uids={:?} witness_max_age_ms={} scan_max_pids={} nftables_apply={} sigstop_enabled={}",
            self.enabled,
            self.state_dir.display(),
            self.socket_path.display(),
            self.allowed_client_uids,
            self.witness_max_age_ms,
            self.scan_max_pids,
            self.nftables_apply,
            self.sigstop_enabled
        )
    }
}

/// True for a POSIX-style absolute path (`/...`).
///
/// `Path::is_absolute` is host-specific (it is false for `/data/adb/...` on
/// Windows). Titan X configuration describes Android paths, so the parser uses
/// the target platform's notion of "absolute" regardless of the build host.
pub fn is_posix_absolute(path: &Path) -> bool {
    path.to_str().is_some_and(|text| text.starts_with('/'))
}

fn is_valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_'))
}

fn parse_bool(value: &str) -> Result<bool, ConfigError> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(ConfigError::InvalidValue {
            key: String::from("boolean"),
            reason: "expected `true` or `false`",
        }),
    }
}

fn parse_u64(value: &str) -> Result<u64, ConfigError> {
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError::InvalidValue {
            key: String::from("integer"),
            reason: "expected a non-negative decimal integer",
        });
    }
    value.parse::<u64>().map_err(|_| ConfigError::InvalidValue {
        key: String::from("integer"),
        reason: "integer overflow",
    })
}

fn parse_string(value: &str) -> Result<String, ConfigError> {
    if value.len() < 2 || !value.starts_with('"') || !value.ends_with('"') {
        return Err(ConfigError::InvalidValue {
            key: String::from("string"),
            reason: "expected a double-quoted string",
        });
    }
    let inner = &value[1..value.len() - 1];
    if inner.is_empty()
        || inner.len() > MAX_PATH_LEN
        || !inner
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b'"')
    {
        return Err(ConfigError::InvalidValue {
            key: String::from("string"),
            reason: "string must be non-empty printable ASCII without quotes",
        });
    }
    Ok(inner.to_owned())
}

fn parse_path(value: &str) -> Result<PathBuf, ConfigError> {
    let inner = parse_string(value)?;
    Ok(PathBuf::from(inner))
}

fn parse_hex32(value: &str) -> Result<[u8; 32], ConfigError> {
    let inner = parse_string(value)?;
    crypto::decode_hex32(&inner).map_err(|_| ConfigError::InvalidValue {
        key: String::from("sha256 pin"),
        reason: "expected exactly 64 hex characters",
    })
}

fn parse_uid_list(value: &str) -> Result<Vec<u32>, ConfigError> {
    let inner = if value.starts_with('"') {
        parse_string(value)?
    } else {
        value.to_owned()
    };
    if inner.len() > MAX_LIST_VALUE_LEN {
        return Err(ConfigError::InvalidValue {
            key: String::from("titan_x.allowed_client_uids"),
            reason: "UID list is too long",
        });
    }
    let mut uids = Vec::new();
    for part in inner.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(ConfigError::InvalidValue {
                key: String::from("titan_x.allowed_client_uids"),
                reason: "empty UID entry",
            });
        }
        let uid = parse_u64(part)?;
        let uid = u32::try_from(uid).map_err(|_| ConfigError::InvalidValue {
            key: String::from("titan_x.allowed_client_uids"),
            reason: "UID does not fit in u32",
        })?;
        if !is_app_uid(uid) {
            return Err(ConfigError::InvalidValue {
                key: String::from("titan_x.allowed_client_uids"),
                reason: "UID must be an Android application UID >= 10000",
            });
        }
        if uids.contains(&uid) {
            return Err(ConfigError::InvalidValue {
                key: String::from("titan_x.allowed_client_uids"),
                reason: "duplicate UID",
            });
        }
        uids.push(uid);
        if uids.len() > MAX_ALLOWED_UIDS {
            return Err(ConfigError::InvalidValue {
                key: String::from("titan_x.allowed_client_uids"),
                reason: "at most 8 UIDs are accepted",
            });
        }
    }
    Ok(uids)
}

/// True for UIDs this lab module considers Android application/isolated UIDs.
pub fn is_app_uid(uid: u32) -> bool {
    (MIN_APP_UID..=MAX_APP_UID).contains(&uid)
}

/// Configuration error with a stable, non-secret message.
#[derive(Debug)]
pub enum ConfigError {
    Unreadable,
    NotRegularFile,
    TooLarge,
    TooManyLines,
    InvalidUtf8,
    UnsafePermissions(&'static str),
    Malformed { line: usize, reason: &'static str },
    UnknownKey(String),
    DuplicateKey(String),
    InvalidValue { key: String, reason: &'static str },
    MissingRequired(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Unreadable => f.write_str("configuration file is not readable"),
            ConfigError::NotRegularFile => f.write_str("configuration path is not a regular file"),
            ConfigError::TooLarge => f.write_str("configuration file exceeds 64 KiB"),
            ConfigError::TooManyLines => f.write_str("configuration file exceeds 256 lines"),
            ConfigError::InvalidUtf8 => f.write_str("configuration file is not strict UTF-8"),
            ConfigError::UnsafePermissions(reason) => {
                write!(f, "unsafe file permissions: {reason}")
            }
            ConfigError::Malformed { line, reason } => {
                write!(f, "malformed configuration at line {line}: {reason}")
            }
            ConfigError::UnknownKey(key) => write!(f, "unknown configuration key `{key}`"),
            ConfigError::DuplicateKey(key) => write!(f, "duplicate configuration key `{key}`"),
            ConfigError::InvalidValue { key, reason } => {
                write!(f, "invalid value for `{key}`: {reason}")
            }
            ConfigError::MissingRequired(key) => {
                write!(f, "missing required opt-in configuration key `{key}`")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn disabled_sample() -> String {
        String::from(
            "titan_x.enabled = false\n\
             titan_x.state_dir = \"/data/adb/titanx\"\n\
             titan_x.allowed_client_uids = \"10123,10124\"\n",
        )
    }

    fn enabled_sample() -> String {
        let pin = "11".repeat(32);
        format!(
            "titan_x.enabled = true\n\
             titan_x.state_dir = \"/data/adb/titanx\"\n\
             titan_x.allowed_client_uids = \"10123\"\n\
             titan_x.caller_pin_sha256 = \"{pin}\"\n\
             titan_x.self_pin_sha256 = \"{pin}\"\n\
             titan_x.expected_peer_selinux_prefix = \"u:r:untrusted_app\"\n"
        )
    }

    #[test]
    fn default_is_disabled() {
        assert!(!Config::default().enabled);
        assert_eq!(Config::default().witness_max_age_ms, 120_000);
        assert!(!Config::default().sigstop_enabled);
        assert!(!Config::default().nftables_apply);
    }

    #[test]
    fn parses_disabled_sample() {
        let config = Config::parse(&disabled_sample()).unwrap();
        assert!(!config.enabled);
        assert_eq!(config.allowed_client_uids, vec![10123, 10124]);
        assert_eq!(
            config.socket_path,
            PathBuf::from("/data/adb/titanx/control.sock")
        );
    }

    #[test]
    fn parses_enabled_sample() {
        let config = Config::parse(&enabled_sample()).unwrap();
        assert!(config.enabled);
        assert!(config.caller_pin_sha256.is_some());
        assert!(config.self_pin_sha256.is_some());
    }

    #[test]
    fn enabled_requires_pins_and_uids() {
        let config = Config::parse("titan_x.enabled = true\n").unwrap_err();
        assert!(matches!(config, ConfigError::MissingRequired(_)));
        let no_uids = format!(
            "titan_x.enabled = true\n\
             titan_x.caller_pin_sha256 = \"{}\"\n\
             titan_x.self_pin_sha256 = \"{}\"\n",
            "22".repeat(32),
            "22".repeat(32)
        );
        assert!(matches!(
            Config::parse(&no_uids).unwrap_err(),
            ConfigError::MissingRequired("titan_x.allowed_client_uids")
        ));
    }

    #[test]
    fn rejects_unknown_and_duplicate_keys() {
        assert!(matches!(
            Config::parse("titan_x.enabld = true\n").unwrap_err(),
            ConfigError::UnknownKey(_)
        ));
        assert!(matches!(
            Config::parse("titan_x.enabled = false\ntitan_x.enabled = false\n").unwrap_err(),
            ConfigError::DuplicateKey(_)
        ));
    }

    #[test]
    fn rejects_inline_comments_and_sections() {
        assert!(Config::parse("titan_x.enabled = false # nope\n").is_err());
        assert!(Config::parse("[titan_x]\nenabled = false\n").is_err());
    }

    #[test]
    fn rejects_bad_values() {
        assert!(Config::parse("titan_x.enabled = yes\n").is_err());
        assert!(Config::parse("titan_x.scan_max_pids = 0\n").is_err());
        assert!(Config::parse("titan_x.scan_max_pids = 999999\n").is_err());
        assert!(Config::parse("titan_x.scan_max_bytes_per_pid = 1024\n").is_err());
        assert!(Config::parse("titan_x.protocol_io_timeout_ms = 0\n").is_err());
        assert!(Config::parse("titan_x.witness_max_age_ms = 1\n").is_err());
    }

    #[test]
    fn rejects_system_uids_and_bad_hex() {
        assert!(Config::parse("titan_x.allowed_client_uids = \"0\"\n").is_err());
        assert!(Config::parse("titan_x.allowed_client_uids = \"9999\"\n").is_err());
        assert!(Config::parse("titan_x.allowed_client_uids = \"10123,10123\"\n").is_err());
        assert!(Config::parse("titan_x.allowed_client_uids = \"1,2,3,4,5,6,7,8,9\"\n").is_err());
        assert!(
            Config::parse(&format!(
                "titan_x.enabled = true\n\
             titan_x.allowed_client_uids = \"10123\"\n\
             titan_x.caller_pin_sha256 = \"abc\"\n\
             titan_x.self_pin_sha256 = \"{}\"\n",
                "33".repeat(32)
            ))
            .is_err()
        );
    }

    #[test]
    fn rejects_relative_and_oversized_socket_path() {
        assert!(Config::parse("titan_x.socket_path = \"relative.sock\"\n").is_err());
        let long = format!("/data/adb/titanx/{}.sock", "a".repeat(120));
        assert!(Config::parse(&format!("titan_x.socket_path = \"{long}\"\n")).is_err());
    }

    #[test]
    fn nft_apply_requires_nft_path() {
        let text = format!(
            "titan_x.enabled = true\n\
             titan_x.allowed_client_uids = \"10123\"\n\
             titan_x.caller_pin_sha256 = \"{}\"\n\
             titan_x.self_pin_sha256 = \"{}\"\n\
             titan_x.nftables_apply = true\n",
            "44".repeat(32),
            "44".repeat(32)
        );
        assert!(matches!(
            Config::parse(&text).unwrap_err(),
            ConfigError::MissingRequired("titan_x.nft_path")
        ));
        let with_path = format!(
            "titan_x.enabled = true\n\
             titan_x.allowed_client_uids = \"10123\"\n\
             titan_x.caller_pin_sha256 = \"{}\"\n\
             titan_x.self_pin_sha256 = \"{}\"\n\
             titan_x.nftables_apply = true\n\
             titan_x.nft_path = \"/system/bin/nft\"\n",
            "44".repeat(32),
            "44".repeat(32)
        );
        assert!(Config::parse(&with_path).is_ok());
    }

    #[test]
    fn rejects_oversized_config_text() {
        let huge = format!("# {}\n", "x".repeat((CONFIG_MAX_BYTES as usize) + 1));
        assert!(matches!(
            Config::parse(&huge).unwrap_err(),
            ConfigError::TooLarge
        ));
    }

    #[test]
    fn load_reports_missing_file() {
        assert!(Config::load(Path::new("/definitely/not/a/titanx/config")).is_err());
    }

    #[test]
    fn app_uid_bounds() {
        assert!(!is_app_uid(0));
        assert!(!is_app_uid(9_999));
        assert!(is_app_uid(10_000));
        assert!(is_app_uid(2_000_000));
        assert!(!is_app_uid(2_000_001));
    }
}

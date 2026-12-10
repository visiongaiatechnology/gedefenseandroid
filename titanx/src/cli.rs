// SPDX-License-Identifier: AGPL-3.0-only

//! CLI entry point, read-only `--check` diagnostics and the root-only daemon.
//!
//! # Exit codes
//!
//! | code | meaning |
//! |------|---------|
//! | 0 | success / check passed |
//! | 2 | usage error |
//! | 3 | unsupported platform |
//! | 4 | configuration or provisioning file invalid |
//! | 5 | opt-in missing (`titan_x.enabled = false`, the default) |
//! | 6 | not root or root cross-view unavailable |
//! | 7 | mandatory witness refused (fail-closed) |
//! | 8 | fd-0 / cross-view / entropy invariant refused |
//! | 9 | binary hash pin refused |
//! | 10 | socket/runtime failure |
//!
//! Nothing in this file is executed by the Android app: the lab daemon is a
//! separate opt-in binary. The app-side integration (Kotlin client) is
//! intentionally out of scope for this change.

use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{self, Config};
use crate::crypto;
use crate::nftables;
use crate::platform;
use crate::witness;

#[cfg(unix)]
use std::fmt;
#[cfg(unix)]
use std::io;

#[cfg(unix)]
use crate::protocol::{
    self, Capability, EgressPlanRequest, EgressPlanResponse, ErrorResponse, Frame, Hello, HelloAck,
    MessageKind, ScanRequest, ScanResponse, StatusResponse, StopDecisionCode, StopRequest,
    StopResponse, WitnessStateCode, WitnessStatusResponse, error_code,
};
#[cfg(unix)]
use crate::scan;

/// Successful run or passed check.
pub const EXIT_OK: i32 = 0;
/// Command-line usage error.
pub const EXIT_USAGE: i32 = 2;
/// Unsupported platform (Titan X is Linux/Android only).
pub const EXIT_UNSUPPORTED: i32 = 3;
/// Invalid configuration or provisioning file.
pub const EXIT_CONFIG: i32 = 4;
/// Explicit opt-in is missing.
pub const EXIT_OPT_IN: i32 = 5;
/// Not root, or the root cross-view check failed.
pub const EXIT_ROOT: i32 = 6;
/// Mandatory witness refused the start or an action.
pub const EXIT_WITNESS: i32 = 7;
/// A kernel/fd invariant was violated.
pub const EXIT_INVARIANT: i32 = 8;
/// Binary or caller hash pin mismatch.
pub const EXIT_PIN: i32 = 9;
/// Socket or runtime failure.
#[cfg(unix)]
pub const EXIT_RUNTIME: i32 = 10;

/// Maximum request frames handled per control connection.
#[cfg(unix)]
pub const MAX_REQUESTS_PER_CONNECTION: usize = 64;

/// SIGSTOP was not enabled in the root-only config.
#[cfg(unix)]
const STOP_REASON_SIGSTOP_DISABLED: u8 = 9;
/// SIGSTOP requires an armed daemon.
#[cfg(unix)]
const STOP_REASON_NOT_ARMED: u8 = 10;
/// The operator acknowledgement did not match the armed key.
#[cfg(unix)]
const STOP_REASON_ACK_INVALID: u8 = 11;

const USAGE: &str = "\
gedefense-titanx-core — GeDefense Titan X opt-in lab daemon (NOT device-tested)

USAGE:
    gedefense-titanx-core [--config <absolute-path>] [--check]
    gedefense-titanx-core --print-sample-config
    gedefense-titanx-core --version | --help

OPTIONS:
    --config <path>          Root-only configuration file
                             (default: /data/adb/titanx/titanx.conf)
    --check                  Evaluate all start gates read-only, then exit
    --print-sample-config    Print a safe, disabled configuration template
    --version                Print the module version
    --help                   Print this help

The daemon refuses to start unless ALL of the following hold:
  * titan_x.enabled = true (default is false);
  * effective uid 0 verified through two independent kernel views;
  * a fresh, MAC-authenticated mandatory witness (kernel_crossview_divergence
    is fail-closed);
  * the running executable matches titan_x.self_pin_sha256;
  * fd-0 invariants hold (stdin = /dev/null, control fd > 2).";

const SAMPLE_CONFIG: &str = "\
# GeDefense Titan X opt-in lab configuration (root:root, mode 0600).
# Default is disabled. Do not enable on a production or primary device.

titan_x.enabled = false

# Root-only state directory (socket, token, witness state, nft ruleset).
titan_x.state_dir = \"/data/adb/titanx\"

# Provision before enabling:
#   install -d -m 0700 -o root -g root /data/adb/titanx
#   head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n' > control.token
#   chmod 0600 control.token
#
# titan_x.socket_path = \"/data/adb/titanx/control.sock\"
# titan_x.token_file = \"/data/adb/titanx/control.token\"
#
# 64 hex characters: SHA-256 pin of the control client identity material and
# of this daemon binary (``sha256sum gedefense-titanx-core``).
# titan_x.caller_pin_sha256 = \"<64 hex chars>\"
# titan_x.self_pin_sha256 = \"<64 hex chars>\"
#
# Mandatory out-of-band witness (see README.md, \"Witness provisioning\").
# titan_x.witness_file = \"/data/adb/titanx/witness.conf\"
# titan_x.witness_key_file = \"/data/adb/titanx/witness.key\"
# titan_x.witness_max_age_ms = 120000
#
# Android application UIDs allowed to connect (comma separated, max 8).
# titan_x.allowed_client_uids = \"10123\"
# titan_x.expected_peer_selinux_prefix = \"u:r:untrusted_app\"
#
# Response actions are disabled by default. SIGSTOP additionally requires an
# arming token provided through the root-only file below.
# titan_x.sigstop_enabled = false
# titan_x.arming_token_file = \"/data/adb/titanx/arming.token\"
#
# Bounded scan budgets (clamped by hard caps in the daemon).
# titan_x.scan_max_pids = 1024
# titan_x.scan_max_lines_per_pid = 8192
# titan_x.scan_max_bytes_per_pid = 4194304
#
# Declarative nftables UID egress is render-only by default.
# titan_x.nftables_apply = false
# titan_x.nft_path = \"/system/bin/nft\"
#
# titan_x.protocol_io_timeout_ms = 5000
";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    config_path: PathBuf,
    check: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Invocation {
    Run(Args),
    Help,
    Version,
    SampleConfig,
}

/// Tiny, strict manual argument parser: no dependencies, no hidden flags.
fn parse_args(arguments: &[String]) -> Result<Invocation, String> {
    let mut config_path: Option<PathBuf> = None;
    let mut check = false;
    let mut print_sample = false;
    let mut help = false;
    let mut version = false;
    let mut index = 0usize;
    while index < arguments.len() {
        let argument = arguments[index].as_str();
        match argument {
            "--config" => {
                if config_path.is_some() {
                    return Err(String::from("--config given more than once"));
                }
                index += 1;
                let Some(value) = arguments.get(index) else {
                    return Err(String::from("--config requires a path"));
                };
                if value.is_empty() {
                    return Err(String::from("--config path is empty"));
                }
                let path = PathBuf::from(value);
                if !config::is_posix_absolute(&path) {
                    return Err(String::from("--config path must be absolute"));
                }
                config_path = Some(path);
            }
            "--check" => {
                if check {
                    return Err(String::from("--check given more than once"));
                }
                check = true;
            }
            "--print-sample-config" => {
                if print_sample {
                    return Err(String::from("--print-sample-config given more than once"));
                }
                print_sample = true;
            }
            "--version" | "-V" => version = true,
            "--help" | "-h" => help = true,
            other => return Err(format!("unknown argument `{other}`")),
        }
        index += 1;
    }
    if help {
        return Ok(Invocation::Help);
    }
    if version {
        return Ok(Invocation::Version);
    }
    if print_sample {
        return Ok(Invocation::SampleConfig);
    }
    Ok(Invocation::Run(Args {
        config_path: config_path.unwrap_or_else(|| PathBuf::from(config::DEFAULT_CONFIG_PATH)),
        check,
    }))
}

/// Process entry point, returning the documented exit code.
pub fn run(arguments: Vec<String>) -> i32 {
    let invocation = match parse_args(&arguments) {
        Ok(invocation) => invocation,
        Err(reason) => {
            eprintln!("titanx: usage error: {reason}");
            eprintln!("{USAGE}");
            return EXIT_USAGE;
        }
    };
    match invocation {
        Invocation::Help => {
            println!("{USAGE}");
            EXIT_OK
        }
        Invocation::Version => {
            println!(
                "{} {} (Titan X lab, opt-in, NOT device-tested)",
                env!("CARGO_PKG_NAME"),
                env!("CARGO_PKG_VERSION")
            );
            EXIT_OK
        }
        Invocation::SampleConfig => {
            print!("{SAMPLE_CONFIG}");
            EXIT_OK
        }
        Invocation::Run(args) => {
            let config = match Config::load(&args.config_path) {
                Ok(config) => config,
                Err(error) => {
                    eprintln!(
                        "titanx: REFUSED code={EXIT_CONFIG} reason=config_invalid detail={error}"
                    );
                    return EXIT_CONFIG;
                }
            };
            if args.check {
                run_check(&config)
            } else {
                run_daemon(&config)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Provisioning file checks
// ---------------------------------------------------------------------------

fn validate_state_dir(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|_| String::from("state dir is missing"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(String::from("state dir is not a plain directory"));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != 0 {
            return Err(String::from("state dir is not owned by uid 0"));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(String::from("state dir is not root-only (mode 0700)"));
        }
    }
    Ok(())
}

fn read_secret_hex32(path: &Path, label: &str) -> Result<[u8; 32], String> {
    let metadata = fs::metadata(path).map_err(|_| format!("{label} file is missing"))?;
    if !metadata.file_type().is_file() {
        return Err(format!("{label} path is not a regular file"));
    }
    if metadata.len() > 128 {
        return Err(format!("{label} file is too large"));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != 0 {
            return Err(format!("{label} file is not owned by uid 0"));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(format!("{label} file is not root-only (mode 0600)"));
        }
    }
    let bytes = fs::read(path).map_err(|_| format!("{label} file is unreadable"))?;
    if bytes.len() > 128 {
        return Err(format!("{label} file is too large"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{label} file is not UTF-8"))?;
    let trimmed = text.trim_end_matches(['\n', '\r']);
    if trimmed.len() != 64 || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(format!(
            "{label} file must contain exactly 64 hex characters"
        ));
    }
    crypto::decode_hex32(trimmed).map_err(|_| format!("{label} file is not valid hex"))
}

fn load_optional_secret(
    path: &Path,
    required: bool,
    label: &str,
) -> Result<Option<[u8; 32]>, String> {
    if !required && !path.exists() {
        return Ok(None);
    }
    read_secret_hex32(path, label).map(Some)
}

// ---------------------------------------------------------------------------
// Diagnostic check mode
// ---------------------------------------------------------------------------

fn record_failure(slot: &mut Option<(i32, &'static str)>, code: i32, reason: &'static str) {
    if slot.is_none() {
        *slot = Some((code, reason));
    }
}

fn run_check(config: &Config) -> i32 {
    println!("titanx_check=begin");
    println!("titan_x.enabled={}", config.enabled);
    println!("platform={}", std::env::consts::OS);
    println!("platform_supported={}", platform::is_supported());
    println!("config={}", config.summary());

    let mut failure: Option<(i32, &'static str)> = None;
    let mut blindspot: Option<&'static str> = None;

    if !config.enabled {
        record_failure(&mut failure, EXIT_OPT_IN, "opt_in_disabled");
        println!("titanx_check=refused reason=opt_in_disabled");
        return EXIT_OPT_IN;
    }

    if !platform::is_supported() {
        record_failure(&mut failure, EXIT_UNSUPPORTED, "unsupported_platform");
        println!("root_crossview=unavailable");
        println!("stdio_invariants=unavailable");
        println!("witness=unavailable");
        println!("titanx_check=refused reason=unsupported_platform");
        return EXIT_UNSUPPORTED;
    }

    match platform::harden_stdio() {
        Ok(()) => println!("stdio_invariants=passed"),
        Err(error) => {
            println!("stdio_invariants=failed detail={error}");
            record_failure(&mut failure, EXIT_INVARIANT, "stdio_invariant");
        }
    }

    match platform::effective_uid_crossview() {
        Ok(0) => println!("root_crossview=root"),
        Ok(uid) => {
            println!("root_crossview=nonroot uid={uid}");
            record_failure(&mut failure, EXIT_ROOT, "not_root");
        }
        Err(error) => {
            println!("root_crossview=failed detail={error}");
            if matches!(
                error,
                platform::PlatformError::RootCrossViewDivergence { .. }
            ) {
                blindspot = Some(witness::BLINDSPOT_KERNEL_CROSSVIEW_DIVERGENCE);
                record_failure(&mut failure, EXIT_INVARIANT, "kernel_crossview_divergence");
            } else {
                record_failure(&mut failure, EXIT_ROOT, "root_check_failed");
            }
        }
    }

    match platform::generate_random_32() {
        Ok(_) => println!("entropy=available"),
        Err(error) => {
            println!("entropy=unavailable detail={error}");
            record_failure(&mut failure, EXIT_INVARIANT, "entropy_unavailable");
        }
    }

    match validate_state_dir(&config.state_dir) {
        Ok(()) => println!("state_dir=ok"),
        Err(reason) => {
            println!("state_dir=invalid detail={reason}");
            record_failure(&mut failure, EXIT_CONFIG, "state_dir_invalid");
        }
    }

    match read_secret_hex32(&config.token_file, "control token") {
        Ok(_) => println!("control_token=ok"),
        Err(reason) => {
            println!("control_token=invalid detail={reason}");
            record_failure(&mut failure, EXIT_CONFIG, "control_token_invalid");
        }
    }

    let arming_required = config.sigstop_enabled || config.nftables_apply;
    match load_optional_secret(&config.arming_token_file, arming_required, "arming token") {
        Ok(Some(_)) => println!("arming_token=ok"),
        Ok(None) => println!("arming_token=absent (response actions disabled)"),
        Err(reason) => {
            println!("arming_token=invalid detail={reason}");
            record_failure(&mut failure, EXIT_CONFIG, "arming_token_invalid");
        }
    }

    match platform::self_exe_sha256() {
        Ok(digest) => match &config.self_pin_sha256 {
            Some(pin) if crypto::ct_eq(pin, &digest) => println!("binary_pin=match"),
            Some(_) => {
                println!("binary_pin=mismatch");
                record_failure(&mut failure, EXIT_PIN, "binary_pin_mismatch");
            }
            None => {
                println!("binary_pin=missing");
                record_failure(&mut failure, EXIT_PIN, "binary_pin_missing");
            }
        },
        Err(error) => {
            println!("binary_pin=unavailable detail={error}");
            record_failure(&mut failure, EXIT_PIN, "binary_pin_unavailable");
        }
    }

    match witness::load_and_verify(config, witness::current_unix_millis()) {
        Ok(verified) => {
            println!(
                "witness=clean sequence={} age_ms={} device_binding={} view_a={}",
                verified.sequence,
                verified.age_ms(witness::current_unix_millis()),
                crypto::hex_encode(&verified.device_binding_sha256),
                crypto::hex_encode(&verified.view_a_sha256)
            );
        }
        Err(error) => {
            println!("witness=refused detail={error}");
            if let Some(name) = error.blindspot() {
                blindspot = Some(name);
            }
            record_failure(&mut failure, EXIT_WITNESS, "witness_refused");
        }
    }

    if config.nftables_apply {
        match &config.nft_path {
            Some(path) => match nftables::validate_nft_path(path) {
                Ok(()) => println!("nft_path=ok"),
                Err(error) => {
                    println!("nft_path=invalid detail={error}");
                    record_failure(&mut failure, EXIT_CONFIG, "nft_path_invalid");
                }
            },
            None => {
                println!("nft_path=missing");
                record_failure(&mut failure, EXIT_CONFIG, "nft_path_missing");
            }
        }
    }

    if let Some(name) = blindspot {
        println!("blindspot={name}");
    }
    match failure {
        None => {
            println!("titanx_check=passed");
            EXIT_OK
        }
        Some((code, reason)) => {
            println!("titanx_check=refused reason={reason}");
            code
        }
    }
}

// ---------------------------------------------------------------------------
// Daemon startup gates
// ---------------------------------------------------------------------------

fn refuse(code: i32, reason: &str, detail: &str) -> i32 {
    eprintln!("titanx: REFUSED code={code} reason={reason} detail={detail}");
    code
}

fn run_daemon(config: &Config) -> i32 {
    if !config.enabled {
        return refuse(EXIT_OPT_IN, "opt_in_disabled", "titan_x.enabled is false");
    }
    if !platform::is_supported() {
        return refuse(
            EXIT_UNSUPPORTED,
            "unsupported_platform",
            "Titan X requires Linux/Android",
        );
    }
    #[cfg(unix)]
    {
        daemon_main(config)
    }
    #[cfg(not(unix))]
    {
        refuse(
            EXIT_UNSUPPORTED,
            "unsupported_platform",
            "not a Unix platform",
        )
    }
}

#[cfg(unix)]
fn daemon_main(config: &Config) -> i32 {
    // Gate 1: root, verified from two independent kernel views.
    let uid = match platform::effective_uid_crossview() {
        Ok(uid) => uid,
        Err(error) => {
            let blindspot = if matches!(
                error,
                platform::PlatformError::RootCrossViewDivergence { .. }
            ) {
                witness::BLINDSPOT_KERNEL_CROSSVIEW_DIVERGENCE
            } else {
                "root_crossview_unavailable"
            };
            return refuse(EXIT_INVARIANT, blindspot, &error.to_string());
        }
    };
    if uid != 0 {
        return refuse(EXIT_ROOT, "not_root", "effective uid is not 0");
    }

    // Gate 2: fd-0 and stdio invariants.
    if let Err(error) = platform::harden_stdio() {
        return refuse(EXIT_INVARIANT, "fd0_invariant", &error.to_string());
    }
    if let Err(error) = platform::set_private_umask() {
        return refuse(EXIT_INVARIANT, "umask_invariant", &error.to_string());
    }

    // Gate 3: binary hash pin.
    match platform::self_exe_sha256() {
        Ok(digest) => match &config.self_pin_sha256 {
            Some(pin) if crypto::ct_eq(pin, &digest) => {}
            _ => {
                return refuse(
                    EXIT_PIN,
                    "binary_pin_mismatch",
                    "self hash does not match pin",
                );
            }
        },
        Err(error) => {
            return refuse(EXIT_PIN, "binary_pin_unavailable", &error.to_string());
        }
    }

    // Gate 4: provisioning files.
    if let Err(reason) = validate_state_dir(&config.state_dir) {
        return refuse(EXIT_CONFIG, "state_dir_invalid", &reason);
    }
    let token = match read_secret_hex32(&config.token_file, "control token") {
        Ok(token) => token,
        Err(reason) => return refuse(EXIT_CONFIG, "control_token_invalid", &reason),
    };
    let arming_required = config.sigstop_enabled || config.nftables_apply;
    let arming_token =
        match load_optional_secret(&config.arming_token_file, arming_required, "arming token") {
            Ok(token) => token,
            Err(reason) => return refuse(EXIT_CONFIG, "arming_token_invalid", &reason),
        };

    // Gate 5: mandatory out-of-band witness, fail-closed.
    let now_ms = witness::current_unix_millis();
    let verified = match witness::load_and_verify(config, now_ms) {
        Ok(verified) => verified,
        Err(error) => {
            let blindspot = error.blindspot().unwrap_or("witness_unavailable");
            return refuse(EXIT_WITNESS, blindspot, &error.to_string());
        }
    };
    let sequence_file = config.state_dir.join(witness::SEQUENCE_FILE_NAME);
    if let Err(error) = witness::persist_sequence(&sequence_file, verified.sequence) {
        return refuse(
            EXIT_WITNESS,
            "witness_sequence_unwritable",
            &error.to_string(),
        );
    }

    // Gate 6: control socket.
    let (listener, _socket_guard) = match bind_control_socket(config) {
        Ok(bound) => bound,
        Err(reason) => return refuse(EXIT_RUNTIME, "socket_bind_failed", &reason),
    };

    let mut state = DaemonState {
        config: config.clone(),
        token,
        arming_token,
        armed: false,
        last_scan: None,
        witness: verified,
        started: std::time::Instant::now(),
        egress_rule_count: 0,
    };
    println!(
        "titanx: started pid={} socket={} witness_sequence={} capability=minimal",
        std::process::id(),
        config.socket_path.display(),
        state.witness.sequence
    );
    accept_loop(&listener, &mut state)
}

// ---------------------------------------------------------------------------
// Socket and connection handling (Unix only)
// ---------------------------------------------------------------------------

#[cfg(unix)]
struct SocketFileGuard(PathBuf);

#[cfg(unix)]
impl Drop for SocketFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(unix)]
fn bind_control_socket(
    config: &Config,
) -> Result<(std::os::unix::net::UnixListener, SocketFileGuard), String> {
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;

    if !config.socket_path.starts_with(&config.state_dir) {
        return Err(String::from("socket path must live inside the state dir"));
    }
    if let Ok(metadata) = fs::symlink_metadata(&config.socket_path) {
        if metadata.file_type().is_socket() {
            fs::remove_file(&config.socket_path)
                .map_err(|_| String::from("stale control socket is not removable"))?;
        } else {
            return Err(String::from(
                "control socket path exists and is not a socket",
            ));
        }
    }
    let listener = std::os::unix::net::UnixListener::bind(&config.socket_path)
        .map_err(|_| String::from("could not bind the control socket"))?;
    fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o600))
        .map_err(|_| String::from("could not set control socket permissions"))?;
    if listener.as_raw_fd() <= 2 {
        return Err(String::from("control socket landed on a stdio descriptor"));
    }
    Ok((listener, SocketFileGuard(config.socket_path.clone())))
}

#[cfg(unix)]
fn accept_loop(listener: &std::os::unix::net::UnixListener, state: &mut DaemonState) -> i32 {
    loop {
        match listener.accept() {
            Ok((stream, _address)) => match handle_connection(stream, state) {
                Ok(true) => {
                    println!("titanx: shutdown requested");
                    return EXIT_OK;
                }
                Ok(false) => {}
                Err(error) => eprintln!("titanx: connection closed reason={error}"),
            },
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                eprintln!("titanx: accept failed: {error}");
                return EXIT_RUNTIME;
            }
        }
    }
}

#[cfg(unix)]
struct DaemonState {
    config: Config,
    token: [u8; 32],
    arming_token: Option<[u8; 32]>,
    armed: bool,
    last_scan: Option<scan::ScanReport>,
    witness: witness::VerifiedWitness,
    started: std::time::Instant,
    egress_rule_count: u16,
}

#[cfg(unix)]
impl DaemonState {
    fn capability(&self) -> Capability {
        // "Full" is intentionally never reported: process-to-socket attribution
        // is not shipped by this lab module.
        if self.armed {
            Capability::Partial
        } else {
            Capability::Minimal
        }
    }

    fn status(&self) -> StatusResponse {
        StatusResponse {
            enabled: true,
            armed: self.armed,
            root: true,
            witness: WitnessStateCode::Clean,
            capability: self.capability(),
            findings: self
                .last_scan
                .as_ref()
                .map(|report| u16::try_from(report.total_findings).unwrap_or(u16::MAX))
                .unwrap_or(0),
            egress_rules: self.egress_rule_count,
            daemon_pid: std::process::id(),
            uptime_s: u32::try_from(self.started.elapsed().as_secs()).unwrap_or(u32::MAX),
            blindspot: false,
        }
    }

    /// Re-read and re-verify the mandatory witness. Any failure disarms the
    /// daemon and is fail-closed.
    fn refresh_witness(&mut self) -> Result<(), witness::WitnessError> {
        let now_ms = witness::current_unix_millis();
        let verified = witness::reload_and_verify(&self.config, now_ms)?;
        if verified.sequence > self.witness.sequence {
            let sequence_file = self.config.state_dir.join(witness::SEQUENCE_FILE_NAME);
            witness::persist_sequence(&sequence_file, verified.sequence)?;
        }
        self.witness = verified;
        Ok(())
    }
}

#[cfg(unix)]
#[derive(Debug)]
enum ConnError {
    Io(io::Error),
    Frame(protocol::FrameIoError),
    Peer(platform::PlatformError),
    Policy(&'static str),
    Handshake(&'static str),
}

#[cfg(unix)]
impl fmt::Display for ConnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnError::Io(error) => write!(f, "io: {error}"),
            ConnError::Frame(error) => write!(f, "protocol: {error}"),
            ConnError::Peer(error) => write!(f, "peer: {error}"),
            ConnError::Policy(reason) => write!(f, "policy: {reason}"),
            ConnError::Handshake(reason) => write!(f, "handshake: {reason}"),
        }
    }
}

#[cfg(unix)]
impl From<io::Error> for ConnError {
    fn from(error: io::Error) -> Self {
        ConnError::Io(error)
    }
}

#[cfg(unix)]
impl From<protocol::FrameIoError> for ConnError {
    fn from(error: protocol::FrameIoError) -> Self {
        ConnError::Frame(error)
    }
}

#[cfg(unix)]
impl From<platform::PlatformError> for ConnError {
    fn from(error: platform::PlatformError) -> Self {
        ConnError::Peer(error)
    }
}

#[cfg(unix)]
fn send_response(
    stream: &mut std::os::unix::net::UnixStream,
    session_key: &[u8; 32],
    session_id: u64,
    kind: MessageKind,
    payload: Vec<u8>,
) -> Result<(), ConnError> {
    let frame = Frame::new(kind, session_id, payload);
    protocol::write_frame(stream, &frame, Some(session_key))?;
    Ok(())
}

#[cfg(unix)]
fn send_error(
    stream: &mut std::os::unix::net::UnixStream,
    session_key: &[u8; 32],
    session_id: u64,
    code: u16,
) -> Result<(), ConnError> {
    send_response(
        stream,
        session_key,
        session_id,
        MessageKind::ErrorResponse,
        ErrorResponse { code }.encode(),
    )
}

#[cfg(unix)]
fn handle_connection(
    mut stream: std::os::unix::net::UnixStream,
    state: &mut DaemonState,
) -> Result<bool, ConnError> {
    use std::time::Duration;

    let timeout = Duration::from_millis(state.config.protocol_io_timeout_ms);
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    // Invariant: kernel-verified peer, uid allowlist and SELinux domain are all
    // required. There is no "localhost is trusted" shortcut.
    let peer = platform::peer_credentials(&stream)?;
    if !state.config.allowed_client_uids.contains(&peer.uid) {
        return Err(ConnError::Policy("peer uid is not provisioned"));
    }
    if !peer.selinux_matches(&state.config.expected_peer_selinux_prefix) {
        return Err(ConnError::Policy("peer SELinux domain does not match"));
    }

    // Handshake.
    let hello_frame = protocol::read_frame(&mut stream, None)?
        .ok_or(ConnError::Handshake("connection closed before HELLO"))?;
    if hello_frame.kind != MessageKind::Hello {
        return Err(ConnError::Handshake("first frame is not HELLO"));
    }
    let hello = Hello::decode(&hello_frame.payload)
        .map_err(|_| ConnError::Handshake("HELLO payload is malformed"))?;
    if !crypto::ct_eq(&hello.token, &state.token) {
        return Err(ConnError::Handshake("control token mismatch"));
    }
    let Some(caller_pin) = &state.config.caller_pin_sha256 else {
        return Err(ConnError::Handshake("caller pin is not provisioned"));
    };
    if !crypto::ct_eq(caller_pin, &hello.caller_pin_sha256) {
        return Err(ConnError::Handshake("caller hash pin mismatch"));
    }

    let server_nonce = platform::generate_random_32()?;
    let session_key =
        protocol::derive_session_key(&state.token, &hello.client_nonce, &server_nonce);
    let mut session_bytes = [0u8; 8];
    session_bytes.copy_from_slice(&platform::generate_random_32()?[..8]);
    let mut session_id = u64::from_be_bytes(session_bytes);
    if session_id == 0 {
        session_id = 1;
    }
    let ack = HelloAck {
        server_nonce,
        capability: state.capability(),
        max_frame_bytes: protocol::MAX_FRAME_BYTES as u32,
    };
    protocol::write_frame(
        &mut stream,
        &Frame::new(MessageKind::HelloAck, session_id, ack.encode()),
        None,
    )?;

    for _ in 0..MAX_REQUESTS_PER_CONNECTION {
        let Some(frame) = protocol::read_frame(&mut stream, Some(&session_key))? else {
            return Ok(false);
        };
        if frame.session_id != session_id {
            return Err(ConnError::Frame(protocol::FrameIoError::Protocol(
                protocol::ProtocolError::MalformedPayload("session id mismatch"),
            )));
        }
        match frame.kind {
            MessageKind::StatusRequest => {
                send_response(
                    &mut stream,
                    &session_key,
                    session_id,
                    MessageKind::StatusResponse,
                    state.status().encode(),
                )?;
            }
            MessageKind::ArmRequest => {
                handle_arm(&mut stream, &session_key, session_id, state, &frame)?
            }
            MessageKind::ScanRequest => {
                handle_scan(&mut stream, &session_key, session_id, state, &frame)?
            }
            MessageKind::EgressPlanRequest => {
                handle_egress_plan(&mut stream, &session_key, session_id, state, &frame)?
            }
            MessageKind::StopRequest => {
                handle_stop(&mut stream, &session_key, session_id, state, &frame)?
            }
            MessageKind::WitnessStatusRequest => {
                if let Err(error) = state.refresh_witness() {
                    state.armed = false;
                    eprintln!("titanx: witness refresh failed: {error}");
                    send_error(&mut stream, &session_key, session_id, error_code::WITNESS)?;
                    continue;
                }
                let response = WitnessStatusResponse {
                    sequence: state.witness.sequence,
                    generated_at_unix_ms: state.witness.generated_at_unix_ms,
                    clean: true,
                    blindspot: false,
                    view_a_sha256: state.witness.view_a_sha256,
                    view_b_sha256: state.witness.view_b_sha256,
                };
                send_response(
                    &mut stream,
                    &session_key,
                    session_id,
                    MessageKind::WitnessStatusResponse,
                    response.encode(),
                )?;
            }
            MessageKind::ShutdownRequest => {
                send_response(
                    &mut stream,
                    &session_key,
                    session_id,
                    MessageKind::ShutdownResponse,
                    Vec::new(),
                )?;
                return Ok(true);
            }
            other => {
                return Err(ConnError::Frame(protocol::FrameIoError::Protocol(
                    protocol::ProtocolError::MalformedPayload(if other.is_handshake() {
                        "handshake frame inside an authenticated session"
                    } else {
                        "unexpected request kind"
                    }),
                )));
            }
        }
    }
    Err(ConnError::Handshake("request budget exhausted"))
}

#[cfg(unix)]
fn handle_arm(
    stream: &mut std::os::unix::net::UnixStream,
    session_key: &[u8; 32],
    session_id: u64,
    state: &mut DaemonState,
    frame: &Frame,
) -> Result<(), ConnError> {
    let request = match protocol::ArmRequest::decode(&frame.payload) {
        Ok(request) => request,
        Err(_) => {
            return send_error(stream, session_key, session_id, error_code::PROTOCOL);
        }
    };
    let Some(arming_token) = &state.arming_token else {
        return send_error(stream, session_key, session_id, error_code::UNSUPPORTED);
    };
    if !crypto::ct_eq(&request.arming_token, arming_token) {
        state.armed = false;
        return send_error(stream, session_key, session_id, error_code::POLICY);
    }
    if let Err(error) = state.refresh_witness() {
        state.armed = false;
        eprintln!("titanx: arming refused, witness: {error}");
        return send_error(stream, session_key, session_id, error_code::WITNESS);
    }
    state.armed = true;
    send_response(
        stream,
        session_key,
        session_id,
        MessageKind::StatusResponse,
        state.status().encode(),
    )
}

#[cfg(unix)]
fn handle_scan(
    stream: &mut std::os::unix::net::UnixStream,
    session_key: &[u8; 32],
    session_id: u64,
    state: &mut DaemonState,
    frame: &Frame,
) -> Result<(), ConnError> {
    let request = match ScanRequest::decode(&frame.payload) {
        Ok(request) => request,
        Err(_) => return send_error(stream, session_key, session_id, error_code::PROTOCOL),
    };
    let limits = scan::ScanLimits::from_config(&state.config).narrowed(
        request.max_pids,
        request.max_lines_per_pid,
        request.max_bytes_per_pid,
    );
    let report = match scan::scan_rwx(&limits) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("titanx: scan refused: {error}");
            return send_error(stream, session_key, session_id, error_code::IO);
        }
    };
    let response = ScanResponse {
        truncated: report.truncated,
        processes_scanned: report.processes_scanned,
        total_findings: u16::try_from(report.total_findings).unwrap_or(u16::MAX),
        findings: report
            .findings
            .iter()
            .take(protocol::MAX_WIRE_FINDINGS)
            .map(|finding| {
                let mut path = finding.path.as_bytes().to_vec();
                if path.len() > protocol::MAX_WIRE_FINDING_PATH {
                    path.truncate(protocol::MAX_WIRE_FINDING_PATH);
                }
                protocol::WireFinding {
                    pid: finding.pid,
                    start: finding.start,
                    end: finding.end,
                    kind: finding.kind.as_u8(),
                    path,
                }
            })
            .collect(),
    };
    state.last_scan = Some(report);
    let payload = match response.encode() {
        Ok(payload) => payload,
        Err(_) => return send_error(stream, session_key, session_id, error_code::PROTOCOL),
    };
    send_response(
        stream,
        session_key,
        session_id,
        MessageKind::ScanResponse,
        payload,
    )
}

#[cfg(unix)]
fn handle_egress_plan(
    stream: &mut std::os::unix::net::UnixStream,
    session_key: &[u8; 32],
    session_id: u64,
    state: &mut DaemonState,
    frame: &Frame,
) -> Result<(), ConnError> {
    let request = match EgressPlanRequest::decode(&frame.payload) {
        Ok(request) => request,
        Err(_) => return send_error(stream, session_key, session_id, error_code::PROTOCOL),
    };
    let mut rules = Vec::with_capacity(request.rules.len());
    for wire in &request.rules {
        let verdict = match nftables::Verdict::from_wire(wire.verdict) {
            Ok(verdict) => verdict,
            Err(_) => return send_error(stream, session_key, session_id, error_code::INVALID),
        };
        rules.push(nftables::UidRule {
            uid: wire.uid,
            verdict,
        });
    }
    let plan = match nftables::EgressPlan::new(rules) {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("titanx: egress plan refused: {error}");
            return send_error(stream, session_key, session_id, error_code::INVALID);
        }
    };
    let rule_count = u16::try_from(plan.rules().len()).unwrap_or(u16::MAX);

    if request.dry_run || !state.config.nftables_apply {
        let rendered_sha256 = match nftables::dry_run(&plan) {
            nftables::ApplyOutcome::DryRun { rendered_sha256 } => rendered_sha256,
            nftables::ApplyOutcome::Applied { .. } => {
                return send_error(stream, session_key, session_id, error_code::IO);
            }
        };
        let response = EgressPlanResponse {
            rendered_sha256,
            applied: false,
            dry_run: true,
            rule_count,
            error_code: EgressPlanResponse::ERROR_NONE,
        };
        return send_response(
            stream,
            session_key,
            session_id,
            MessageKind::EgressPlanResponse,
            response.encode(),
        );
    }

    if !state.armed {
        return send_error(stream, session_key, session_id, error_code::NOT_ARMED);
    }
    if let Err(error) = state.refresh_witness() {
        state.armed = false;
        eprintln!("titanx: egress apply refused, witness: {error}");
        return send_error(stream, session_key, session_id, error_code::WITNESS);
    }
    let Some(nft_path) = state.config.nft_path.clone() else {
        return send_error(stream, session_key, session_id, error_code::UNSUPPORTED);
    };
    match nftables::apply_declarative(&plan, &nft_path, &state.config.state_dir) {
        Ok(nftables::ApplyOutcome::Applied { rendered_sha256 }) => {
            state.egress_rule_count = rule_count;
            let response = EgressPlanResponse {
                rendered_sha256,
                applied: true,
                dry_run: false,
                rule_count,
                error_code: EgressPlanResponse::ERROR_NONE,
            };
            send_response(
                stream,
                session_key,
                session_id,
                MessageKind::EgressPlanResponse,
                response.encode(),
            )
        }
        Ok(nftables::ApplyOutcome::DryRun { .. }) => {
            send_error(stream, session_key, session_id, error_code::IO)
        }
        Err(error) => {
            eprintln!("titanx: nft apply refused: {error}");
            send_error(stream, session_key, session_id, error_code::IO)
        }
    }
}

#[cfg(unix)]
fn handle_stop(
    stream: &mut std::os::unix::net::UnixStream,
    session_key: &[u8; 32],
    session_id: u64,
    state: &mut DaemonState,
    frame: &Frame,
) -> Result<(), ConnError> {
    let request = match StopRequest::decode(&frame.payload) {
        Ok(request) => request,
        Err(_) => return send_error(stream, session_key, session_id, error_code::PROTOCOL),
    };
    let deny = |reason: u8| StopResponse {
        decision: StopDecisionCode::Denied,
        reason,
    };

    let Some(report) = state.last_scan.as_ref() else {
        let response = deny(scan::StopDenyReason::NotScanned.as_u8());
        return send_response(
            stream,
            session_key,
            session_id,
            MessageKind::StopResponse,
            response.encode(),
        );
    };
    let identity = match scan::read_process_identity(request.pid) {
        Ok(identity) => identity,
        Err(error) => {
            let reason = if matches!(error, scan::ScanError::UidCrossViewDivergence { .. }) {
                scan::StopDenyReason::CrossViewDivergence.as_u8()
            } else {
                scan::StopDenyReason::NotScanned.as_u8()
            };
            let response = deny(reason);
            return send_response(
                stream,
                session_key,
                session_id,
                MessageKind::StopResponse,
                response.encode(),
            );
        }
    };
    let decision = scan::evaluate_stop_policy(report, &identity, std::process::id());
    if let scan::StopDecision::Deny(reason) = decision {
        let response = deny(reason.as_u8());
        return send_response(
            stream,
            session_key,
            session_id,
            MessageKind::StopResponse,
            response.encode(),
        );
    }

    // The operator acknowledgement is an HMAC over the exact PID. It is produced
    // by the app after an explicit operator confirmation; it is not a password.
    let Some(arming_token) = &state.arming_token else {
        let response = deny(STOP_REASON_ACK_INVALID);
        return send_response(
            stream,
            session_key,
            session_id,
            MessageKind::StopResponse,
            response.encode(),
        );
    };
    let mut ack_message = Vec::with_capacity(16 + 4);
    ack_message.extend_from_slice(b"titanx-stop-v1");
    ack_message.extend_from_slice(&request.pid.to_be_bytes());
    let expected_ack = crypto::hmac_sha256(arming_token, &ack_message);
    if !crypto::ct_eq(&expected_ack, &request.operator_ack) {
        let response = deny(STOP_REASON_ACK_INVALID);
        return send_response(
            stream,
            session_key,
            session_id,
            MessageKind::StopResponse,
            response.encode(),
        );
    }
    if !state.config.sigstop_enabled {
        let response = deny(STOP_REASON_SIGSTOP_DISABLED);
        return send_response(
            stream,
            session_key,
            session_id,
            MessageKind::StopResponse,
            response.encode(),
        );
    }
    if !state.armed {
        let response = deny(STOP_REASON_NOT_ARMED);
        return send_response(
            stream,
            session_key,
            session_id,
            MessageKind::StopResponse,
            response.encode(),
        );
    }
    if let Err(error) = state.refresh_witness() {
        state.armed = false;
        eprintln!("titanx: SIGSTOP refused, witness: {error}");
        return send_error(stream, session_key, session_id, error_code::WITNESS);
    }
    match platform::send_sigstop(request.pid) {
        Ok(()) => {
            let response = StopResponse {
                decision: StopDecisionCode::Stopped,
                reason: 0,
            };
            send_response(
                stream,
                session_key,
                session_id,
                MessageKind::StopResponse,
                response.encode(),
            )
        }
        Err(error) => {
            eprintln!("titanx: SIGSTOP failed: {error}");
            send_error(stream, session_key, session_id, error_code::IO)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn parses_default_invocation() {
        assert_eq!(
            parse_args(&[]).unwrap(),
            Invocation::Run(Args {
                config_path: PathBuf::from(config::DEFAULT_CONFIG_PATH),
                check: false,
            })
        );
    }

    #[test]
    fn parses_check_and_config() {
        let parsed = parse_args(&strings(&[
            "--check",
            "--config",
            "/data/adb/titanx/titanx.conf",
        ]))
        .unwrap();
        assert_eq!(
            parsed,
            Invocation::Run(Args {
                config_path: PathBuf::from("/data/adb/titanx/titanx.conf"),
                check: true,
            })
        );
    }

    #[test]
    fn rejects_unknown_duplicate_and_relative_arguments() {
        assert!(parse_args(&strings(&["--exec"])).is_err());
        assert!(parse_args(&strings(&["--check", "--check"])).is_err());
        assert!(parse_args(&strings(&["--config"])).is_err());
        assert!(parse_args(&strings(&["--config", "relative.conf"])).is_err());
        assert!(parse_args(&strings(&["--config", "/a", "--config", "/b"])).is_err());
        assert!(parse_args(&strings(&["positional"])).is_err());
    }

    #[test]
    fn help_wins_over_run() {
        assert_eq!(parse_args(&strings(&["--help"])).unwrap(), Invocation::Help);
        assert_eq!(
            parse_args(&strings(&["--version"])).unwrap(),
            Invocation::Version
        );
        assert_eq!(
            parse_args(&strings(&["--print-sample-config"])).unwrap(),
            Invocation::SampleConfig
        );
    }

    #[test]
    fn sample_config_is_valid_and_disabled() {
        let config = Config::parse(SAMPLE_CONFIG).unwrap();
        assert!(!config.enabled);
        assert_eq!(config.state_dir, PathBuf::from(config::DEFAULT_TITANX_DIR));
    }

    #[test]
    fn secrets_must_be_root_only_hex() {
        assert!(read_secret_hex32(Path::new("/definitely/not/a/token"), "token").is_err());
        assert!(
            load_optional_secret(Path::new("/definitely/not/a/token"), false, "token")
                .unwrap()
                .is_none()
        );
    }
}

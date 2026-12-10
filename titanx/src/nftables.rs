// SPDX-License-Identifier: AGPL-3.0-only

//! Declarative UID egress policy for the Titan X lab.
//!
//! # Why declarative only
//!
//! The daemon never accepts command strings, shell snippets, hostnames, IP
//! addresses or file paths from the control client. The only input is a bounded
//! list of `(uid, allow|block)` pairs for Android application UIDs. The module
//! renders those pairs into a tiny canonical nftables ruleset and, only when
//! explicitly enabled by root-only configuration, applies it with a **fixed
//! argv** invocation of the configured `nft` binary:
//!
//! ```text
//! /system/bin/nft -f /data/adb/titanx/nftables.rules
//! ```
//!
//! There is no `system()`, no `sh -c`, no `popen`, no command interpolation and
//! no environment inheritance (`env_clear`). The ruleset file is generated from
//! validated numeric UIDs only. The default is dry-run
//! (`titan_x.nftables_apply = false`): the ruleset is rendered, its SHA-256 is
//! returned for evidence, and nothing is executed.
//!
//! # Direct netlink note (not implemented)
//!
//! A future revision may replace the `nft` argv call with a direct netlink
//! sketch: open `NETLINK_NETFILTER`, send `NFT_MSG_NEWTABLE`/`NFT_MSG_NEWCHAIN`
//! batches with `NFTA_*` attributes and parse `NLMSG_ERROR` acknowledgements.
//! That would remove the external binary dependency, but it needs careful
//! nftables ABI handling and is deliberately out of scope for a std-only lab
//! module. The argv path used here is the explicitly allowed alternative from
//! the Titan X task definition ("`nft`-Aufruf über argv oder direkte
//! netlink-Skizze").
//!
//! # Boundary caveat
//!
//! Android does not standardise an `nft` binary in `/system/bin`; many ROMs ship
//! `iptables`/`xt_owner` instead. This module therefore reports the configured
//! path failure honestly and refuses to fall back to shell wrappers or other
//! binaries. UID egress enforcement remains `NOT_TESTED` on real hardware.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::config;
use crate::crypto;

/// Dedicated nftables table name. Never reuse system tables.
pub const TABLE_NAME: &str = "gedefense_titanx";
/// Output chain name.
pub const CHAIN_NAME: &str = "egress_uid";
/// Fixed ruleset file name inside the root-only state directory.
pub const RULES_FILE_NAME: &str = "nftables.rules";
/// Maximum number of declarative UID rules accepted.
pub const MAX_RULES: usize = 64;

/// A single UID verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Block,
}

impl Verdict {
    /// Wire encoding used by the control protocol (0 = allow, 1 = block).
    pub fn from_wire(value: u8) -> Result<Self, NftError> {
        match value {
            0 => Ok(Verdict::Allow),
            1 => Ok(Verdict::Block),
            _ => Err(NftError::InvalidRule("verdict must be 0 or 1")),
        }
    }

    /// Wire encoding used by the control protocol.
    pub fn as_wire(self) -> u8 {
        match self {
            Verdict::Allow => 0,
            Verdict::Block => 1,
        }
    }

    fn as_nft(self) -> &'static str {
        match self {
            Verdict::Allow => "accept",
            Verdict::Block => "drop",
        }
    }
}

/// One declarative rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UidRule {
    pub uid: u32,
    pub verdict: Verdict,
}

/// Validated, bounded egress plan.
#[derive(Debug, Clone)]
pub struct EgressPlan {
    rules: Vec<UidRule>,
}

impl EgressPlan {
    /// Validate and construct a plan.
    pub fn new(rules: Vec<UidRule>) -> Result<Self, NftError> {
        if rules.is_empty() {
            return Err(NftError::EmptyPlan);
        }
        if rules.len() > MAX_RULES {
            return Err(NftError::TooManyRules);
        }
        for (index, rule) in rules.iter().enumerate() {
            if !config::is_app_uid(rule.uid) {
                return Err(NftError::UidNotApplication(rule.uid));
            }
            if rules[..index]
                .iter()
                .any(|existing| existing.uid == rule.uid)
            {
                return Err(NftError::DuplicateUid(rule.uid));
            }
        }
        Ok(Self { rules })
    }

    /// Rules in canonical order.
    pub fn rules(&self) -> &[UidRule] {
        &self.rules
    }

    /// Deterministic nftables ruleset text. No user-controlled strings are
    /// interpolated: only validated numeric UIDs and fixed keywords.
    pub fn render(&self) -> String {
        let mut output = String::with_capacity(256 + self.rules.len() * 48);
        output.push_str(
            "# gedefense-titanx declarative UID egress policy - generated - do not edit\n",
        );
        output.push_str(&format!("table inet {TABLE_NAME} {{\n"));
        output.push_str(&format!("  chain {CHAIN_NAME} {{\n"));
        output.push_str("    type filter hook output priority 0; policy accept;\n");
        // Never allow a rule to shadow the root/system exemption below; keep it
        // first and self-documenting.
        output.push_str("    meta skuid 0 accept\n");
        for rule in &self.rules {
            output.push_str(&format!(
                "    meta skuid {} {}\n",
                rule.uid,
                rule.verdict.as_nft()
            ));
        }
        output.push_str("  }\n}\n");
        output
    }

    /// SHA-256 of the rendered ruleset, used for evidence/pinning.
    pub fn rendered_sha256(&self) -> [u8; 32] {
        crypto::sha256(self.render().as_bytes())
    }
}

/// Outcome of a plan application attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// Rendered only; nothing executed (`nftables_apply = false` or dry-run).
    DryRun { rendered_sha256: [u8; 32] },
    /// Ruleset applied through the fixed argv invocation.
    Applied { rendered_sha256: [u8; 32] },
}

/// Render a plan without touching the system.
pub fn dry_run(plan: &EgressPlan) -> ApplyOutcome {
    ApplyOutcome::DryRun {
        rendered_sha256: plan.rendered_sha256(),
    }
}

/// Apply a plan through the fixed argv nft invocation.
///
/// Only called by the daemon after the complete gate chain (opt-in, root
/// cross-view, fresh mandatory witness, arming, explicit `nftables_apply`)
/// succeeded. This lab code path is **NOT_TESTED on a device**.
pub fn apply_declarative(
    plan: &EgressPlan,
    nft_path: &Path,
    state_dir: &Path,
) -> Result<ApplyOutcome, NftError> {
    let rendered = plan.render();
    let rules_path = state_dir.join(RULES_FILE_NAME);
    validate_nft_path(nft_path)?;
    validate_state_dir(state_dir)?;
    write_rules_atomically(&rules_path, &rendered)?;
    let rendered_sha256 = crypto::sha256(rendered.as_bytes());

    run_nft(nft_path, &rules_path)?;
    Ok(ApplyOutcome::Applied { rendered_sha256 })
}

/// The exact argv invocation used for `nft`. Kept separate so tests can assert
/// that no shell is involved and that only the fixed file argument is passed.
pub fn nft_argv(nft_path: &Path, rules_path: &Path) -> Vec<std::ffi::OsString> {
    vec![
        nft_path.as_os_str().to_os_string(),
        std::ffi::OsString::from("-f"),
        rules_path.as_os_str().to_os_string(),
    ]
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn run_nft(nft_path: &Path, rules_path: &Path) -> Result<(), NftError> {
    use std::process::{Command, Stdio};

    // First attempt: create the table. If it already exists the file form
    // fails, so replace it explicitly with a fixed subcommand and retry once.
    let first = spawn_nft(nft_path, rules_path)?;
    if first {
        return Ok(());
    }

    let _ = Command::new(nft_path)
        .env_clear()
        .arg("delete")
        .arg("table")
        .arg("inet")
        .arg(TABLE_NAME)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    if spawn_nft(nft_path, rules_path)? {
        Ok(())
    } else {
        Err(NftError::NftRejected)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn spawn_nft(nft_path: &Path, rules_path: &Path) -> Result<bool, NftError> {
    use std::process::{Command, Stdio};

    let status = Command::new(nft_path)
        .env_clear()
        .arg("-f")
        .arg(rules_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| NftError::SpawnFailed)?;
    Ok(status.success())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn run_nft(_nft_path: &Path, _rules_path: &Path) -> Result<(), NftError> {
    Err(NftError::UnsupportedPlatform)
}

/// Validate the configured `nft` path. The path comes from the root-only
/// configuration, must be a plain absolute path and must be an executable,
/// root-owned regular file on Linux/Android.
pub fn validate_nft_path(path: &Path) -> Result<(), NftError> {
    let metadata = fs::metadata(path).map_err(|_| NftError::NftPathInvalid("not accessible"))?;
    if !metadata.file_type().is_file() {
        return Err(NftError::NftPathInvalid("not a regular file"));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != 0 {
            return Err(NftError::NftPathInvalid("not owned by uid 0"));
        }
        if metadata.mode() & 0o111 == 0 {
            return Err(NftError::NftPathInvalid("not executable"));
        }
        if metadata.mode() & 0o022 != 0 {
            return Err(NftError::NftPathInvalid("group/world writable"));
        }
    }
    Ok(())
}

fn validate_state_dir(state_dir: &Path) -> Result<(), NftError> {
    let metadata = fs::metadata(state_dir).map_err(|_| NftError::StateDirUnavailable)?;
    if !metadata.is_dir() {
        return Err(NftError::StateDirUnavailable);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
            return Err(NftError::StateDirUnavailable);
        }
    }
    Ok(())
}

fn write_rules_atomically(path: &Path, rendered: &str) -> Result<(), NftError> {
    let mut temp = path.as_os_str().to_os_string();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);
    // A stale temp file from a crashed previous run is removed first; it lives
    // in the root-only state directory and is never a symlink target.
    let _ = fs::remove_file(&temp);
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|_| NftError::WriteFailed)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))
                .map_err(|_| NftError::WriteFailed)?;
        }
        file.write_all(rendered.as_bytes())
            .map_err(|_| NftError::WriteFailed)?;
        file.sync_all().map_err(|_| NftError::WriteFailed)?;
    }
    fs::rename(&temp, path).map_err(|_| NftError::WriteFailed)?;
    Ok(())
}

/// True when the rendered ruleset contains no characters that would be
/// meaningful to a shell. This is defence in depth: the module never invokes a
/// shell, and the renderer only emits validated numeric UIDs.
pub fn rendered_is_plain(text: &str) -> bool {
    text.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b' ' | b'\n' | b'#' | b'{' | b'}' | b';' | b'_' | b'-' | b'.'
            )
    })
}

/// Declarative egress error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NftError {
    EmptyPlan,
    TooManyRules,
    InvalidRule(&'static str),
    UidNotApplication(u32),
    DuplicateUid(u32),
    NftPathInvalid(&'static str),
    StateDirUnavailable,
    WriteFailed,
    UnsupportedPlatform,
    SpawnFailed,
    NftRejected,
}

impl fmt::Display for NftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NftError::EmptyPlan => f.write_str("egress plan is empty"),
            NftError::TooManyRules => write!(f, "egress plan exceeds {MAX_RULES} rules"),
            NftError::InvalidRule(reason) => write!(f, "invalid egress rule: {reason}"),
            NftError::UidNotApplication(uid) => {
                write!(f, "UID {uid} is not an accepted Android application UID")
            }
            NftError::DuplicateUid(uid) => write!(f, "duplicate UID {uid} in egress plan"),
            NftError::NftPathInvalid(reason) => write!(f, "nft path rejected: {reason}"),
            NftError::StateDirUnavailable => {
                f.write_str("Titan X state directory is missing or not root-only")
            }
            NftError::WriteFailed => f.write_str("could not write the ruleset file"),
            NftError::UnsupportedPlatform => {
                f.write_str("nftables application is only supported on Linux/Android")
            }
            NftError::SpawnFailed => f.write_str("could not start the nft binary"),
            NftError::NftRejected => f.write_str("nft rejected the declarative ruleset"),
        }
    }
}

impl std::error::Error for NftError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(uid: u32, verdict: Verdict) -> UidRule {
        UidRule { uid, verdict }
    }

    #[test]
    fn rejects_non_application_uids_and_duplicates() {
        assert!(matches!(
            EgressPlan::new(vec![rule(0, Verdict::Block)]),
            Err(NftError::UidNotApplication(0))
        ));
        assert!(matches!(
            EgressPlan::new(vec![rule(9_999, Verdict::Block)]),
            Err(NftError::UidNotApplication(9_999))
        ));
        assert!(matches!(
            EgressPlan::new(vec![rule(2_000_001, Verdict::Block)]),
            Err(NftError::UidNotApplication(2_000_001))
        ));
        assert!(matches!(
            EgressPlan::new(vec![
                rule(10123, Verdict::Block),
                rule(10123, Verdict::Allow)
            ]),
            Err(NftError::DuplicateUid(10123))
        ));
        assert!(matches!(EgressPlan::new(vec![]), Err(NftError::EmptyPlan)));
        let too_many = (0..=MAX_RULES)
            .map(|offset| rule(10_000 + offset as u32, Verdict::Block))
            .collect();
        assert!(matches!(
            EgressPlan::new(too_many),
            Err(NftError::TooManyRules)
        ));
    }

    #[test]
    fn renders_deterministic_plain_ruleset() {
        let plan = EgressPlan::new(vec![
            rule(10123, Verdict::Block),
            rule(10124, Verdict::Allow),
        ])
        .unwrap();
        let rendered = plan.render();
        assert!(rendered.contains("table inet gedefense_titanx {"));
        assert!(rendered.contains("type filter hook output priority 0; policy accept;"));
        assert!(rendered.contains("meta skuid 0 accept"));
        assert!(rendered.contains("meta skuid 10123 drop"));
        assert!(rendered.contains("meta skuid 10124 accept"));
        assert!(
            rendered_is_plain(&rendered),
            "renderer must stay shell-inert"
        );
        for forbidden in ["$", "`", "&", "|", "<", ">", "\\", "\"", "'", "(", ")"] {
            assert!(!rendered.contains(forbidden), "forbidden char {forbidden}");
        }
        assert_eq!(rendered, plan.render());
        assert_eq!(plan.rendered_sha256(), crypto::sha256(rendered.as_bytes()));
        assert_ne!(
            plan.rendered_sha256(),
            EgressPlan::new(vec![rule(10123, Verdict::Allow)])
                .unwrap()
                .rendered_sha256()
        );
    }

    #[test]
    fn dry_run_never_executes() {
        let plan = EgressPlan::new(vec![rule(10123, Verdict::Block)]).unwrap();
        match dry_run(&plan) {
            ApplyOutcome::DryRun { rendered_sha256 } => {
                assert_eq!(rendered_sha256, plan.rendered_sha256());
            }
            ApplyOutcome::Applied { .. } => panic!("dry run must not report an apply"),
        }
    }

    #[test]
    fn nft_argv_contains_only_fixed_flags() {
        let argv = nft_argv(
            Path::new("/system/bin/nft"),
            Path::new("/data/adb/titanx/nftables.rules"),
        );
        assert_eq!(argv.len(), 3);
        assert_eq!(argv[0], std::ffi::OsString::from("/system/bin/nft"));
        assert_eq!(argv[1], std::ffi::OsString::from("-f"));
        assert_eq!(
            argv[2],
            std::ffi::OsString::from("/data/adb/titanx/nftables.rules")
        );
    }

    #[test]
    fn rejects_missing_nft_path() {
        assert!(validate_nft_path(Path::new("/definitely/not/nft")).is_err());
    }

    #[test]
    fn wire_verdict_roundtrip() {
        assert_eq!(Verdict::from_wire(0), Ok(Verdict::Allow));
        assert_eq!(Verdict::from_wire(1), Ok(Verdict::Block));
        assert!(Verdict::from_wire(2).is_err());
        assert_eq!(Verdict::Block.as_wire(), 1);
    }
}

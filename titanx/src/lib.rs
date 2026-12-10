// SPDX-License-Identifier: AGPL-3.0-only

//! # GeDefense Titan X opt-in lab (core library)
//!
//! A separate, **default-disabled** Rust module that is intentionally *not*
//! wired into the Android app, Gradle build, manifest or any existing GeDefense
//! source file. The binary target (`gedefense-titanx-core`) is the root-only
//! lab daemon described in `README.md` and `SECURITY.md`.
//!
//! Hard design rules:
//!
//! * std-only, **zero crate dependencies** (`cargo build --offline`);
//! * Unix-domain control socket only, fixed magic/version, token + hash pin,
//!   64 KiB frame cap, no shell, no arbitrary commands;
//! * `titan_x.enabled = false` by default; start requires explicit opt-in,
//!   root (verified from two kernel views), a fresh mandatory witness, a binary
//!   hash pin and fd-0 invariants;
//! * the mandatory witness blindspot is `kernel_crossview_divergence` and every
//!   failure path is fail-closed;
//! * nftables is declarative only (`nft -f <file>` argv, never a shell);
//! * `/proc/<pid>/maps` scanning is bounded; `SIGSTOP` is policy-gated and never
//!   automatic;
//! * **no claim of on-device validation** — the full Android matrix is
//!   `NOT_TESTED` (see `README.md`).

pub mod cli;
pub mod config;
pub mod crypto;
pub mod nftables;
pub mod platform;
pub mod protocol;
pub mod scan;
pub mod witness;

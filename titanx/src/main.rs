// SPDX-License-Identifier: AGPL-3.0-only

//! `gedefense-titanx-core` — GeDefense Titan X opt-in lab daemon.
//!
//! This binary is deliberately thin: all gates, protocol handling and
//! diagnostics live in the `gedefense_titanx_core` library so they can be
//! unit-tested on a non-Android host. The binary itself is a standard Rust
//! `std` executable for `aarch64-linux-android` (bionic) that must be started
//! as root by an operator, never by the GeDefense app (`su -c` is forbidden).
//!
//! Default behaviour without configuration: **refuse to start**
//! (`titan_x.enabled = false`). See `README.md` and `SECURITY.md` in this
//! directory. The module is **NOT device-tested**.

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(gedefense_titanx_core::cli::run(arguments));
}

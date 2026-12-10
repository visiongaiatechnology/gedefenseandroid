# GeDefense Mobile — Titan X opt-in lab (`titanx/`)

**Status: LAB / RESEARCH MODULE — OPT-IN, DEFAULT DISABLED, NOT DEVICE-TESTED.**
This directory is a **separate** Rust module. It is not built by Gradle, not
packaged into the GeDefense APK, not referenced by the manifest, and not wired
into any existing app source file. It is a deliberately isolated lab daemon for
dedicated rooted test devices; it is **not** a consumer or enterprise feature
and it makes no protection promise.

| Fact | Value |
|---|---|
| Default state | `titan_x.enabled = false` — the daemon refuses to start |
| Target | `aarch64-linux-android` (API 29+) via Android NDK **r27c** (`27.2.12479018`) |
| Dependencies | **zero crates**, std only; `cargo build --offline` works |
| Control channel | private filesystem Unix domain socket, fixed magic/version, token + hash pin, 64 KiB frame cap |
| Actions | declarative nftables UID rules, bounded `/proc/<pid>/maps` RWX scan, policy-gated `SIGSTOP` |
| Mandatory witness | `kernel_crossview_divergence` is the fail-closed blindspot; no witness → no start |
| Device test status | **NOT_TESTED** (see [Verification](#verification)) |

---

## 1. What this module is — and what it is not

**Is:** an opt-in lab daemon (`gedefense-titanx-core`) for dedicated research,
journalist-test, analysis or custom-ROM devices where an operator has explicit
root and wants kernel-near visibility: UID-based egress rules, writable+executable
memory-map scanning and forensic containment (`SIGSTOP`, never `SIGKILL`).

**Is not:**

* a consumer, Play-Store or enterprise default;
* a root-management or rooting tool;
* hidden installation or remote-access functionality;
* a shell bridge (`su -c` from the app is forbidden);
* a bypass for Android security controls;
* proof that rooted-device evidence is trustworthy — see the honesty rules in
  [`SECURITY.md`](SECURITY.md).

The authoritative surrounding context is
`GeDefense_Android_AntiSpyware_Masterkonzept.md` §4.4 (Titan X architecture,
mandatory witness, `kernel_crossview_divergence`) and
`GeDefense_AntiSpyware_Masterkonzept.md` "Stufe 4 — Titan X" (four anti-KernelSU
invariants, `SIGSTOP` containment, nftables UID rules, mandatory witness mesh).

---

## 2. Hard scope of this change

* Only `titanx/**` is created. No app, Gradle, manifest, resource, audit, docs or
  version file of the existing Android project is modified; `VERSION` stays
  `0.33.0`, `VERSION_CODE` stays `79`; nothing is committed.
* No real root, nftables, signal or network action is executed by the build,
  tests or documentation tooling in this change.
* The module is self-contained and can be deleted by removing `titanx/`.

---

## 3. File layout

```text
titanx/
├── Cargo.toml            standalone crate, zero dependencies, release profile
├── Cargo.lock            lockfile (no external packages)
├── .gitignore            ignores target/ and local lab provisioning material
├── README.md             this file
├── SECURITY.md           security boundaries, invariants, residual risks
├── build-android.sh      documented aarch64-linux-android build (NDK r27c)
└── src/
    ├── main.rs           thin binary entry point
    ├── lib.rs            module root and crate-level safety rules
    ├── cli.rs            arguments, `--check` gates, root-only daemon, control handling
    ├── config.rs         strict bounded configuration parser, default disabled
    ├── crypto.rs         dependency-free SHA-256, HMAC-SHA-256, constant-time compare
    ├── protocol.rs       frame format, handshake, session MAC, message allowlist
    ├── nftables.rs       declarative UID egress rendering and argv-only apply
    ├── scan.rs           bounded /proc/<pid>/maps RWX scan + SIGSTOP policy
    ├── platform.rs       fd-0 invariants, cross-view root check, SO_PEERCRED/SO_PEERSEC
    └── witness.rs        mandatory witness verification, freshness, rollback
```

Files beyond the minimum task list (`lib.rs`, `cli.rs`, `config.rs`, `crypto.rs`,
`platform.rs`) are split for the same modularity standard used elsewhere in the
project: every file stays reviewable and tests live next to the code.

---

## 4. Configuration schema (`/data/adb/titanx/titanx.conf`)

The file is a deliberate **strict line-oriented `key = value` subset** — not
general TOML. Comments start with `#` at line start. Unknown keys, duplicate
keys, sections, arrays, inline comments and control characters are rejected, so
a typo cannot silently disable a safety gate. The file and the state directory
must be root-owned; the file must not be group/world writable (mode `0600`
recommended).

| Key | Default | Notes |
|---|---|---|
| `titan_x.enabled` | `false` | Master opt-in. `false` = daemon refuses to start. |
| `titan_x.state_dir` | `/data/adb/titanx` | Root-only (`0700`) directory for socket, token, witness state, nft ruleset. |
| `titan_x.socket_path` | `<state_dir>/control.sock` | Must stay inside `state_dir`, ≤ 100 bytes (`sun_path` limit). |
| `titan_x.token_file` | `<state_dir>/control.token` | 32 random bytes as 64 hex chars, root-only `0600`. Never passed in argv/env. |
| `titan_x.caller_pin_sha256` | — | Required when enabled: 64 hex chars pinned caller identity hash. |
| `titan_x.self_pin_sha256` | — | Required when enabled: SHA-256 pin of this daemon binary. |
| `titan_x.witness_file` | `<state_dir>/witness.conf` | Mandatory witness checkpoint (see §6). |
| `titan_x.witness_key_file` | `<state_dir>/witness.key` | HMAC key for the lab witness, root-only `0600`. |
| `titan_x.witness_max_age_ms` | `120000` | Bounds `30000..=604800000`. |
| `titan_x.allowed_client_uids` | — | Required when enabled: 1..8 Android app UIDs (`>= 10000`), comma separated. |
| `titan_x.expected_peer_selinux_prefix` | `u:r:untrusted_app` | Required when enabled; `SO_PEERSEC` prefix, must start `u:r:`. |
| `titan_x.sigstop_enabled` | `false` | Response-action opt-in (still requires arming + operator ack). |
| `titan_x.arming_token_file` | `<state_dir>/arming.token` | Required when SIGSTOP or nftables apply is enabled. |
| `titan_x.scan_max_pids` | `1024` | Bounds `1..=4096`. |
| `titan_x.scan_max_lines_per_pid` | `8192` | Bounds `64..=65536`. |
| `titan_x.scan_max_bytes_per_pid` | `4194304` | Bounds `65536..=16777216`. |
| `titan_x.nftables_apply` | `false` | `false` = render/dry-run only (no process executed). |
| `titan_x.nft_path` | — | Required when `nftables_apply = true`; plain absolute path, checked root-owned executable. |
| `titan_x.protocol_io_timeout_ms` | `5000` | Bounds `1000..=60000`. |

Generate a safe template without touching the filesystem:

```bash
./build-android.sh && adb push target/aarch64-linux-android/release/gedefense-titanx-core /data/local/tmp/
# on the rooted device, as root:
mkdir -p /data/adb/titanx && chmod 0700 /data/adb/titanx
./gedefense-titanx-core --print-sample-config > /data/adb/titanx/titanx.conf
chmod 0600 /data/adb/titanx/titanx.conf
# edit, provision token/pins/witness/arming, then:
./gedefense-titanx-core --config /data/adb/titanx/titanx.conf --check   # diagnostic gates
./gedefense-titanx-core --config /data/adb/titanx/titanx.conf           # daemon
```

`--check` evaluates the same gates read-only and exits non-zero with a
machine-readable reason line; it never creates actions.

### Start gate chain (all mandatory, in this order)

1. `titan_x.enabled = true` — otherwise exit `5`, before anything else.
2. Platform is Linux/Android — otherwise exit `3`.
3. Effective UID is `0`, verified through **two independent kernel views**
   (`geteuid()` syscall vs `/proc/self/status`); divergence is
   `kernel_crossview_divergence` and exit `8`.
4. fd-0 invariants: stdin is replaced by `/dev/null` and verified via procfs;
   stdout/stderr are valid; the control socket must not occupy fd 0/1/2
   — otherwise exit `8`.
5. The running executable matches `titan_x.self_pin_sha256` — otherwise exit `9`.
6. State directory and provisioned root-only files are safe — otherwise exit `4`.
7. Mandatory witness is well-formed, MAC-valid, fresh, cross-view clean and
   non-rollback; its sequence is persisted — otherwise exit `7`.
8. Socket is bound with mode `0600`; every accepted connection is verified with
   `SO_PEERCRED` **and** `SO_PEERSEC` before the handshake.

Exit codes: `0` ok, `2` usage, `3` unsupported platform, `4` config/provisioning,
`5` opt-in missing, `6` not root, `7` witness refused, `8` invariant, `9` pin,
`10` runtime.

---

## 5. Control protocol (summary)

| Property | Value |
|---|---|
| Transport | `AF_UNIX`, `SOCK_STREAM`, filesystem path inside the root-only state dir |
| Magic / version | `TXV1` / `1` — no negotiation, no downgrade |
| Frame cap | **65 536 bytes total** (20-byte header + ≤65 500-byte payload + 16-byte MAC); length validated before allocation |
| Handshake | `HELLO` carries 32-byte token + 32-byte caller pin + 32-byte client nonce; server replies `HELLO_ACK` with server nonce |
| Session auth | `HMAC-SHA-256(token, "titanx-session-v1" || client_nonce || server_nonce)`; every later frame carries a truncated 128-bit HMAC plus a random session id |
| Commands | strict typed allowlist: `Hello`, `Status`, `Arm`, `Scan`, `EgressPlan`, `StopProcess`, `WitnessStatus`, `Shutdown`, `Error` |
| Forbidden | command strings, file paths from the client, arbitrary PIDs/UIDs, shell/argv passthrough, generic `exec`, keepalives, file-descriptor passing |
| Limits | one connection at a time, 64 request frames per connection, I/O timeouts from config, no unbounded queues |

`--help` prints the operator-facing summary. The wire format is fully unit-tested
on a non-Android host (`protocol::tests`).

---

## 6. Mandatory witness (fail-closed)

Titan X must never trust a single local kernel statement. Startup requires an
out-of-band witness checkpoint produced **outside** this daemon and anchored
outside the device kernel view (Desktop/TV/air-gapped export). The required
blindspot name is **`kernel_crossview_divergence`**.

Lab file format (root-only `0600`):

```text
schema=vgt-gedefense-witness-checkpoint-v1
version=1
generated_at_unix_ms=1765300000000
sequence=42
crossview_result=clean
crossview_blindspot=none
view_a_sha256=<64 hex>
view_b_sha256=<64 hex>
device_binding_sha256=<64 hex>
mac=<64 hex>
```

* MAC = `HMAC-SHA-256(witness_key, canonical_payload)` where the canonical
  payload is exactly the nine lines above in that order, each terminated by
  `\n`. `view_a_sha256` must equal `view_b_sha256` for `clean` (two independent
  observations of the same canonical fact must agree).
* Startup requires a **strictly newer** sequence than
  `/data/adb/titanx/witness.sequence` (bootstrap with `sequence=0`). A lower or
  equal sequence at startup is a rollback and fails closed. During a running
  session the same checkpoint may be re-verified (equal sequence allowed) but a
  lowering sequence still fails.
* Failure classes that fail closed: missing/malformed file, bad MAC, stale or
  future timestamp, `divergent`, `unavailable`, clean-with-different-views,
  equal/rollback sequence, missing sequence state.
* This lab format is an **explicit downgrade** of the production witness-mesh
  format (Ed25519 / AndroidKeyStore P-256 / ML-DSA-87 in the roadmap). Do not
  present it as parity.

Without a valid witness the daemon does not start — there is no "observe mode
without witness".

---

## 7. nftables UID egress — declarative only

The only accepted input is a bounded list of `(uid, allow|block)` pairs for
Android application UIDs (`>= 10000`, no UID 0/system, no duplicates, ≤ 64
rules). The module renders a deterministic ruleset for the dedicated
`inet gedefense_titanx` table:

```text
table inet gedefense_titanx {
  chain egress_uid {
    type filter hook output priority 0; policy accept;
    meta skuid 0 accept
    meta skuid 10123 drop
  }
}
```

* Default is **render/dry-run only** (`titan_x.nftables_apply = false`): nothing
  is executed, only the SHA-256 of the rendered ruleset is returned.
* When explicitly enabled (plus arming + fresh witness), the ruleset file is
  written atomically into the root-only state directory and applied with the
  fixed argv invocation `nft -f <ruleset>` (absolute configured `nft` path,
  `env_clear`, stdin/stdout/stderr to `/dev/null`). There is **no `system()`, no
  `sh -c`, no `popen`, no interpolation**.
* A direct netlink sketch (`NETLINK_NETFILTER` / `NFT_MSG_NEWRULE` attributes and
  `NLMSG_ERROR` handling) is documented in `src/nftables.rs` but intentionally
  **not implemented**; the argv path is the explicitly allowed alternative.
* Android does not standardise an `nft` binary in `/system/bin`. The lab module
  reports the configured path failure honestly; it never falls back to shells or
  other binaries. UID egress enforcement is therefore **documented and
  compile-verified, but NOT_TESTED on a device**.

---

## 8. `/proc/<pid>/maps` RWX scan and SIGSTOP policy

* Bounded enumeration of `/proc` (only numeric PIDs, sorted, ≤ `scan_max_pids`),
  bounded read of one `<pid>/maps` file, bounded line count, ≤ 256 retained
  findings, path storage ≤ 128 bytes sanitised.
* Only writable+executable (`rwx*`) mappings are reported, classified as
  anonymous RWX, `memfd:` RWX, deleted-file RWX, file RWX outside known code roots
  (`/system`, `/vendor`, `/apex`, `/data/app`, …) or file RWX inside them
  (non-actionable).
* Paths from `maps` are **evidence only** and are never used for file access or
  actions; the module never inspects the *client's* `/proc/self/fd` (the
  KernelSU v0.5.7 FD-0 authentication bypass class).
* SIGSTOP is **never automatic**. A signal is only considered when: server-side
  last scan contains an actionable finding for that PID, the process identity
  cross-checks cleanly between `/proc/<pid>/status` and the ownership of
  `/proc/<pid>`, the PID is not 1/self, the UID is an application UID
  (`>= 10000`), the process name is not `init`/`zygote`/`zygote64`/
  `system_server`/`kthreadd`/`audioserver`, sigstop is explicitly enabled,
  the daemon is armed, the mandatory witness is refreshed, and the operator
  acknowledgement is a valid HMAC over the exact PID. `SIGKILL` is not
  implemented at all.

---

## 9. The four anti-KernelSU FD-0 invariants

Full detail and source mapping in [`SECURITY.md`](SECURITY.md) §4. Summary:

1. **No fd-0 trust / zero trust in client descriptors and paths** — stdin is
   replaced by `/dev/null` and verified, control fd must be > 2, client paths and
   fds are never accepted.
2. **Kernel peer authentication on every `accept()`** — `SO_PEERCRED`
   (pid/uid/gid) *and* `SO_PEERSEC` (SELinux peer context), fail-closed; token +
   caller hash pin + session MAC.
3. **No shell, no generic passthrough, no network listener** — statically linked
   Rust std binary, typed command allowlist, root-only arming token, explicit
   operator acknowledgement, no `su -c` from the app.
4. **Cross-view + mandatory out-of-band witness + never fail-open** — two
   independent kernel views for root, mandatory witness with rollback detection,
   `kernel_crossview_divergence` fail-closed, capability level falls to `minimal`
   (never `full` in this lab).

---

## 10. Build (`aarch64-linux-android`, NDK r27c)

Prerequisites: Rust (edition 2024 support, e.g. 1.85+), `rustup target add
aarch64-linux-android`, Android NDK **r27c** = `27.2.12479018`.

```bash
cd titanx
./build-android.sh
# -> target/aarch64-linux-android/release/gedefense-titanx-core
```

The script locates the NDK (`ANDROID_NDK_HOME`, then `ANDROID_HOME/ndk/<ver>`),
selects the host prebuilt toolchain, uses Android API 29 by default
(`TITANX_ANDROID_API` overrides) and builds **offline** (`cargo build
--offline --release --locked`). On Windows hosts it uses the NDK `clang.exe`
directly with explicit `--target`/`--sysroot` link arguments because rustc
cannot execute the NDK's `.cmd` wrapper scripts; on Linux/macOS it uses the
`aarch64-linux-android<api>-clang` wrapper.

Verified reference build of this change (Windows host, NDK r27c, API 29):

| Property | Value |
|---|---|
| size | 436 304 bytes |
| SHA-256 | `985A118E60C491ECB893D58363CFBD7B1A4146376038D723F388AEDEAF5E5E48` |
| ELF | `ELF64`, little endian, `AArch64`, `DYN` (PIE), `BIND_NOW`, `GNU_STACK RW` |
| dynamic deps | only `libdl.so`, `libc.so` (bionic) |

**Honest linking statement:** the Rust `std` is statically compiled into the
binary, but this is **not** a fully static ELF: it is PIE and dynamically links
against Android's bionic `libc.so`/`libdl.so`, which is the normal target
behaviour for `aarch64-linux-android`. A fully static Android binary would need a
different target/toolchain and is not claimed here. The reference hash is a build
artefact of this checkout, not a reproducibility claim.

---

## 11. Verification

Commands actually executed for this change (host: Windows, Rust 1.95.0, NDK
r27c), with results:

| Command | Result |
|---|---|
| `cargo fmt --all` | PASS (no diff after formatting) |
| `cargo check --offline` | **PASS**, zero warnings |
| `cargo clippy --offline --all-targets` | **PASS**, zero warnings |
| `cargo test --offline` | **PASS — 75 tests, 0 failed** |
| `cargo check --offline --target aarch64-linux-android` | **PASS** (Android cfg, including FFI paths) |
| `CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=<ndk>/clang.exe RUSTFLAGS="…--target=aarch64-linux-android29 --sysroot=…" cargo build --offline --release --target aarch64-linux-android` | **PASS** (ELF inspected, see §10) |
| `cargo tree --offline` | only the crate itself — **no external crates** |
| `bash -n build-android.sh` | **PASS** (shell syntax) |
| host CLI smoke: `--version`, `--print-sample-config`, unknown argument, missing config | exit `0`, `0`, `2`, `4` as documented |

The end-to-end `build-android.sh` execution itself is **not** verified in this
workspace: the sandboxed Git-Bash environment cannot fork child processes, so the
equivalent NDK commands were executed manually instead (target check and release
link both PASS, see §10). On a normal Linux/macOS/Windows-Git-Bash host the
script is intended to run unchanged; treat that as an operator step, not a
verified claim.

**NOT_TESTED** (must not be claimed as working):

* any real start on a rooted Android device (root cross-view, fd-0, SELinux
  peer context, witness provisioning, socket);
* `SO_PEERSEC` availability/behaviour on concrete OEM kernels;
* `nft` binary presence/enforcement on any ROM;
* SIGSTOP containment and process-identity cross-view on a device;
* witness producer (external Desktop/TV component) and app-side control client;
* integration into the GeDefense app (explicitly out of scope here);
* full static linking (not claimed, see §10).

No real root, nftables or signal action was performed during verification.

---

## 12. Integration boundary (future work, not in this change)

A future Kotlin client must not implement any of the following: `su -c`, generic
shell passthrough, app-controlled paths, unauthenticated local sockets, silent
enablement, or automatic response actions. Required properties: explicit
operator opt-in with visible warning banner, hardware-key/biometric binding for
arming, per-action operator confirmation, and no consumer default. This change
does not modify the Android app at all.

---

## 13. License

AGPL-3.0-only, consistent with the surrounding GeDefense Mobile project.

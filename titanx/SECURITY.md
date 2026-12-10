# Security boundary — GeDefense Titan X opt-in lab (`titanx/`)

**Status: LAB / RESEARCH MODULE. DEFAULT DISABLED. NOT DEVICE-TESTED.**
This document describes the security model that the `titanx/` module *tries* to
enforce, what is actually implemented in this change, and what remains
unverified or explicitly out of scope. It must be read before enabling the
module, before reviewing it, and before any public statement about Titan X.

Source context: `GeDefense_Android_AntiSpyware_Masterkonzept.md` §4.4 and
`GeDefense_AntiSpyware_Masterkonzept.md` "Stufe 4 — Titan X".

---

## 1. Why Titan X is dangerous by nature

Root on Android:

* unlocks the bootloader, sets Verified Boot to `orange`, breaks `dm-verity` and
  permanently marks the device in `SecurityLog.TAG_OS_STARTUP`;
* destroys Play Integrity and can break banking/enterprise apps;
* lets a Ring-0 attacker (KernelSU/SukiSU/Magisk/eBPF rootkit, `Predator kmem`
  class) lie to *any* local kernel interface, including this daemon's own view;
* therefore makes local evidence inherently untrustworthy as proof.

Titan X is therefore **never** a consumer/enterprise default, **never** a
protection promise, and only meaningful on a **dedicated lab device** with an
explicit operator decision. The module fails closed when it cannot establish the
required facts; it does not pretend to work.

---

## 2. Trust model

```text
       [ Operator, explicit opt-in, root-only provisioning ]
                                │
                                ▼
   ┌──────────────────────────────────────────────────────────┐
   │  gedefense-titanx-core (root, statically linked Rust std)│
   │                                                          │
   │  gates: opt-in → platform → root cross-view → fd-0 →    │
   │         binary pin → provisioning → witness → socket     │
   │                                                          │
   │  control: AF_UNIX, SO_PEERCRED + SO_PEERSEC, token+pin,  │
   │           session HMAC, 64 KiB frames, typed commands    │
   │                                                          │
   │  actions: declarative nftables UID rules (dry-run default)│
   │           bounded /proc maps RWX scan                    │
   │           policy-gated SIGSTOP (never automatic)         │
   └──────────────────────────────────────────────────────────┘
                                ▲
        mandatory out-of-band witness (kernel_crossview_divergence)
                                │
                     external Desktop / TV / air-gapped producer
```

Trust assumptions:

* The **operator** has made a deliberate, informed decision for a dedicated
  rooted lab device and provisioned root-only files correctly.
* The **external witness producer** is outside the device kernel view and is not
  compromised together with it.
* The **root-only filesystem** (`/data/adb/titanx`, mode `0700`) is not writable
  by the client application or by other app UIDs.
* These assumptions are *not* verified against a running Android device in this
  change; they remain release/device gates.

Non-assumptions (deliberately not trusted):

* a single `/proc` statement, a client-supplied PID/path/FD, a shell command, a
  socket that merely exists, a "localhost" connection, an inherited environment,
  or a config that has not been checked for root ownership.

---

## 3. Start gate chain (fail-closed)

| # | Gate | Implementation | Failure |
|---|---|---|---|
| 1 | Explicit opt-in | `titan_x.enabled` default `false`; `cli::run_daemon` | exit `5` |
| 2 | Platform Linux/Android | `platform::is_supported` | exit `3` |
| 3 | Root from two kernel views | `platform::effective_uid_crossview` (`geteuid()` vs `/proc/self/status`) | exit `6` (not root) / `8` (divergence) |
| 4 | fd-0 invariants | `platform::harden_stdio` / `verify_fd0` (stdin = `/dev/null`, fd > 2 for control) | exit `8` |
| 5 | Binary hash pin | `platform::self_exe_sha256` vs `titan_x.self_pin_sha256` | exit `9` |
| 6 | Root-only provisioning | state dir/file ownership and mode checks, strict bounded parsers | exit `4` |
| 7 | Mandatory witness | `witness::load_and_verify` (MAC, freshness, view agreement, sequence, rollback) | exit `7` |
| 8 | Socket + peers | `0600` socket; `SO_PEERCRED`/`SO_PEERSEC` on every accept | connection closed |

No gate has a bypass flag. A missing witness is not "observe mode"; the daemon
does not start.

---

## 4. The four anti-KernelSU FD-0 invariants

The two source documents name four invariants in slightly different groupings.
Titan X reconciles them into the following four, each mapped to code and to an
honest implementation status.

### INV-1 — No fd-0 trust / zero trust in client descriptors and paths

*Rationale: KernelSU v0.5.7 abused `prctl(0xDEADBEEF)` FD-0 based authentication;
client file descriptors and paths must never be an authorization source.*

Implemented:

* stdin is replaced by `/dev/null` before the socket is created and verified
  through `/proc/self/fd/0` (+ character-device check);
* stdout/stderr are normalised; the control listener must have fd > 2;
* the protocol accepts **no file paths, no file descriptors, no raw command
  strings** from the client (typed payloads only);
* the daemon never inspects the client's `/proc/self/fd`; scan paths are
  evidence only and never used for file access;
* process identity is cross-checked between `/proc/<pid>/status` and the
  ownership of `/proc/<pid>` before any signal is considered.

Documented-only: app-side APK v2/v3 signature verification against a pinned
GeDefense key and a boot-resistant challenge-response are part of the target
design but require the Android client and are **not implemented** here.

### INV-2 — Kernel peer authentication on every `accept()`

*Rationale: a Unix socket path alone is not authentication; kernel-verified peer
credentials are required.*

Implemented (Linux/Android only, compile-verified, device `NOT_TESTED`):

* `SO_PEERCRED` (`pid`, `uid`, `gid`) and `SO_PEERSEC` (SELinux peer context)
  are read for every accepted connection;
* any failure (option unsupported, malformed data, non-printable context) is a
  denial — no fallback;
* `uid` must be in the provisioned application-UID allowlist and the SELinux
  context must match the provisioned prefix;
* handshake additionally requires the 32-byte control token and the 32-byte
  caller hash pin, compared in constant time; all later frames are
  HMAC-authenticated with a per-connection session key.

### INV-3 — No shell, no generic passthrough, no network listener

*Rationale: `su -c`, shell snippets, argv/exec passthrough or a network listener
  would destroy the audit boundary.*

Implemented:

* statically linked Rust `std` binary (no crates, no `libc` crate) that is
  started by the operator, not by the app (`su -c` from Kotlin is forbidden);
* only private filesystem Unix socket; **no TCP/UDP listener** anywhere;
* typed command allowlist only (status/arm/scan/declarative egress/stop/witness/
  shutdown); unknown kinds, flags, trailing bytes and length mismatches close
  the connection;
* the only process spawn in the module is the fixed `nft -f <generated-file>`
  invocation in `nftables.rs`; no shell, no environment, no interpolation;
* response actions require the root-only arming token and a per-action operator
  HMAC acknowledgement (`titanx-stop-v1` + exact PID).

Documented-only: hardware-key/biometric-bound arming and the visible warning
banner are app-side target design; this change does not modify the app.

### INV-4 — Cross-view + mandatory out-of-band witness + never fail-open

*Rationale: no blind self-verification from a possibly compromised kernel; never
silently degrade to open.*

Implemented:

* root is verified from two independent kernel views;
* a fresh mandatory witness is required for start, and re-verified (with
  rollback detection) before each response action;
* witness result `divergent`/`unavailable`, bad MAC, staleness, future timestamp,
  differing views on a "clean" checkpoint, missing state or sequence rollback all
  fail closed and are reported with the mandatory blindspot
  **`kernel_crossview_divergence`** where applicable;
* the daemon reports capability `minimal` at best, `partial` only after arming;
  `full` is intentionally never reported (process-to-socket attribution is not
  shipped in this lab);
* any witness failure during a session disarms the daemon (no stale "armed"
  state).

Documented-only: Ed25519/P-256/ML-DSA-87 signature over witness checkpoints and
hardware key attestation against embedded Google root certs remain roadmap
items; the lab witness uses HMAC-SHA-256 and is explicitly labelled a downgrade.

---

## 5. Witness — fail-closed contract

* Format: strict `key=value` lines (see `README.md` §6), root-only `0600`,
  max 4 KiB; unknown/duplicate keys rejected.
* MAC: HMAC-SHA-256 over the canonical nine-line payload; constant-time compare.
* Freshness: configurable `witness_max_age_ms` (`30 s .. 7 d`), plus a 60 s
  future-skew bound.
* Rollback: startup requires a strictly newer sequence than the persisted
  `witness.sequence`; equal sequences are accepted only while re-verifying the
  same checkpoint in a running session; lower sequences always fail.
* The sequence state file itself must be root-only; a missing state is a refusal,
  not a bootstrap.
* A "clean" witness whose two view digests differ is rejected as divergence.

**Honest limitation:** a compromised kernel *and* a compromised witness producer
can still collude. The witness removes the single-local-observation weakness; it
does not make rooted evidence trustworthy by itself.

---

## 6. nftables boundary

Only declarative `(uid, allow|block)` rules are accepted. Numeric Android
application UIDs only (`>= 10000`; UID 0/system rejected), max 64 rules, no
duplicates, deterministic canonical rendering into the dedicated
`inet gedefense_titanx` table (root `accept` rule first). Default is dry-run:
the ruleset is rendered and hashed, nothing is executed. Applying requires the
explicit `nftables_apply` opt-in, arming, a refreshed witness, a root-owned
executable `nft` path, an atomically written `0600` ruleset file and the fixed
argv invocation with `env_clear` and `/dev/null` stdio. There is no `system()`,
no `sh -c`, no `popen`, no command interpolation and no shell fallback. The
direct-netlink alternative is documented but not implemented. Android ROMs often
lack an `nft` binary; the module reports this honestly and refuses.

---

## 7. `/proc` scan and SIGSTOP boundary

* Hard bounds: ≤ 4096 PIDs, ≤ 65 536 maps lines/PID, ≤ 16 MiB read/PID,
  ≤ 256 retained findings, ≤ 128-byte sanitised paths.
* Paths from `maps` are untrusted evidence only; no path-based action exists.
* SIGSTOP requires, in addition to the start gates: server-side last-scan
  provenance, actionable finding, cross-view identity agreement, non-PID-1/self,
  application UID, non-protected process name, `sigstop_enabled`, armed daemon,
  refreshed witness and a valid operator HMAC over the exact PID.
* No automatic containment, no `SIGKILL`, no deactivation of watchdog or
  security software.

---

## 8. Implemented vs documented vs NOT_TESTED

| Area | Implemented in this change | Status |
|---|---|---|
| Default-disabled config + strict bounded parser | `config.rs` (unit-tested) | PASS (host) |
| Fail-closed start gates | `cli.rs`, `platform.rs` | compile-verified; device NOT_TESTED |
| Unix socket control protocol, token+pin, session MAC, 64 KiB cap | `protocol.rs` (unit-tested) | PASS (host, no Android peer) |
| Root cross-view | `platform.rs` | compile-verified; device NOT_TESTED |
| fd-0 invariants | `platform.rs` | compile-verified; device NOT_TESTED |
| `SO_PEERCRED`/`SO_PEERSEC` peer verification | `platform.rs` | compile-verified; device NOT_TESTED |
| Mandatory witness, rollback, fail-closed | `witness.rs` (unit-tested) | PASS (host logic); producer integration NOT_TESTED |
| Declarative nftables rendering, dry-run by default, argv apply | `nftables.rs` (unit-tested) | render PASS (host); apply NOT_TESTED |
| Bounded maps RWX scan | `scan.rs` (parser/policy unit-tested) | parser PASS (host); `/proc` device run NOT_TESTED |
| SIGSTOP policy + operator ack | `scan.rs`, `platform.rs` | logic tested; signal NOT_TESTED |
| Four anti-KernelSU invariants | as above | partially implemented, see §4 |
| APK signature pinning / boot-resistant challenge-response | — | **documented only** (needs app/Android APIs) |
| Hardware key attestation against Google root certs | — | **documented only** |
| Ed25519/P-256/ML-DSA-87 witness signatures | — | **documented only** (lab HMAC downgrade) |
| Process-to-socket attribution (`NETLINK_SOCK_DIAG`) | — | **not implemented** (capability never claims `full`) |
| eBPF / cgroup freeze / `NETLINK_SOCK_DIAG` | — | **not implemented** |
| App/Gradle/Manifest integration | — | **out of scope** by task definition |
| Fully static ELF | — | **not claimed** (PIE + bionic libc/libdl) |
| Real-device test matrix | — | **NOT_TESTED** |

---

## 9. Residual risks and explicit non-claims

1. **No device validation.** Nothing in this change proves the daemon works on a
   rooted Android device. Root cross-view, SELinux peer contexts, `/proc`
   behaviour, socket permissions, `nft`, SIGSTOP and witness provisioning are all
   unverified on hardware.
2. **Ring-0 compromise defeats local observation.** Titan X reduces blind
   self-verification but cannot defeat a kernel that lies consistently and a
   colluding witness.
3. **PIE/bionic linkage.** The binary is not a fully static ELF; it depends on
   the device's bionic `libc.so`/`libdl.so` (normal for the target triple).
4. **Rooted evidence is structurally weak.** Evidence collected on a rooted
   device is not court/forensics-grade proof; the module must never be sold or
   documented as a protection guarantee.
5. **Witness format is a lab downgrade.** HMAC-SHA-256 with a root-only local key
   is weaker than the production witness-mesh signature roadmap; key compromise
   equals witness forgery.
6. **`nft` availability.** Many Android ROMs ship no usable `nft` binary; the
   UID egress feature may be unavailable on real hardware. No shell fallback
   exists.
7. **SIGSTOP risks.** Stopping a process can trip watchdogs, break user flows,
   hide evidence of self-deletion or create denial of service; that is why it is
   opt-in, armed, witness-gated, operator-confirmed and never automatic.
8. **App integration hazards.** A future Kotlin client must not introduce
   `su -c`, shell passthrough, silent enablement, app-controlled paths or
   unauthenticated sockets. None of that is implemented or endorsed here.
9. **Legal/dual-use boundary.** Titan X must remain a defensive, operator-run,
   visible lab mode. It must never be repurposed as a covert remote-access agent.
10. **No version bump, no commit.** This change is additive under `titanx/` only.

---

## 10. Review triggers

Re-review this security model when any of the following changes: a new protocol
command or payload field; any new action (signal, netlink, eBPF, file write,
network); the witness format, key custody or producer; the fd-0/stdio invariants;
the app-side client or its opt-in UX; the build target/toolchain; the root/nft
path handling; or any attempt to make Titan X a default or automatic feature.

---

## 11. Reporting

Security issues in this lab module should be reported through the repository's
`SECURITY.md` reporting process. Do not enable the module on production,
primary, company-managed or third-party devices. Do not test containment against
processes whose interruption could harm a user or a device.

---

## 12. License

AGPL-3.0-only, consistent with the surrounding GeDefense Mobile project.

<p align="center">
  <img src="docs/assets/gedefense-logo.png" alt="GeDefense Mobile" width="150" />
</p>

<h1 align="center">GeDefense Mobile</h1>

<p align="center">
  <strong>Local-first Android endpoint security, network defense and XDR.</strong><br>
  Built by VisionGaiaTechnology for environments where security telemetry should stay on the device.
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> ·
  <a href="README.de.md">Deutsch</a> ·
  <a href="README.ru.md">Русский</a> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/version-1.0.2-D8A928?style=flat-square" />
  <img alt="VersionCode" src="https://img.shields.io/badge/VersionCode-83-64748B?style=flat-square" />
  <img alt="Android" src="https://img.shields.io/badge/Android-10%2B%20(API%2029%2B)-3DDC84?style=flat-square&logo=android&logoColor=white" />
  <img alt="Kotlin" src="https://img.shields.io/badge/Kotlin-1.9.24-7F52FF?style=flat-square&logo=kotlin&logoColor=white" />
  <img alt="Go" src="https://img.shields.io/badge/Go-1.26.8-00ADD8?style=flat-square&logo=go&logoColor=white" />
  <img alt="NDK" src="https://img.shields.io/badge/NDK-r27c-455A64?style=flat-square&logo=android&logoColor=white" />
  <img alt="Android runtime dependencies" src="https://img.shields.io/badge/Android%20runtime%20dependencies-2%20vendored-22C55E?style=flat-square" />
  <img alt="Security posture" src="https://img.shields.io/badge/security-fail--closed-E11D48?style=flat-square" />
  <img alt="Privacy" src="https://img.shields.io/badge/privacy-local--first-06B6D4?style=flat-square" />
  <img alt="License" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-2563EB?style=flat-square" />
</p>

> [!TIP]
> **Download Latest Release — `1.0.2` (`VC 83`, Android 10+):**
> - **GitHub Direct APK:** [`VGT_GeDefense_Mobile_1.0.2_VC83.apk`](https://github.com/visiongaiatechnology/gedefenseandroid/releases/download/v1.0.2/VGT_GeDefense_Mobile_1.0.2_VC83.apk) ([Release Notes](https://github.com/visiongaiatechnology/gedefenseandroid/releases/tag/v1.0.2))
> - **APK SHA-256:** `3bc716cf524263c9bb59fd37f4e594f68b66db2632d3f92784b59e7ac1c662d7`

> [!NOTE]
> **Installation & Update Notice for Version 1.0.2 (`VC 83`):**
> Devices already running `0.28.0-beta1` (`VC 59`) through `1.0.1` (`VC 82`) can update directly in-place (`1.0.2` uses the same signing identity). Only pre-`0.28.0` installations require a clean uninstall/reinstall first due to the key migration in `0.28.0-beta1`.

> [!IMPORTANT]
> GeDefense Mobile is currently a **public-beta / pre-production security candidate**. The release gates are extensive, but OEM behavior, VPN lifecycle details and update/migration paths must still be validated on real devices before high-risk production deployment.



<p align="center">
  <img src="Ge_Defense.png" alt="GeDefense Mobile" width="320" />
</p>



## What GeDefense is

GeDefense Mobile is a native Android security platform that combines a local VPN enforcement plane, endpoint telemetry, XDR/EDR correlation, threat intelligence, app-risk analysis, encrypted evidence storage and optional Android Device Owner controls.

The architecture is intentionally **local-first**: security decisions are made on the device. GeDefense does not require a VGT cloud account and does not upload packet payloads, package inventories, scan artifacts or XDR evidence to a VGT backend. Optional threat/ASN data updates are downloaded as bounded, validated data inputs; they do not turn the product into a cloud verdict service.

### Core capabilities

| Area | Capability |
| --- | --- |
| Network protection | Full Flow `VpnService`, direct L4 egress, selective routing and WireGuard L3 transport |
| Threat intelligence | Local compiled threat policy with deterministic feed authority, bundled offline IPv4/IPv6 GeoIP seed and offline lookups |
| Telemetry Shield | 626 curated local rules (`MALICIOUS_TELEMETRY` enforced in Conservative/Balanced/Strict, 34 `ESSENTIAL_*` guards, DNS NXDOMAIN + 120s RFC 2308 SOA negative caching, TLS/QUIC SNI blocking & XDR retry-storm detection) without TLS interception |
| Encrypted DNS control | 19 verified DoH/DoT bootstrap domains + port-853 DoT/DoQ controls in strict profiles, without installing a MITM root CA |
| EDR / XDR | Package, behavior, network, integrity and device-hardening evidence correlated locally |
| InstallGuard | Pre-egress flow gate plus bounded Fast/Deep app scanning for newly installed packages |
| Malware analysis | Local app/package and bounded shared-storage inspection |
| Secure Telemetry Vault | Domain-separated AES-256-GCM storage with authenticated snapshots and update-stable key custody |
| Evidence | Encrypted, authenticated local evidence ledger with bounded recovery semantics |
| Resilience | Bounded recovery supervisor, health checks and fail-closed degradation behavior |
| TITAN | Optional Device Owner policy plane for managed-device hardening and lockdown controls |
| Diagnostics | Aggregate-only support export plus a no-egress Threat Policy Self-Test for the loaded policy/index/serialization path |

## Why the privacy model matters

Many mobile security products improve visibility by sending telemetry to central infrastructure. GeDefense is designed around the opposite default: **analyse locally first, keep evidence local, export only when the user explicitly chooses to do so**.

The **Telemetry Shield** also protects against telemetry generated by other applications where it can be identified at the network/policy layer. It deliberately does **not** perform TLS interception. **Selective mode does not claim system-wide telemetry filtering; system-wide Telemetry Shield enforcement requires Full Flow.** If an application mixes functional traffic and telemetry inside the same encrypted first-party endpoint, GeDefense will not pretend that network metadata can magically separate the two.

See [`PRIVACY.md`](PRIVACY.md), [`NETWORK-EGRESS.md`](docs/security/NETWORK-EGRESS.md) and [`SECURE-TELEMETRY-VAULT.md`](docs/security/SECURE-TELEMETRY-VAULT.md).

## Architecture at a glance

```text
Android UI / Control Plane (Kotlin)
        |
        | authenticated Unix-domain control channel
        | SCM_RIGHTS descriptor transfer
        v
GaiaNet V2 Data Plane (Go, separate process)
        |
        +-- Threat policy / Telemetry Shield / Package gate
        +-- Direct L4 transport
        `-- WireGuard L3 transport
                |
                v
          Physical network
```

The Android host owns lifecycle, policy, Keystore access and UI state. GaiaNet is executed as a separate process from the APK native-library directory and receives only the bounded file descriptors/configuration required for the active transport path. It is not loaded through JNI in the packet hot path.

The current toolchain is pinned to **Go 1.26.8**, Kotlin 1.9.24, Gradle 8.7, JDK 17, Android API 36 and NDK r27c. See [`TOOLCHAINS.lock`](TOOLCHAINS.lock) and [`SUPPLY-CHAIN.md`](docs/security/SUPPLY-CHAIN.md).

## Security model

GeDefense is built around a few non-negotiable invariants:

- fail closed for security-critical integrity, VPN and evidence failures;
- no TLS interception by default;
- no dynamic code loading or WebView-based security plane;
- bounded queues, parsing, scanning, retries and background work;
- no whole-UID WireGuard bypass: only exact upstream transport sockets are protected/bound;
- independent key domains for persisted security state;
- update-stable encryption custody that is not derived from APK hashes or version numbers;
- crash-safe authenticated state publication (`stage -> fsync -> verify -> atomic replace -> directory fsync`);
- explicit trust boundaries between Android host, GaiaNet, external datasets and Android platform services.

Read [`SECURITY.md`](SECURITY.md), [`THREAT-MODEL.md`](docs/security/THREAT-MODEL.md), [`ARCHITECTURE.md`](ARCHITECTURE.md) and [`SUPPLY-CHAIN.md`](docs/security/SUPPLY-CHAIN.md) before deploying GeDefense in a sensitive environment.

## Protection modes

GeDefense supports multiple operating profiles so users can trade blast radius, compatibility and enforcement strength deliberately.

- **Selective**: routes only policy-selected threat prefixes into the protection plane.
- **Full Flow / Direct**: processes device traffic through GaiaNet and emits approved traffic through direct kernel sockets.
- **WireGuard**: routes Full Flow traffic through the embedded `wireguard-go` L3 transport.
- **Strict / Lockdown**: designed to cooperate with Android Always-on VPN / lockdown semantics and fail closed when the secure transport is unavailable.

## Building

### Required toolchain

- JDK 17
- Gradle 8.7
- Android SDK Platform 36
- Android Build Tools 36.0.0
- Android NDK `27.2.12479018` (r27c)
- Go 1.26.8

The Android application keeps its runtime surface minimal: `:app` now contains exactly **two pinned, locally vendored Apache-2.0 QR-scanner artifacts** (ZXing Android Embedded + ZXing Core) for local WireGuard QR import; `:core` remains free of third-party runtime libraries. GaiaNet uses a small, pinned, vendored Go dependency set including `wireguard-go` and selected `golang.org/x/*` modules.

Run the complete release-readiness gate:

```bash
bash tools/release-readiness.sh
```

For the exact offline/reproducible build procedure, see [`BUILD-RUNBOOK.md`](docs/release/BUILD-RUNBOOK.md).

## Verification and release gates

The repository includes machine-verifiable gates for, among other things:

- Core logic and crypto/store regression tests;
- Go tests, race tests and Android-helper tagged tests;
- WireGuard protocol/source invariants;
- main-thread / startup ANR boundaries;
- vault migration and continuity rules;
- Privacy Shield and onboarding behavior;
- InstallGuard and resilience invariants;
- ASN evidence provenance;
- source-manifest verification;
- 16 KiB ELF `PT_LOAD` alignment;
- deterministic CycloneDX SBOM validation;
- release artifact metadata/signature checks;
- lint with a zero-warning release policy.

See [`RELEASE-CHECKLIST.md`](docs/release/RELEASE-CHECKLIST.md) and [`BETA-TEST-PLAN.md`](docs/release/BETA-TEST-PLAN.md) for the remaining real-device acceptance work.

## Architecture dossier

The original master dossier is German. Translated editions are provided for repository readers:

| Language | PDF |
| --- | --- |
| Deutsch (original) | [`GeDefense Mobile - Master Architecture - DE`](docs/datasheets/GeDefense-Mobile-Master-Architecture-DE.pdf) |
| English | [`GeDefense Mobile - Master Architecture - EN`](docs/datasheets/GeDefense-Mobile-Master-Architecture-EN.pdf) |
| Русский | [`GeDefense Mobile - Master Architecture - RU`](docs/datasheets/GeDefense-Mobile-Master-Architecture-RU.pdf) |
| 简体中文 | [`GeDefense Mobile - Master Architecture - ZH-CN`](docs/datasheets/GeDefense-Mobile-Master-Architecture-ZH-CN.pdf) |

## Recent Changes / Changelog

### Version 1.0.2 (VersionCode 83) — Shizuku Level-2 Active Defense, R8 Release Fix & Pre-Install / TITAN / TUF Suite (Since `0.31.0`)
* **Shizuku Level-2 Bridge & R8 Fix (`1.0.2` / VC 83):** Preserved `TitanShizukuUserService`, `BinderContainer`, `ITitanShizukuBridge*`, and `moe.shizuku.server.**` in `proguard-rules.pro`, guarded `GeDefenseApplication.onCreate()` against `:titan_shizuku` shell-UID startup, fixed oversized `dumpsys appops` `SIGPIPE` draining, wired on-demand `ensurePermission()`, and added non-Device-Owner OS containment (`am force-stop`, `pm suspend`/`disable-user`/`uninstall`, AppOps sensor/clipboard denial), spyware surface audits (`SbcFamily.PERSIST`/`CRED`), and OS/Doze/Private-DNS hardening via strict fixed argv allowlist.
* **TUF Feed Guard, S12 PriorityRing & GIEF (`1.0.0`–`1.0.1`):** Added `TufFeedGuard` rollback/size/drop protection with CAS rollback on `ThreatIndex`, bounded `PriorityRing` diagnostics, `gief/v1.0` posture export, and bounded `threat_iocs_v1.tsv` loader (honest `ABSENT` state when no licensed feed asset is bundled).
* **Pre-Install APK Inspector, Offline Forensics & InstallGuard (`0.33.0`–`1.0.1`):** Added `PreInstallInspectorActivity` (SAF / `content://` APK & polyglot/DEX/ELF inspection, zero auto-install), bounded `bugreport.zip`/AndroidQF offline parser, `InstallGuard` provenance tracking, multi-family SBC corroboration (`PROV`/`EXEC`/`C2`), and `PermitV1` quarantine release workflow.
* **TITAN Device Owner & Witness Checkpoints (`0.31.1`–`1.0.1`):** Expanded `TitanPolicyManager` (Always-On VPN lockdown, 2G disable, USB data signaling, MTE, Common Criteria, camera/screen-capture/sensor/accessibility controls, network & security logging — verified live on Android 15 emulator), `TitanWitnessCoordinator` (`ECDSA-P256-SHA256` + conditional `ML-DSA-87` on Android 17+), and 16-MiB `EvidenceLedger` rollover (`0.31.1`).
* **Refreshed Post-Update Experience (`1.0.2`):** Updated `UpdateExperienceActivity` release highlights across all 4 languages (`en`, `de`, `ru`, `zh-CN`).

### Version 0.31.0 (VersionCode 62) — Curated 626-Rule Telemetry Shield, Malicious Telemetry & Anti-Retry-Storm Protection
* **Expanded 626-Rule Privacy Intelligence Core:** Upgraded [`privacy_intelligence_v1.tsv`](app/src/main/assets/privacy_intelligence_v1.tsv) from 27 to 626 license-audited rules covering OEM telemetry (Xiaomi/HyperOS, Samsung, Huawei, Oppo/ColorOS/HeyTap, Vivo, Motorola), analytics, ads, attribution, diagnostics/crash endpoints, **34 `ESSENTIAL_*` protection overrides** (FCM push, captive portal, Play Integrity, OEM OTA/cloud/IoT connectivity), and **19 verified `ENCRYPTED_DNS` bootstrap domains** (`CONSERVATIVE`: 262 active blocks, `BALANCED`: 417, `STRICT`: 584).
* **Hostile Telemetry Enforcement (`MALICIOUS_TELEMETRY`):** Added `PrivacyCategory.MALICIOUS_TELEMETRY` (30 rules covering firmware exfiltrators such as Adups/AdSunflower/AdFuture, cloaked Dark AdTech clusters, compromised attribution SDK endpoints, Yandex AppMetrica, ByteDance `mssdk` fingerprinting, and session-replay harvesters) — blocked out-of-the-box in `CONSERVATIVE`, `BALANCED` and `STRICT` and escalated to `XdrSeverity.HIGH` in `XdrEngine`.
* **Anti-Retry-Storm Negative Caching & XDR Correlation:** Added RFC 2308 negative-cache `SOA` Authority records (`TTL=120s`) to blocked `NXDOMAIN` replies in GaiaNet (`netstack/dns.go`), plus bounded sliding-window `TelemetryRetryStormTracker` alerts (`privacy.retry_storm`) in `FullFlowAnalytics` / `XdrEngine` and Stage-2 license/suffix-trie feed compiler [`tools/privacy_feed_compiler.py`](tools/privacy_feed_compiler.py).

### Highlights Since `0.28.0-beta1` (`0.28.0-beta2` VC 60 & `0.30.0` VC 61)
* **Offline Linux GeoIP Seed (`0.30.0` / VC 61):** Bundled coalesced IPv4 (329,323 ranges) and IPv6 (13,860 ranges) seed tables plus `::ffff:x.x.x.x` normalization and `"ZZ"` closed-flow backfill so country resolution works offline from first launch.
* **Compact Notification Card, LAN Discovery & Port Sentinel (`0.30.0` / VC 61):** Redesigned collapsed glass notification strip with accurate alert-only crimson triggers, `NET_CAPABILITY_NOT_VPN` LAN discovery filtering, ephemeral mDNS fallback and `PortSentinel` link-change rebinding.
* **Data-Flow Atlas & Passive TLS/QUIC SNI Inspection (`0.28.0-beta1` / VC 59):** Zero-MITM TLS `ClientHello` / QUIC Initial SNI enforcement across Direct and WireGuard modes, rolling 7-day time windows, and per-app Smart-Firewall egress controls.

> For full historical release logs, see [`CHANGELOG.md`](CHANGELOG.md).

## Documentation

| Document | Purpose |
| --- | --- |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | System architecture and trust boundaries |
| [`SECURITY.md`](SECURITY.md) | Security invariants and vulnerability reporting |
| [`THREAT-MODEL.md`](docs/security/THREAT-MODEL.md) | Threat assumptions, boundaries and known limitations |
| [`PRIVACY.md`](PRIVACY.md) | Product privacy model |
| [`NETWORK-EGRESS.md`](docs/security/NETWORK-EGRESS.md) | Explicit network-egress inventory |
| [`SECURE-TELEMETRY-VAULT.md`](docs/security/SECURE-TELEMETRY-VAULT.md) | At-rest encryption and key lifecycle |
| [`THREAT-INTELLIGENCE.md`](docs/security/THREAT-INTELLIGENCE.md) | Threat-feed authority model |
| [`ASN-EVIDENCE.md`](docs/security/ASN-EVIDENCE.md) | ASN evidence provenance and semantics |
| [`SUPPLY-CHAIN.md`](docs/security/SUPPLY-CHAIN.md) | Dependency and build-chain controls |
| [`SBOM.cdx.json`](SBOM.cdx.json) | CycloneDX SBOM |
| [`BUILD-RUNBOOK.md`](docs/release/BUILD-RUNBOOK.md) | Reproducible build workflow |
| [`RELEASE-CHECKLIST.md`](docs/release/RELEASE-CHECKLIST.md) | Release gates and real-device acceptance |
| [`BETA-TEST-PLAN.md`](docs/release/BETA-TEST-PLAN.md) | Public-beta test plan |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contribution rules |
| [`SUPPORT.md`](SUPPORT.md) | Support and safe diagnostics |

## Repository layout

```text
app/            Android application, UI, services and platform integration
core/           Android-independent Kotlin security/domain logic
netstack/       GaiaNet V2 Go data plane
third_party/    Pinned vendored Go source used by GaiaNet
tools/          Security, reproducibility and release gates
docs/           Public web docs, assets and architecture dossiers
.github/        CI and GitHub contribution templates
```

## Security reporting

Please do **not** disclose exploitable vulnerabilities or sensitive device evidence in public issues.

**Security contact:** [security@visiongaia.de](mailto:security@visiongaia.de)

Use GitHub private vulnerability reporting when available. Include the affected GeDefense version, Android/OEM version, protection mode, sanitized reproduction steps and whether the device is rooted or uses a custom ROM.

## Contributing

Security fixes and compatibility evidence are welcome. Changes must preserve bounded resource use, fail-closed behavior and reproducible build properties. Start with [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

GeDefense Mobile is distributed under the **GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)**. See [`LICENSE`](LICENSE).

---

<p align="center">
  <strong>VisionGaiaTechnology</strong><br>
  Experimental sovereign security & software engineering.
</p>

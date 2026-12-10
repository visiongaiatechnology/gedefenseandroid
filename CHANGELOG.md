## 1.0.2 — Shizuku Level-2 Active Defense, Release R8 Fix & Updated Release Screen

- Version: `1.0.2` / version code `83`.
- **ProGuard / R8 Keep:** Preserve `TitanShizukuUserService`, `TitanShizukuProvider`,
  `ITitanShizukuBridge`, `moe.shizuku.api.BinderContainer`, and `moe.shizuku.server.**` so release
  shrinking no longer breaks Binder unmarshalling or UserService instantiation.
- **Process Boundary:** Guard `GeDefenseApplication.onCreate()` against initializing `AppRuntime` or
  scheduling jobs inside Shizuku's `:titan_shizuku` shell-UID process (`Process.myUid() !=
  applicationInfo.uid`), and pass `"titan_shizuku"` suffix instead of double package prefixing.
- **Level-2 Shizuku Enforcement (`TitanShizukuOps`):** Expand `TitanShizukuUserService` fixed argv
  allowlist (strictly without shell) to cover non-Device-Owner OS containment (`am force-stop`,
  `pm suspend`/`disable-user`/`uninstall`, AppOps sensor/clipboard/background denial), OS hardening
  (verify apps, Doze battery allowlist, Private DNS DoT), and real spyware surface audits
  (`READ_CLIPBOARD`, `RECORD_AUDIO`, `SYSTEM_ALERT_WINDOW`, Accessibility services) feeding
  `SbcFamily.PERSIST` and `SbcFamily.CRED`.
- **Quarantine & Permission Wiring:** Wire Shizuku fallback into `TitanPolicyManager` (`enforceQuarantine`,
  `setPackageSuspended`, `uninstallUserPackage`, `setPrivateDnsHost`), render quarantine controls on
  standard devices when Shizuku is active, expose explicit authorization/audit/hardening buttons,
  and request permission on demand when probing AppOps.
- **UserService Stream Drain & Manifest:** Drain oversized `dumpsys appops` streams cleanly past
  256 KiB without `SIGPIPE`, and declare `<queries><package android:name="moe.shizuku.privileged.api" /></queries>`.
- **Update Experience Screen:** Refresh `UpdateExperienceActivity` release highlights across all 4
  languages (`en`, `de`, `ru`, `zh-CN`) for `1.0.x`.

## 1.0.1 — Wiring Completion

- Version: `1.0.1` / version code `82`.
- **S09 TUF:** publication gate in `refreshFeedHealth`/job/auto-sync; rejected feed policy retains the
  previous `ThreatIndex`, writes `feed.tuf_reject` and XDR integrity event.
- **IOC:** bounded `threat_iocs_v1.tsv` asset loader, `ThreatIocIndex` wired into
  `StorageMalwareScanner`; absent asset stays honestly empty.
- **GIEF:** real posture sources and `gief_*` diagnostic export; FULL only when all sources are FULL.
- **S12:** `PriorityRing` used for bounded diagnostic event selection with explicit quotas.
- **InstallGuard:** `getInstallSourceInfo` provenance ingestion, operator quarantine snapshot,
  Permit issue/release UI with confirmation, SBC-EXEC from real DEX/ELF findings.
- **Witness:** 30-minute periodic refresh on a worker, honest status card.
- **Scanner:** bounded `bugreport.zip`/AndroidQF ZIP parser and `APK prüfen` entry point.
- Tests: **250** app tests. Emulator/device execution remains to be completed.

## 1.0.0 — Feature-Complete Integration Release

- Version: `1.0.0` / version code `81`.
- Consolidates the 0.34.0 Phase 2/3 completion pass: pre-install inspector + SAF, P-256/ML-DSA-87
  witness signing (honest algorithm reporting), full god-file split, Titan X opt-in lab.
- `:core:coreCheck`, 176 app unit tests, lint, assemble, all Python/Security/Readiness gates pass.
- **Honest boundary:** no real-device execution of the new runtime paths; every device-specific
  result remains `NOT_TESTED`. The 1.0.0 label is a source/feature baseline, not a hardware
  certification.

## 0.34.0 — Phase 2/3 Completion Pass (Second 5-Agent Wave)

- Version: `0.34.0` / version code `80`.
- **MP-8 complete:** `PreInstallInspectorActivity` (VIEW `content://` APK, SAF `OPEN_DOCUMENT`,
  bounded 256-MiB stream, EOCD/ZIP-budget gate, signer/installer/permission inspection, Glass UI,
  `FLAG_SECURE`) + `PreInstallUriPolicy` and 43 tests.
- **MP-7 hybrid:** `WitnessCheckpointSigner` signs the canonical checkpoint body with real P-256
  ECDSA when the platform KeyStore provides it, and real ML-DSA-87 only when Android 17+/KeyMint 5
  supplies it; otherwise `mlDsaStatus=UNAVAILABLE`, no hybrid claim. `TitanWitnessCoordinator`
  persists `signed/algorithm`, fail-closed verification, 21 tests.
- **MP-10 complete:** `AppRuntime` 1454→352, `GeDefenseVpnService` 1604→380,
  `TitanActivity` 1309→194, `AppRiskScanner` 1045→333; all modules <500 LOC, plus previous
  `FullFlowAnalytics`/`XdrEngine` splits. Public APIs unchanged.
- **Titan X lab:** standalone `titanx/` Rust crate (16 files, ~6.8k LOC, 0 external crates),
  `titan_x.enabled=false`, NDK-r27c aarch64 build verified, 75 host tests, protocol/nftables/maps/
  witness/fd-0 invariants; not integrated into the standard app and **NOT_TESTED on device**.
- **Audits:** path-coupled gates updated to module globs (`AppRuntime*.kt`, `VpnService*.kt`,
  `AppRisk*.kt`, `Titan*Section*.kt`, `Xdr*.kt`, `FullFlow*.kt`); security audit accepts the
  marker-only `PreInstallUriPolicyTest` cleartext assertion and 22 activities.
- Tests: **176** app tests. Real device remains `NOT_TESTED`.

## 0.33.0 — Phase 2 Integration Checkpoint (5-Agent-Pass)

- Version: `0.33.0` / version code `79`.
- **MP-5 UI:** 10 enterprise policy blocks in `TitanActivity` (telemetry, connectivity, sensors/capture,
  platform hardening), every action behind an explicit confirmation dialog, persistent last-result
  display, device-owner/API gates and no auto-enable. 67 new keys in four locales.
- **MP-7:** `EvidenceLedger.tailEvents()` (full verify before tail decode, fail-closed),
  `TitanWitnessCoordinator` (monotonic sequence, HMAC checkpoint, `witness.checkpoint` event,
  API-36 Advanced-Protection hook), `AppRuntime.refreshWitness()`. No hybrid-signature claim.
- **MP-8:** `ThreatIocIndex` (8192 entries, domain label boundaries, SHA-256), `OfflineForensicsParser`
  (bugreport/dumpsys/AndroidQF, 4 MiB/512 packages), `PreInstallInspectorPolicy` (signer/installer/
  permission risk), storage-scanner integration for IOC, forensics and DEX triage.
- **MP-9:** `InstallProvenancePolicy`, SBC-corroboration proof, `InstallGuard.quarantineRecommendation`,
  PermitV1-gated release path, `PackageEgressGate.applyConfirmedQuarantine`. `AppRuntime` now wires
  `PermitBroker` + `SbcFusionEngine` into `InstallGuard`; privacy `MALICIOUS_TELEMETRY` auto-quarantines
  only after ≥ 2 corroborating SBC families.
- **MP-10:** `FullFlowAnalytics` 1080→402 LOC and `XdrEngine` 1090→354 LOC, split into 11 modules.
- App unit tests: **112** (was 55). New suites: MP-9 (22), MP-8 (21), MP-7 (14).
- Remaining: pre-install `ACTION_VIEW` Activity, SAF/MediaStore picker, hybrid P-256/ML-DSA-87
  signature over checkpoints, `TitanActivity`/`StorageMalwareScanner`/`OfflineForensicsParser`
  still >500 LOC, Titan X, real-device verification.

## 0.32.7 — Phase 2 Checkpoint: MP-8 DEX API Triage

- Version: `0.32.7` / version code `78`.
- `DexApiTriage`: bounded string-level DEX triage for `Runtime.exec`, `ProcessBuilder`,
  `DexClassLoader`, `AccessibilityService`, `getDeviceId` and JNI `loadLibrary`; DEX 035–039 magic,
  max 32 signals, offsets for analyst review only.
- `StorageMalwareScanner` runs triage on standalone `.dex` files up to 4 MiB inside the existing
  content budget and emits weighted `dex_api_*` findings.
- Four new tests (55 total) cover non-DEX rejection, exec/class-loader, accessibility/JNI and DEX 039.
- MP-8 remains partial: pre-install `ACTION_VIEW`, SAF/MediaStore fallback, domain/SHA-256 IOCs and
  bugreport/AndroidQF parser are open.

## 0.32.6 — Phase 2 Checkpoint: MP-8 Polyglot/Trailer Detection

- Version: `0.32.6` / version code `77`.
- `StoragePolyglotDetector`: bounded trailer inspection for JPEG (`FFD9`), PNG (`IEND`),
  WebP (RIFF length), TIFF/DNG (embedded scan), plus embedded `ELF`, `dex`, `PK\x03\x04` and
  high-entropy trailers.
- Archive inspection: depth cap 8, entry cap 256, 64-MiB uncompressed budget, compression-ratio
  bomb signal and nested-archive recursion.
- `StorageMalwareScanner` now runs the detector for images and archives up to 8 MiB, charging the
  existing content budget and adding weighted `polyglot_*` findings.
- Six new app tests cover ELF/ZIP trailers, clean JPEG, WebP append, archive budget and safe ZIP.
- MP-8 remains partial: pre-install `ACTION_VIEW` inspector, SAF/MediaStore fallback, domain/SHA-256
  IOCs, DEX-API triage and bugreport/AndroidQF parser are open.

## 0.32.5 — Phase 2 Checkpoint: S12 Priority Ring

- Version: `0.32.5` / version code `76`.
- `:core/PriorityRing.kt` — bounded S12 ring with `CRITICAL/HIGH/NORMAL/LOW`, per-class quotas,
  deterministic LOW→NORMAL→HIGH eviction, CRITICAL preservation and a 4096 default capacity.
- Core test covers quota enforcement, eviction order and drain semantics.
- MP-7 remains partial: app-level witness coordinator, evidence-tail integration,
  `HybridArtifactSigner` transport signature and the remaining S12 vault/ledger wiring are open.
- MP-8/MP-9/Phase 3 remain open.

## 0.32.4 — Phase 2 Checkpoint: Witness Checkpoint v1 & S09 TUF Guard

- Version: `0.32.4` / version code `75`.
- `:core/WitnessCheckpoint.kt` — `vgt-gedefense-witness-checkpoint-v1`:
  canonical ledger-tail SHA-256, HMAC-SHA256 checkpoint body, device/sequence/timestamp binding,
  constant-time verification, 200-row cap. The P-256/ML-DSA-87 transport signature remains the
  platform `HybridArtifactSigner` boundary; no unverified hybrid claim is made here.
- `:core/TufFeedGuard.kt` — S09 guard: monotonic epoch, 20% deletion cap, hard 8192-rule cap,
  empty-feed rejection.
- Core tests cover witness binding/tamper and TUF epoch/deletion/acceptance.
- S12 priority ring/quota and app-level witness coordinator integration remain open, as do MP-8/MP-9.

## 0.32.3 — Phase 2 Checkpoint: GIEF / SBC Core & Shizuku UI

- Version: `0.32.3` / version code `74`.
- `:core/GiefEnvelope.kt` — `gief/v1.0`, `FULL|PARTIAL|MINIMAL|UNAVAILABLE`, bounded sources and
  blindspots; a blindspot can never produce a FULL claim.
- `:core/SbcFusionEngine.kt` — `sbc/fusion/v1`, closed 8-family enum
  (`SBC-PROV-01`..`SBC-EVID-08`), 30-minute half-life, mobile entity cap 512, decayed
  multi-family corroboration; one family is never corroborated.
- SBC C2 signals are fed from StyX, DNS-tunnel and Privacy `MALICIOUS_TELEMETRY` paths. This is
  evidence fusion only; automatic quarantine still requires the MP-9 multi-family policy.
- TitanActivity now exposes the Shizuku capability and an operator-initiated background-AppOps probe
  (no auto permission request, no shell).
- Core tests extended for GIEF and SBC (FULL/PARTIAL honesty, two-family corroboration, half-life
  decay, entity cap).
- Still open: `TitanWitnessCoordinator`/checkpoint factory, S09/S12, MP-8 and MP-9.

## 0.32.2 — Phase 2 Checkpoint: Shizuku/Titan Shell Bridge

- Version: `0.32.2` / version code `73`.
- Ported the Shizuku AIDL contract (`ITitanShizukuBridge`, `moe.shizuku.server.*`) and
  `BinderContainer` into the mobile tree; AIDL build is enabled.
- Added `TitanShizukuProvider` guarded by
  `android.permission.INTERACT_ACROSS_USERS_FULL`, `exported=true`, `multiprocess=false`.
- Added `TitanShizukuClient` with binder discovery, `DeathRecipient` fail-closed state clearing,
  bounded permission request, UserService attachment, capability levels
  (`full`/`partial`/`unavailable`) and no arbitrary shell.
- Added `TitanShizukuUserService`: caller-UID verification, fixed argv allowlist
  (`dumpsys` known services, `cmd appops`, `pm list packages [-f]`, bounded `logcat`), hard timeout
  and 256 KiB output cap. No `sh`, `su`, metacharacters or arbitrary command string.
- Added `TitanShell` wrapper exposing `Capability.Level = "partial"` when the privileged bridge is
  unavailable; no root fallback.
- Security audit now requires the AIDL provider permission boundary and allowlist invariants.
- Still open: MP-6 UI exposure for background AppOps, and the rest of Phase 2 (MP-7..MP-9).

## 0.32.1 — Phase 2 Checkpoint: Titan Device-Owner Policy Expansion

- Version: `0.32.1` / version code `72`.
- **MP-5 policy surface:** `TitanPolicyManager` now exposes API-gated, Device-Owner-only methods for:
  network logging enable/retrieve, security logging enable/retrieve/pre-reboot retrieve,
  permitted accessibility services, USB data signalling (API 31+), cellular-2G restriction
  (API 34+), pinned Private DNS host (API 29+), sensor permission grant states, camera disable,
  screen-capture disable, MTE policy (API 34+) and Common Criteria mode (API 30+).
- Every new method is fail-safe without Device Owner (`DEVICE_OWNER_REQUIRED`) and returns
  API-level codes rather than silently degrading. Retrieve calls return bounded counts only, never
  raw platform log payloads.
- `TitanSnapshot` now reports network/security logging, Common Criteria and MTE state.
- Static TITAN audit expanded to require the new methods and API guards.
- Phase 2 still open: MP-5 UI/operator wiring, MP-6 Shizuku/TV bridge, MP-7 parity/witness,
  MP-8 scanner v2 and MP-9 multi-family auto-quarantine.

## 0.32.0 — Phase 1 Complete: Consumer Non-Root Baseline

- Version: `0.32.0` / version code `71`.
- **MP-0 test foundation:** `:app:testReleaseUnitTest` now runs **45 JVM tests** with no Robolectric or
  heavy SDKs. New Android-context fakes/pure cores cover `RuntimeState` (in-memory SharedPreferences),
  `PackageEgressProtocol` (fixed 48-byte request/response), `PermitBroker`
  (`vgt-gedefense-permit-v1`, TTL/binary-change/non-suppressible rules) and
  `StorageFilePolicy` (magic/extension/archive selection). Existing suites cover
  `FullFlowAnalytics`, `EvidenceWriteFailureClassifier`, notification pulse, install-guard policy,
  StyX and DNS tunneling. `docs/security/THREAT-MODEL.md` is the 0.32 baseline.
- **MP-1 UI self-protection:** all 21 activities have `FLAG_SECURE` and API-31+
  `setHideOverlayWindows`; static audit gate enforces it.
- **MP-2 TLS/QUIC deep telemetry:** bounded 128-entry ClientHello ring per app, JA4/JA3/ALPN/ECH in
  diagnostics/XDR, DNS_WIRE vs TLS_SNI separation, GREASE filtering, JA4 BSD-3 attribution,
  rate-capped ICMP Port Unreachable for blocked UDP, native helper rebuilt for both ABIs.
- **MP-3:** 5-minute Always-On behavior checkpoints, StyX Welford beacon + idle-PCR, HTTP/3
  short-header flow safety.
- **MP-4:** five-signal observe-only DNS tunneling XDR, MALICIOUS_TELEMETRY → XDR `SBC-C2-05` →
  Behavior/InstallGuard bridge, privacy-feed compiler license corridors with 8192 headroom.
- **Known limits:** real-device runtime remains `NOT_TESTED`; `TelemetryLearningPolicy` helpers
  `promote`/`isQueryRateShift`/`evidenceRiskPoints` are not yet exercised in every path;
  `BehaviorEngine`/`InstallGuard` Android-context classes are covered by their extracted policy cores,
  not by full instrumentation.

## 0.31.8 — MP-4: DNS Tunnelling, MALICIOUS_TELEMETRY Bridge & Feed License Gate

- Version: `0.31.8` / version code `70`.
- **DNS wire qtype:** `netstack` now emits `D\t<flow>\t<qtype>\t<name>`; the Android reader accepts
  both the legacy 3-field and new 4-field form. `parseDNSQuery` returns QTYPE byte-exactly; DNS
  privacy/enforcement paths stay unchanged.
- **DnsTunnelDetector:** five-signal, 5-minute passive detector:
  - Shannon entropy > 3.5 over >= 4 distinct subdomains / >= 32 bytes,
  - Zipf distinct/expected >= 3.0 (`n / ln(1+n)` estimator),
  - any FQDN > 50 chars,
  - TXT/NULL share > 10% at >= 20 queries,
  - > 100 distinct subdomains/hour.
  Findings require **>= 3 simultaneous signals**, dedupe per domain for 1 hour, and emit
  `XDR.DNS_TUNNEL` as HIGH-severity evidence only. Bounds: 2048 domains, 512 observations/domain,
  128 hourly subdomains.
- **MALICIOUS_TELEMETRY 3-way bridge:** a Privacy-Shield `MALICIOUS_TELEMETRY` block now emits the
  XDR event with forensic fact `sbc_family=SBC-C2-05`; only after successful emission does it feed
  `BehaviorEngine` (`BehaviorAnomalyType.MALICIOUS_TELEMETRY`) and `InstallGuard`
  (fast-release hold for the next update). No automatic quarantine from a single signal.
- **E-MOB-1 feed compiler:** core/feed license corridors are now explicit
  (`MIT/Apache-2.0/MPL-2.0/REFERENCE` vs declared GPL/LGPL feeds), `BSL`/`BUSL`/`PolyForm`/`CC-BY-NC`
  and unknown licenses are rejected, and `--core-only` enforces the built-in corridor. The compiler
  self-test runs in `security-audit.sh`; bundled asset remains 626 compiled rules with 8192-parser
  headroom and provenance notices.
- App suite now 35 tests (including `RuntimeStateTest` with an in-memory SharedPreferences fake and
  `testOptions.unitTests.isReturnDefaultValues`); Go DNS qtype/QUIC tests pass; native helper rebuilt
  with the qtype wire change and 16 KiB alignment.
- MP-4 is complete. MP-0 test coverage for the remaining Android-context classes and the final
  `0.32.0` release stamp are still open.

## 0.31.7 — MP-3: Always-On Behavior, StyX Beacon & HTTP/3 Short-Header Safety

- Version: `0.31.7` / version code `69`.
- **Always-On checkpoint:** `GeDefenseVpnService` schedules a 5-minute behavior checkpoint with an
  atomic scheduled guard and session generation. `BehaviorEngine.commitPeriodicCheckpoint()` has a
  4-minute floor, evaluates live anomalies, and records bounded baseline observations so profiles can
  reach `observations >= 5` without waiting for a VPN stop.
- **StyX detector:** new pure `StyxBeaconDetector`:
  - Welford CV over bounded flow-open intervals, `>= 6` samples, CV `< 0.15`, 15 s–30 min mean.
  - Idle PCR only while `PowerManager.isInteractive == false`: total delta >= 512 KiB, TX >= 256 KiB,
    `tx > 4 * rx`, PCR permille > 600.
  - 30-minute per-app/rule cooldown; XDR `STYX.BEACON.PERIODIC` / `STYX.EXFIL.ASYMMETRY` findings
    are zero-authority evidence.
- `FullFlowAnalytics` exposes a bounded 128-entry `flowOpenTimes` ring per app for the periodicity
  sensor.
- **HTTP/3 short-header safety:** a QUIC short-header datagram (`payload[0] & 0x80 == 0`) on UDP/443
  with no existing flow is dropped before `flowLimit.acquire()`. It can never consume a new-flow slot
  or fan out into a new upstream socket; associated short headers and QUIC Initials still forward.
- New tests: `StyxBeaconDetectorTest` (periodicity, irregular intervals, display-off PCR, cooldown)
  and Go `quic_short_header_test.go`; app suite now 30 tests. Native helper rebuilt; 16 KiB PASS.
- MP-3 complete. MP-4 (DNS tunneling, MALICIOUS_TELEMETRY bridge, privacy-feed compiler) remains
  before `0.32.0`.

## 0.31.6 — MP-2 Complete: Rate-Capped QUIC/UDP Refusal

- Version: `0.31.6` / version code `68`.
- **QUIC/UDP block ergonomics:** blocked UDP flows now receive a standards-shaped ICMP Destination
  Unreachable / Port Unreachable (ICMPv4 type 3 code 3, ICMPv6 type 1 code 4) instead of a silent
  blackhole. The refusal quotes only the original IP and UDP headers, never the application payload.
- **Bounded refusal authority:** one refusal per flow per second, maximum 1024 tracked flows, expired
  entries reclaimed. A hostile destination cannot turn the path into an amplification or memory
  exhaustion primitive.
- Integrated in direct-mode UDP privacy/policy/quarantine blocks, WireGuard egress policy/privacy
  blocks, and QUIC SNI privacy blocks.
- New `port_unreachable_test.go` covers IPv4/IPv6 packet shape, reversed addresses, quoted UDP
  ports, ICMP type/code, per-flow throttling, flow isolation, empty-payload rejection and TCP
  exclusion.
- Native helper rebuilt for `arm64-v8a` and `x86_64`; 16-KiB `PT_LOAD` alignment PASS.
- **MP-2 is complete.** MP-3 (behavior always-on, Styx beacon, HTTP/3 short-header safety) and MP-4
  remain open before `0.32.0`.

## 0.31.5 — Phase-1 Checkpoint: TLS/QUIC ClientHello Telemetry

- Version: `0.31.5` / version code `67`.
- **MP-2 clientHello ring:** `FullFlowAnalytics` now stores the last 128 distinct ClientHello
  observations per app: transport (`tls`/`quic`), ALPN, JA4, JA3 and ECH. Identical observations
  are de-duplicated and moved to the ring tail; SNI still feeds the existing domain counters.
  `AppFlowTraffic.clientHellos` exposes the bounded ring to the UI/diagnostics.
- **Diagnostics:** `DiagnosticBundle` exports `opened_flows`, the ClientHello observation count and
  up to 24 bounded JA4/JA3/ALPN/ECH fingerprints (app, transport, ALPN, JA4, JA3, ECH).
- **XDR:** ECH observations produce a zero-risk, 24-hour-deduplicated `XdrCategory.NETWORK` INFO
  event. They never increase the XDR score or trigger a block by themselves.
- **DNS_WIRE/TLS_SNI separation:** `netstack/telemetry.go` no longer emits a `D` DNS frame for a
  TLS/QUIC SNI. The handshake is represented by the `H` frame only; a new `clientHelloLine()` helper
  and `telemetry_test.go` regression test make the separation explicit.
- **GREASE:** a synthetic Chrome-style `signature_algorithms` (extension 13) test verifies that
  GREASE values do not leak into JA3/JA4. Existing cipher/extension/group GREASE filtering remains.
- **Attribution:** `THIRD-PARTY-NOTICES.md` and `docs/security/DEPENDENCIES.md` document the
  FoxIO JA4+ BSD-3-Clause attribution. No FoxIO runtime library is linked.
- **Native helper:** rebuilt `arm64-v8a` and `x86_64` with the pinned toolchain; 16-KiB `PT_LOAD`
  gate passed. QUIC block ergonomics and the remaining MP-2 QUIC refusal path are still open.

## 0.31.4 — Phase-1 Checkpoint: UI Self-Protection & Threat-Model Baseline

- Version: `0.31.4` / version code `66`.
- **MP-1 UI self-protection:** central `VgtWindowInsets.secureWindow()` sets `FLAG_SECURE` and API-31+ `Window.setHideOverlayWindows(true)`. Rolled out to all 21 activities, including `TitanActivity`, Device-Owner provisioning/compliance and the WireGuard QR scanner. Added the normal `HIDE_OVERLAY_WINDOWS` permission. A new static security-audit gate verifies every manifest Activity has a guard and that `VgtWindowInsets` retains both controls.
- **MP-0 threat model:** `docs/security/THREAT-MODEL.md` was rebuilt for the current 0.32 architecture: component/data-flow map, assets, adversaries, trust boundaries, failure behavior, controls, non-goals and residual risks (including evidence head deletion and encrypted-DNS observation).
- **MP-0 test foundation:** `:app:testReleaseUnitTest` now runs real JUnit tests (24 total) for notification pulse policy, flow/session counters, privacy OBSERVE/BLOCK separation, install-guard policy and evidence write-failure classification, including typed-error cause-chain precedence over generic `IOException`.
- **MP-0 classifier hardening:** `EvidenceWriteFailureClassifier` now prioritizes typed capacity/key-custody/crypto markers anywhere in the cause chain before falling back to generic IO/state classification.

## 0.31.3 — Live Flow Telemetry, Notification Pulse & Privacy Observe Transparency

- Version: `0.31.3` / version code `65`.
- **Flow/session telemetry:** `FullFlowAnalyticsSnapshot` now carries `openedFlows` (all flows opened in the current session) alongside `activeFlows` (currently open). Short-lived HTTPS/QUIC flows can return `activeFlows` to zero without making the dashboard look like no traffic occurred.
- **Live notification pulse:** `FullFlowTelemetryReader` reports active-flow changes on open/close; `GeDefenseVpnService` uses a shared `maybePulseNotification()` with a testable `NotificationPulsePolicy` (8 s throttle, immediate `0 <-> >0` and alert-state transitions) instead of block-only updates. Selective/lockdown deny paths pulse after their deduplicated block records.
- **Foreground telemetry reconciliation:** `installFullFlow()` reapplies `setTelemetryDetailed(runtime.hasStateListeners())` after the native session is published, closing the start-race where a foreground listener appears while the helper is starting. The existing listener add/remove hook remains active.
- **Dashboard/Activity:** Dashboard session metrics and `ThreatScreen` now distinguish active vs. opened session flows. New localized strings in `values`, `values-de`, `values-ru`, `values-zh-rCN`.
- **Privacy OBSERVE/BLOCK transparency:** `FullFlowAnalytics` counts OBSERVE and BLOCK separately for privacy and encrypted-DNS/853 decisions. `PrivacyActivity` displays both counters and, for `CONSERVATIVE` with observed port-853 traffic, explains that only BALANCED/STRICT block it. OBSERVE never increments the blocked counter.
- **Tests:** `:app:testReleaseUnitTest` now runs real JUnit tests (11 total: `NotificationPulsePolicyTest` 8, `FullFlowAnalyticsTest` 3) covering transitions/throttling and `openedFlows` vs `activeFlows` plus privacy counter separation.

## 0.31.2 — Android SELinux-Safe Evidence Rollover Hotfix

- Version: `0.31.2` / version code `64`.
- **SELinux `untrusted_app` hardlink fix:** `EvidenceLedgerRollover` and `EvidenceRecoveryArchive` no longer call `Files.createLink`. Android `neverallow untrusted_app file_type:file link` made every 16 MiB rollover fail with `AccessDeniedException` -> `evidence_io_failure`. Both paths now copy the source into a hidden same-directory staging file, `fsync` it, compare source/staging SHA-256 byte-for-byte, and publish through `DurableAtomicFiles.replace` before the active ledger is touched.
- **Crash-safe rollback handling:** A published archive is removed only when the atomic active-segment replacement was not yet attempted; staging files are always cleaned in `finally`. The active `events.v3.log` remains authoritative until the final atomic replacement.
- **New static hardlink gate:** `durable-persistence-audit.py` now rejects `Files.createLink`, `Os.link`, `linkat(`, or native `link(` in all `:app`/`:core` Kotlin/Java/C/C++ source, including tests, so SELinux-incompatible persistence cannot re-enter a release.
- **Tests:** Rollover and recovery tests now assert that the archive is an independent file (not a hardlink) and that no staging artifacts remain. Existing rollover, archive-anchor, tamper-refusal, recovery, retention, rekey and anchored-legacy tests remain green.
- **Verification intent:** `:core:coreCheck`, Go tests, Python audits, `:app:lintRelease`, `:app:assembleRelease`, `security-audit.sh` and `release-readiness.sh` are the Phase-0 gates; the generated APK is `VGT_GeDefense_Mobile_0.31.2_VC64.apk`.

## 0.31.1 — Verified Evidence Ledger Rollover & Recovery Deadlock Fix

- Version: `0.31.1` / version code `63`.
- **Automatic signed Evidence rollover (`EvidenceLedger`, `EvidenceLedgerRollover`, `EvidenceLedgerCodec`):** A full 16 MiB active segment is now archived only after a complete successful verification. The archive is published as `events.v3.<timestamp>-<rand>.log` with a hash-bound `.manifest` via a same-inode hard link (no second full-size copy), fsynced and atomically anchored. The new active segment starts at sequence `0` with an HMAC-authenticated `4H|rollover` header that binds the predecessor segment's archive SHA-256, manifest SHA-256 and last chain hash. A missing or forged header therefore fails chain verification instead of silently resetting the ledger.
- **Bounded retention and typed capacity error:** Up to four complete rotated segments are retained; older complete archive/manifest pairs are pruned only after the new anchored segment is published. `EvidenceLedgerFullException` (`evidence_ledger_full`) is now distinct from real IO/storage failures (`evidence_io_failure`) and is classified before the generic `IOException` branch. Capacity reporting includes the maximum append margin, so the recovery action appears before a rollover failure can strand the UI.
- **Fail-closed corruption handling and recovery:** A tampered or unverifiable full ledger is never rotated. `recover()` now also accepts a healthy ledger that is blocked at the byte ceiling, hard-links the archive into a direct child recovery directory, binds the recovery archive and manifest into the fresh header, and publishes a recovery-anchored segment. The recovery action is reachable from `AnalysisHubScreen`. `rotateAuthenticationKey()` preserves anchored headers, including header-only recovery segments.
- **Deadlock removal in runtime state (`AppRuntime`, `MainActivity`, `RuntimeState`):** Bootstrap reuses the verification already performed by `AndroidEvidence` and clears a stale `DEGRADED_EVIDENCE` marker only when Evidence verification is healthy, the durable write-health latch is positive, and the VPN is idle. A CAS transition prevents `STARTING`/`RECOVERING` from being clobbered by an `OFF` write. Every append failure latches write health false; only a successful append or explicit recovery can clear it. The degraded state is durably committed before the VPN service stops.
- **Transport-state protection:** A manual Evidence verify no longer rewrites an active `RECOVERING`/`STARTING` VPN status to `GUARDED`; only a real unhealthy result triggers the fail-closed stop.
- **Torn-write and legacy correctness:** The ledger requires a trailing record terminator, truncates a failed append back to the durable length, and recovers the verified prefix of an oversized-but-bounded segment. Fixed the v2/v3 ambiguity where a legacy record with sequence `3` was mistaken for a v3 record; anchored legacy segments now migrate to v3 instead of self-bricking on the next append.
- **Tests:** Added core coverage for capacity rollover, chain anchoring/tamper rejection, refusal to rotate a tampered full ledger, recovery at capacity and archive binding, key rotation of anchored/header-only segments, anchored legacy migration, torn tails, and bounded archive retention. `:core:coreCheck` passes on the Windows verification host; the test harness avoids writing into a live memory-mapped ASN index and uses the explicit Windows no-directory-fsync fallback.

## 0.31.0 — Curated 626-rule Telemetry Shield, Malicious Telemetry & Anti-Retry-Storm Protection

- Version: `0.31.0` / version code `62`.
- **Curated 626-Rule Privacy Intelligence Core (`app/src/main/assets/privacy_intelligence_v1.tsv`):** Expanded the audited local-only blocklist from 27 to 626 verified entries across OEM device telemetry, analytics, ads, attribution, crash/diagnostics, **34 `ESSENTIAL_*` protection overrides** (FCM push, captive-portal checks, Play Integrity, OEM OTA/cloud/IoT connectivity), and **19 verified `ENCRYPTED_DNS` bootstrap endpoints** (Google, Cloudflare, Quad9, Cisco OpenDNS, Mullvad, AdGuard DNS, Control D, NextDNS), preserving strict license compliance and breakage-risk tiering (`LOW`/`MEDIUM`/`HIGH`).
- **Hostile / Covert Telemetry Enforcement & XDR Escalation (`PrivacyIntelligence`, `XdrEngine`):** Added `PrivacyCategory.MALICIOUS_TELEMETRY` covering firmware exfiltrators (Adups/AdSunflower/AdFuture), cloaked Dark AdTech clusters (`lazybumblebee.com`, `qa-analytics.com`, Bigo `.site`/`.tech` cluster), compromised web attribution endpoints (`websdk.appsflyer.com`), Yandex AppMetrica, ByteDance `mssdk` fingerprinting, and third-party session-replay harvesters; enforced immediately in `CONSERVATIVE`, `BALANCED`, and `STRICT`, with `XdrSeverity.HIGH` correlation in `XdrEngine`.
- **Anti-Retry-Storm Negative DNS Caching & XDR Correlation (`netstack/dns.go`, `udp_manager.go`, `engine.go`, `FullFlowAnalytics`):** Added RFC 2308 negative-cache `SOA` Authority records (`TTL=120s`) to blocked `NXDOMAIN` replies so Android stub resolvers cache blocked telemetry endpoints instead of entering battery-draining retry loops, plus sliding-window `TelemetryRetryStormTracker` alerts (`privacy.retry_storm`) for persistent SDK floods.
- **Stage-2 Upstream Feed Compiler (`tools/privacy_feed_compiler.py`, `tools/privacy-shield-audit.py`):** Added deterministic license/apex/essential-guarded suffix-trie feed compilation bounded under the 8,192-rule GaiaNet limit.

## 0.30.0 — Bundled Linux GeoIP seed, compact notification card, LAN/Sentinel fixes & Update UI polish

- Version: `0.30.0` / version code `61`.
- **Bundled GeDefense Linux GeoIP Seed (`app/src/main/assets/geoip_seed_ipv4.csv.gz` & `geoip_seed_ipv6.csv.gz`, `GeoCountryRepository`, `FullFlowAnalytics`):** Compiled coalesced, sorted IPv4 (329,323 ranges) and IPv6 (13,860 ranges) country tables directly from GeDefense Linux's `geoip.csv` into the APK so country resolution works immediately offline from first launch without waiting for large remote CSV downloads. Also added IPv4-mapped IPv6 normalization in `GeoCountryIndex.lookup(...)`, download retries, and closed-flow `"ZZ"` backfill in `FullFlowAnalytics.reclassifyUnknownCountries(...)`.
- **Adaptive Compact Notification Card & Alert Logic (`GeDefenseVpnService`, `notification_gedefense_card.xml`):** Redesigned the collapsed `customContentView` card to a compact two-line emerald/crimson glass strip that expands cleanly into the full card without vertical clipping, and removed routine tracker/flow blocks from `isNotificationAlertActive()` so the card stays emerald green during normal blocking and turns red only on actual XDR high/critical incidents, quarantined apps, degraded tunnel state, or integrity failures.
- **Update Experience Card Spacing & V0.30.0 Highlights (`UpdateExperienceActivity`, `values*/strings.xml`):** Fixed `setPadding(...)` being reset by `Drawable.getPadding()` when applied before `background = GeDefenseUi.glassPanelBackground(...)` on `statusPanel`, `featureCard`, `actionDock`, and `actionButton`, and updated the localized changelog highlights for V0.30.0.
- **Wi-Fi LAN Discovery & Port Sentinel Reliability (`NetworkDiscoveryScanner`, `PortSentinel`, `GeDefenseVpnService`):** Filtered `NET_CAPABILITY_NOT_VPN` and non-`/32` subnets in `selectLanNetwork()` so active VPN tunnels never shadow the physical Wi-Fi subnet, fell back cleanly to ephemeral UDP port Binding when port 5353 mDNS is already held by Android's system daemon, treated TCP RST (`ECONNREFUSED`) responses as live LAN hosts even on firewalled phones/PCs, and wired `onLinkPropertiesChanged` + bound-address diffing into `PortSentinel.rebind(...)`.

## 0.28.0-beta2 — GeoIP auto-recovery & live reclassification

- Version: `0.28.0-beta2` / version code `60`.
- **Geo-Country Reliability & Live Reclassification:** Added `AppRuntime.ensureGeoCountryReadyAsync()`, automatically retrying missing GeoIP downloads every 60s when Threat Feeds are already current, increased GeoIP download read timeout (`25s` -> `60s`) for large IPv6 CSVs, and added `FullFlowAnalytics.reclassifyUnknownCountries()` so existing `ZZ` flows update live as soon as the GeoIP database completes loading.

## 0.28.0-beta1 — full-flow XDR session metrics, passive TLS/QUIC inspection, Smart-Firewall & OEM compatibility

- Version: `0.28.0-beta1` / version code `59`.
- **Passive TLS-SNI & QUIC-Initial Inspection (`netstack/tls_quic.go`):** Zero-MITM, zero-root-CA passive parsing of TLS `ClientHello` (`SNI`, `ALPN`, `JA3`, `JA4`, `ECH` indicator) and QUIC v1/v2 Initial `CRYPTO` frames in Direct and WireGuard Full-Flow modes, feeding Privacy Shield enforcement and behavioral/domain analytics even when apps bypass UDP/53 with custom DNS or DoH.
- **Per-App Smart-Firewall (`PackageEgressGate` / `FirewallPolicyStore` / `FirewallActivity`):** Extended the Full-Flow egress gatekeeper with user-configurable per-app rules (`ALLOW_ALL`, `LAN_ONLY`, `NO_BACKGROUND`, `NO_NEW_DOMAINS`, `BLOCK_ALL`) alongside Lockdown allowlist controls, synced live across Direct and WireGuard Full-Flow modes.
- **Glassmorphic Push Notification Cards (`RemoteViews`):** Custom green ("Alles sauber / Protection Active") and red ("Sicherheitsalarm / Threats Blocked") glassmorphic notification cards featuring the GeDefense logo, live flow counts, and blocked packet telemetry.
- **Expanded Data-Flow Atlas (`TrafficAtlasActivity`):** Added an expandable fullscreen Data-Flow Atlas view with selectable time windows (`Live`, `24h`, `48h`, `7d`), rolling 7-day hourly flow buckets combined with persistent behavioral/usage telemetry, and full country/domain/app breakdowns.
- **Blocked Packets & 24h Threat-Intel Reliability:** Wired Privacy Shield DNS/TLS/QUIC blocks (`P`), encrypted DoT/DoQ blocks (`Y`), and Package Egress Gate / Smart-Firewall blocks (`Q`) into `FullFlowAnalytics.blocked(...)` and `ProtectionMetrics`, prevented `ThreatIntelJobs.schedule()` from resetting periodic countdowns on launch, and added 24h background/resume staleness auto-sync with live VPN policy refresh.
- **Xiaomi HyperOS Hardening Detection (`DeviceHardeningScanner`):** Fixed false `UNKNOWN` states for SELinux enforcement and Verified Boot on modern HyperOS/Android builds via in-process `android.os.SELinux` / `android.os.SystemProperties` / `/proc/self/attr/current` MAC-confinement checks while keeping `/sys/fs/selinux/enforce` and kernel metadata intact.
- **Samsung One UI WireGuard Fixes (`WireGuardConfigParser` / `WireGuardActivity` / `androidx.core` shim):** Fixed QR camera crashes (`NoClassDefFoundError` for `androidx.core.content.ContextCompat` / `ActivityCompat` in vendored ZXing 4.3.0 AAR + explicit runtime `CAMERA` permission flow), hardened key/clipboard/paste normalization against Honeyboard bidi/zero-width/line-wrap artifacts and non-padded/URL-safe Base64 or hex keys, and improved `.conf` file selection (`Download` initial URI + clipboard one-tap import).
- Resolved Full Flow Beta UI metrics display: bounded destination IP tracking in `FullFlowAnalytics` now populates `uniqueDestinations`, live app flow tracking now drives `attributedApps` on Dashboard and Activity screens, and Dashboard Tile 3 dynamically aligns to "Eindeutige Ziele" in Full Flow mode.
- Eliminated cold boot setup wizard race condition: `DeviceSetupManager.refreshSnapshot()` now applies platform query results via atomic `updateAndGet`, preventing background preference loading from being overwritten by stale snapshot defaults during app restart or after force close.

## 0.27.8-beta.9 — update UI + WireGuard import usability

- Version: `0.27.8-beta.9` / version code `58`.
- Reworked the post-update experience into a spaced, safe-area-aware GeDefense layout with a compact version chip, clearer security-refresh status block, bottom action dock and an immediate loading spinner/progress state while Threat Intelligence synchronization and protection activation are running.
- Hardened pasted WireGuard configuration normalization for UTF-8 BOM, CRLF/CR line endings, non-breaking spaces and zero-width edge characters while preserving strict rejection of unsafe wg-quick directives.
- Accepts a validated `ListenPort` in `[Interface]` for compatibility with common exported client profiles without changing GeDefense routing authority.
- Changed WireGuard file import to Android `ACTION_OPEN_DOCUMENT` with an openable wildcard MIME surface so `.conf` profiles remain visible even when OEM file managers expose them as `application/octet-stream` or another non-text type; content is still bounded and validated by the same parser.
- Added fully local WireGuard QR import using pinned in-tree ZXing Android Embedded `4.3.0` and ZXing Core `3.5.3`; no Google Play Services, ML Kit, cloud decode or external scanner app receives the profile.
- Updated the CycloneDX SBOM and dependency documentation to reflect the two vendored Apache-2.0 QR runtime artifacts.

## 0.27.8-beta.8 — update-state race + OEM HMAC continuity

- Version: `0.27.8-beta.8` / version code `57`.
- Fixed an update-startup race where `MainActivity` could read the conservative `wizardCompleted=false` snapshot before persisted setup preferences finished loading, reopening onboarding after an in-place update. Startup routing is now gated on the loaded preference state and reacts asynchronously without main-thread I/O.
- Moved active Integrity, Threat Intelligence, Geo and ASN HMAC consumers away from historical direct AndroidKeyStore aliases onto purpose-separated keys derived from an installation-stable persistent security root.
- Added a one-release, actual-update-only integrity baseline recovery boundary for VC57. A pre-update baseline can be re-authenticated under the new stable key only when its file timestamp predates Android's package update boundary; post-update tampering is never auto-healed.
- Added `OEM_HMAC_CONTINUITY_PASS` and strengthened the update-experience audit with a persisted-state startup race gate.

## 0.27.8-beta.7 — threat-policy self-test

- Version: `0.27.8-beta.7` / version code `56`.
- Added a deterministic, no-egress **Threat Policy Self-Test** under Diagnostics.
- The diagnostic runs only while Full Flow is guarded, selects a real `ROUTE_BLOCK` route from the immutable `ThreatIndex` that is supplied to GaiaNet, re-runs the production Kotlin matcher, verifies block authority and route coverage, and serializes the same snapshot through the exact GDTI startup writer.
- The generated GDTI header is validated against policy ABI v2, record count and `fullPolicySha256`. No socket is opened and the active transport/session is not mutated.
- The test deliberately does **not** increment production block metrics, write synthetic XDR/Evidence threat events or claim to validate third-party-app/TUN capture. A PASS therefore proves the loaded policy/index/serialization path, while real packet capture/enforcement remains a separate device-level gate.
- Public documentation and release gates were synchronized to VC56.
- Replaced version-gated onboarding completion with a monotonic setup-complete contract: once an installation has completed setup, future app versions cannot silently turn it back into first-run state.
- Added a one-shot per-version **What’s New** experience for configured installs. Its primary action synchronizes Threat Intelligence, refreshes active policy, or requests protection activation when protection is off.
- Update acknowledgement is transactional: Threat sync, pending activation and acknowledged version are persisted separately; the notice remains pending across cancellation/failure and is finalized only after an already-active policy refresh request or a real guarded VPN start.
- Startup now routes exclusively through `MainActivity`, eliminating the former duplicate first-run wizard launch path.

## 0.27.8-beta.6 — embedded WireGuard / release hardening

- Added optional WireGuard Layer-3 egress behind GaiaNet while GeDefense remains the sole Android `VpnService`; Strict mode requires Android Always-on lockdown and never falls back to Direct.
- Replaced whole-UID VPN bypass in WireGuard modes with exact per-socket `VpnService.protect()` using authenticated `SCM_RIGHTS` descriptor transfer before the upstream bind becomes usable.
- Added bounded endpoint resolution on the selected physical underlay, explicit DNS handling, IPv4/IPv6 full-tunnel validation, MTU propagation `1280..1420`, stateful peer ingress and encrypted upstream round-trip coverage.
- Hardened helper crash recovery, TUN liveness anchoring, stale telemetry generation rejection, underlay handover, queue saturation and the Strict lockdown watchdog to remain fail-closed.
- Vendored and pinned `wireguard-go 0.0.20250522` plus required Go modules; upstream rekey/replay/rate-limiter tests run offline and GeDefense implements no parallel WireGuard cryptographic primitive.
- Added mandatory first-run Threat Intelligence synchronization with runtime-owned progress/retry state and live Setup permission refresh.
- Pinned Android NDK r27c `27.2.12479018`; x86_64 external LLD linking now enforces 16 KiB PT_LOAD alignment alongside arm64.
- GitHub verification pins JDK 17, Go 1.26.8, SDK 36 and NDK r27c and runs release compile/APK/AAB/lint/readiness gates without release signing in PR workflows.
- Final pre-promotion VC54 gates passed: zero-warning `lintRelease`, `SECURITY_AUDIT_PASS`, `RELEASE_READINESS_PASS`, signed APK/AAB artifact audit and both GaiaNet ABIs at 16 KiB PT_LOAD alignment.
- Added authenticated offline ASN Evidence from the PDDL/Public-Domain `IPtoASN` snapshot: SHA-256 verified IPv4/IPv6 sources, compact O(log n) binary indexes, explicit upstream/distributor provenance, family-specific source/index hashes, HMAC generation rollback/recovery and a strict `evidence_only` authority boundary with no ASN-to-XDR scoring.
- Hardened Privacy Intelligence provenance to reject cleartext HTTP and refreshed stale security-audit assertions for the current InstallGuard/XDR and startup-cache architecture.
- Reworked vault key lifecycle before public release: a single installation-stable non-exportable AndroidKeyStore HMAC root now derives a process-local wrapping KEK; each sensitive vault domain/key generation owns an independent random wrapped keyset in `noBackupFilesDir`.
- Encryption custody is explicitly independent of APK hash, source-manifest hash, signer digest, `versionCode` and `versionName`; those values remain integrity evidence only and cannot rotate persistent data keys during a normal update.
- Active vault generations advance to the first persistent-keyset generation while retaining historical AES, wrapped-DEK and hardware-PRF generations for fail-closed one-way migration. Snapshot migration remains atomic: old ciphertext/key generations are retained unless the new generation is durably written.
- Evidence and XDR explicitly authenticate the existing v4 hardware-PRF HMAC generation before rotating their outer authentication to persistent v5, preventing a normal update from misclassifying intact local state as tampered.
- Version: `0.27.8-beta.6` / version code `55`.

## 0.27.8-beta.5 — bounded runtime / crypto bootstrap hardening

- Separates runtime publication from cryptographic and persistent-store readiness so Android Keystore, provider, Binder or storage latency cannot indefinitely prevent `AppRuntime` from becoming available.
- Adds `AndroidKeystoreGate` and core `BoundedSecretKeyCrypto` with hard deadlines and process-local circuit breakers for AndroidKeyStore and opaque `SecretKey` operations; timeout never becomes healthy/empty state.
- Moves authenticated-store key acquisition to lazy providers and isolates Evidence, Integrity and cached Threat Intelligence as explicit critical readiness domains; secondary encrypted stores bootstrap independently and remain fail-closed until ready.
- Removes synchronous SharedPreferences/PackageManager/DevicePolicyManager work from runtime construction, Activity/Receiver render paths and other Android lifecycle callbacks; UI consumes cached snapshots while bounded workers own Binder/storage mutations.
- Adds bounded executor/scheduler ownership, non-blocking Activity restore through `RuntimeActivityEntry`, explicit runtime Evidence capability, and hardened receiver/service bootstrap paths.
- Adds permanent `RUNTIME_BOOTSTRAP_AUDIT`, `MAIN_THREAD_IO_AUDIT` and expanded startup/class-init regression gates so eager Keystore/persistence/Binder regressions block release.
- Keeps GaiaNet V2 and the current direct egress transport unchanged; embedded WireGuard remains a separately gated follow-up so transport-engine integration cannot destabilize the startup-hardening release.
- Version: `0.27.8-beta.5` / version code `54`.

## 0.27.8-beta.4 — migration-policy initializer hardening

- Fixes an Android/JVM class-initialization crash in `VaultMigrationPolicy` that could surface as `runtime_exceptionininitializererror` before `AppRuntime` construction.
- Removes initialization-order-dependent `Regex` fields from migration-spec validation and SHA-256 validation.
- Makes the package-baseline v2→v3 migration spec lazy, so constructing the policy object cannot recursively depend on later object fields.
- Keeps the beta.3 fail-closed baseline migration semantics unchanged: only key-unavailable/key-operation/key-continuity failures are reconstructible inside a verified update window; authentication/integrity failures remain non-recoverable.
- Version: `0.27.8-beta.4` / version code `53`.

## 0.27.8-beta.3 — package-baseline Keystore recovery hardening

- Separates authenticated snapshot integrity failures from Android Keystore/provider availability failures with typed failure classes; OEM HMAC provider exceptions no longer masquerade as `snapshot decode failed` or outer-integrity tampering.
- Rotates the package-baseline outer authentication generation from v2 to v3 using a fresh non-StrongBox-preferred HMAC key while retaining the encrypted vault payload model.
- Adds a one-way, update-gated v2→v3 migration: valid v2 state migrates intact; only key-unavailable/key-operation/key-continuity failures may be archived and reconstructed from the installed package inventory. Format/authentication failures remain fail-closed and are never auto-healed.
- Adds generation-scoped migration metadata, an atomic one-time completion marker, pre-update mtime gating, SHA-256 verified recovery archives and source deletion only after the replacement generation is durably written.
- Package-baseline diagnostics now expose bounded machine reason codes such as `package_baseline_key_operation_failed` instead of raw provider/decode text.
- Version: `0.27.8-beta.3` / version code `52`.

## 0.27.8-beta.2 — complete fail-closed Keystore bootstrap

- Extends unavailable-key handling from Evidence/XDR to every authenticated runtime domain, including Threat Intelligence, Integrity, Geo, Firewall, Disclosure, Scanner, TITAN, package baselines and app approvals.
- Makes the common authenticated snapshot boundary explicitly reject reads, writes and clearing when key custody is unavailable instead of throwing through `AppRuntime` construction.
- Keeps missing Threat Intelligence keys empty, Integrity keys untrusted and Geo-country state unavailable so protection remains fail-closed without trapping the UI on the startup screen.
- Adds hostile core coverage for absent persistence keys and a static release invariant against throwable direct HMAC acquisition in runtime constructors.
- Version: `0.27.8-beta.2` / version code `51`.

## 0.27.8-beta.1 — non-blocking process and consent bootstrap

- Moves Android Keystore, wrapped-domain-root, Evidence/XDR, authenticated-store, and cached-snapshot construction from `Application.onCreate()` to a single process-scoped initializer thread.
- Renders the startup surface before waiting for runtime readiness and keeps direct activity, JobScheduler, receiver, and Always-on VPN process entry points behind an explicit asynchronous readiness gate.
- Verifies the VPN disclosure receipt once during background bootstrap, serves authorization checks from an atomic cache, and persists explicit acceptance on a worker instead of the UI thread.
- Promotes the VPN foreground notification immediately, then performs runtime acquisition and all service-bound initialization on the serialized control executor.
- Removes the host-specific Linux AAPT2 override so Windows and controlled Linux builders resolve their own verified toolchain executable.
- Version: `0.27.8-beta.1` / version code `50`.

## 0.27.7-beta.1 — ANR-safe VPN control plane

- Moves VPN establish/rebuild/recovery, GaiaNet helper startup/handshake and Port Sentinel rebinds onto a dedicated serialized `gedefense-control` executor instead of Android's main Service thread.
- Keeps foreground-service promotion immediate while expensive policy serialization, `VpnService.Builder.establish()` and GaiaNet control-socket startup run off-main.
- Uses the same off-main control plane for route refresh, physical-network handover, recovery and controlled stop paths.
- Makes the activation click use a bounded readiness snapshot instead of constructing the complete XDR/UI snapshot before requesting Android VPN consent.
- Adds a release invariant that rejects reintroduction of main-looper transport mutation.
- Version: `0.27.7-beta.1` / version code `49`.

## 0.27.6-beta.1 — OEM-safe hardware-root vault

- Replaced active AndroidKeyStore AES-GCM data operations with per-domain non-exportable HMAC-SHA-256 hardware roots plus HKDF-derived in-process AES/HMAC subkeys.
- Retained historical AES and wrapped-DEK generations strictly for backward-compatible reads and one-way migration.
- Added explicit Evidence health/reason fields to aggregate-only diagnostics and surfaced Evidence readiness reasons in the Protection UI.
- Bumped active vault generations to v2 (low-frequency domains) and v4 (Evidence/XDR) so ciphertexts can never be interpreted under the wrong key backend.

## 0.27.5-beta.2 — Fail-closed vault startup availability

- Fixed an immediate process crash when OEM Android Keystore, wrapped-key continuity, or private-storage I/O failed during `Application.onCreate()`. Evidence now preflights before ledger construction and degrades to an explicit non-writable unhealthy store; XDR independently degrades its event store without terminating the process.
- Added bounded opaque startup diagnostics containing only domain, failure code and exception class chain. Provider messages, aliases, paths and key material are excluded.
- Added regression gates proving that the unavailable Evidence capability cannot report healthy state, append records or enter recovery, and that future refactors cannot move the preflight behind ledger construction.

## 0.27.5-beta.1 — Evidence hot-path envelope encryption

- Fixed persistent `evidence_write_failure` on OEM Android 16 devices by removing per-record AndroidKeyStore operations from the Evidence/XDR hot path.
- Evidence and XDR now use a random 256-bit domain root wrapped at rest by a non-exportable TEE-backed Android Keystore KEK; HKDF-SHA-256 derives independent AES-256-GCM and HMAC-SHA-256 subkeys in process memory.
- Existing Evidence HMAC v1/v2 and XDR HMAC v2/v3 stores migrate one-way to the wrapped hot-path key generation; historical AES envelope versions remain readable for continuity.
- Added hot-path crypto preflight before Evidence is considered healthy and precise `evidence_crypto_failure`, `evidence_io_failure`, `evidence_state_race`, and validation failure codes.
- Full Flow remains fail-closed on durable Evidence failure; XDR enrichment remains non-fatal after packet enforcement.

# Changelog

## 0.27.4-beta.1 — Full Flow evidence/XDR availability hardening

- Split Full Flow durable Evidence writes from XDR enrichment. An XDR correlation/store failure can no longer be misreported as `evidence_write_failure` or tear down an otherwise healthy, already-enforcing Full Flow tunnel.
- Added bounded aggregate-only failure telemetry that records only sanitized failure classes/counters for Evidence and XDR persistence; provider exception messages and internal paths are never exported.
- Re-profiled the two high-frequency encrypted domains, Evidence and XDR Events, to use non-exportable Android-Keystore TEE keys instead of preferring StrongBox for every record. Low-frequency authoritative stores continue to prefer StrongBox. This preserves hardware-backed key custody while avoiding StrongBox operation-slot/latency availability failures under sustained Full Flow telemetry.
- Rotated Evidence and XDR event AES domains to key generation v2. Existing v1 encrypted records remain readable with their historical Keystore key and are rotated lazily; missing historical keys fail closed instead of silently generating replacement keys.
- Rotated the high-frequency Evidence HMAC chain to `evidence.hmac.v2` and the XDR outer snapshot HMAC to `xdr-events.hmac.v3`, both using the normal Android-Keystore/TEE profile. Existing StrongBox-backed beta data is verified with the historical key once and atomically re-authenticated under the new key before normal writes continue.
- Preserves the 0.27.3 route-scaling fix: GaiaNet Full Flow remains the fresh-install default and Selective Shield refuses exact route sets above the conservative Android platform budget instead of attempting thousands of `VpnService.Builder.addRoute()` calls.


## 0.27.3-beta.1 — Android VPN route-scaling hardening

- Fresh installations now default to GaiaNet Full Flow instead of Selective Shield. Full Flow installs only the two default IPv4/IPv6 routes and scales independently of the size of the threat-prefix policy.
- Selective Shield is now explicitly bounded to 1,024 Android VPN routes. GeDefense refuses partial enforcement when the exact route set exceeds that platform-safety budget and reports `selective_platform_route_budget_exceeded`.
- Replaced the generic `route_install_failed` bucket with sanitized stage-specific Selective startup reasons for self-bypass, route validation, route-count invariants and `VpnService.Builder.establish()` failures.
- Added release-audit coverage so a future change cannot silently restore Selective as the fresh-install default or remove the platform route budget.

## 0.27.2-beta.1 — authenticated beta-vault recovery hardening

- Fixed a persisted `XDR-Speicher DEGRADIERT` state seen on beta upgrades after the 0.27 Secure Telemetry Vault rollout. Diagnostics from the affected Xiaomi/Android 16 device showed healthy Evidence integrity while legacy XDR event, Port Sentinel and persisted malware-analysis stores remained invalid.
- Added explicit vault failure classification so outer HMAC/integrity failures are never confused with an authenticated ciphertext whose AES key continuity was lost. Normal tampering remains fail-closed.
- Added archive-before-reset recovery for reconstructible stores. Key-continuity failures can self-heal after the raw encrypted/authenticated snapshot is copied, SHA-256 verified and retained in no-backup recovery storage.
- Added a one-release VC43 beta-compatibility gate for historical outer-snapshot failures: recovery is permitted only on a real app update, only when the invalid file predates that update, and only for reconstructible XDR/scanner/baseline state. Fresh installs and post-update tampering cannot enter this path.
- Firewall policy, explicit app approvals and TITAN policy remain authoritative stores and are never automatically reset by vault recovery.
- Recovery actions are journaled into the independent encrypted Evidence ledger with domain, failure class and archive SHA-256.
- Analysis UI now names the degraded XDR component (`EVENT`, `PACKAGE`, `FIREWALL`, `LAN`, `SENTINEL`, `TITAN`) instead of showing only a generic degraded label. Diagnostics now exports the individual aggregate trust-store health booleans.

## 0.27.1-beta.1 — VPN consent receipt availability hardening

- Fixed a protection-start regression where the product VPN disclosure could remain `CONSENT_REQUIRED` after the Secure Telemetry Vault rollout. The disclosure decision is authorization metadata, not sensitive telemetry, so it now uses a dedicated Android-Keystore HMAC-SHA-256 authenticated receipt instead of requiring AES-GCM/StrongBox on the start path.
- Added compatibility migration for the encrypted 0.27.0 disclosure receipt. A successfully authenticated legacy receipt is migrated one-way to the HMAC receipt; if the historical AEAD key is unavailable, a new explicit user acceptance safely overwrites the invalid legacy state.
- Added aggregate-only diagnostics for disclosure acceptance, receipt integrity and sanitized failure code.
- Secure Telemetry Vault remains enabled for twelve sensitive telemetry/evidence domains; no behavioral/XDR/scanner/Evidence confidentiality protection was reduced.

## 0.27.0-beta.1 — Secure Telemetry Vault / cryptographic compartmentalization

- Added the **Secure Telemetry Vault** for durable sensitive GeDefense state. Thirteen independent storage domains use versioned AES-256-GCM keys held by Android Keystore; StrongBox is preferred when the device can satisfy the key profile.
- Kept independent HMAC-SHA-256 authentication as a second layer around snapshot/Evidence structures instead of replacing integrity with encryption and pretending those are the same thing.
- Added a pure-JVM `AeadVaultEnvelope` codec with fresh 96-bit nonces, 128-bit GCM tags and AAD binding to domain, logical store/record binding, schema, key generation and exact lengths. Wrong-domain, wrong-binding, wrong-schema, future-generation and ciphertext-tamper regression tests are mandatory.
- Legacy HMAC-authenticated plaintext beta snapshots now migrate atomically to encrypted form before plaintext is released. Rotation is similarly fail-closed and temporary encrypted buffers are explicitly wiped after durable persistence.
- Upgraded Evidence to encrypted v3 per-record payloads while retaining the independent HMAC chain. Legacy healthy Evidence is migrated before normal use and the legacy file is moved into no-backup storage with a durable copy+digest fallback when atomic rename is unavailable.
- Added hybrid detached signatures for durable recovery/security artifacts: Android-Keystore ECDSA P-256/SHA-256 on supported devices plus ML-DSA-87 on Android 17+ / KeyMint 5 hardware when the platform natively exposes it. ML-DSA is not misused as an encryption primitive.
- Added aggregate-only diagnostics for vault key initialization/security levels without exposing aliases, plaintext, package identities or key material.
- Added `SECURE-TELEMETRY-VAULT.md` and `SECURE_TELEMETRY_VAULT_PASS`; release readiness now fails if vault architecture, store mapping, backup exclusion, hybrid-signature gates or the single-AEAD-implementation invariant regress.
- Added a launch-time GeDefense secure-boot experience with a cached, allocation-free animated security core, real AppRuntime bootstrap readiness, local-first/Vault/GaiaNet/XDR/Integrity phases and a bounded fail-closed handoff instead of a cosmetic fixed-delay splash.
- Reduced launcher exposure by moving the MAIN/LAUNCHER intent filter to the dedicated `StartupActivity` and making `MainActivity` internal-only. Android 12+ receives a matching dark native splash theme before the in-app secure-boot surface.

## 0.26.1-beta.1 — public-beta onboarding and release-readiness hardening

- Fixed edge-to-edge safe-area handling in the local VPN disclosure and Privacy Center so status bars, display cutouts and hole-punch cameras cannot cover security/privacy content. Added a release audit that rejects any Activity opting into VGT system bars without a matching inset consumer.
- Raised compileSdk to Android API 36 using the verified Android SDK Platform 36 revision 2 package while retaining targetSdk 36.
- Rebuilt first-run setup into a ten-stage guided security onboarding that explains GeDefense's protection model, local VPN architecture, XDR/Threat Intelligence, reliability controls, scanner scope, optional visibility signals, TITAN, privacy boundaries and final readiness state before activation.
- Classified setup capabilities as CORE, RECOMMENDED, OPTIONAL or ENTERPRISE so optional Android permissions are never presented as mandatory for baseline VPN protection.
- Added an explicit local-VPN education path covering Android's VPN indicator, no remote consumer VPN endpoint, no TLS interception and no traffic-history upload, with the existing authenticated disclosure remaining the fail-closed service gate.
- Added local-first privacy education and direct access to the Privacy Center from onboarding.
- Added coarse-location education using only ACCESS_COARSE_LOCATION; fine/background/continuous location is neither requested nor claimed.
- Versioned the setup-completion contract so existing beta installations receive the expanded public-release onboarding once. Fresh-install package inventory and package-change processing remain gated until setup is consciously completed.
- Added release-oriented onboarding, source-manifest and artifact verification gates plus Play declaration, Data Safety, review-video and public-beta release documentation.
- Retains targetSdk 36, 16 KiB-aligned reproducible GaiaNet helpers, release signing, zero-error release lint and the public-release privacy/permission hardening introduced during the 0.25 freeze.
- Cleared the Android release lint baseline to **0 errors / 0 warnings**; removed dead resources and global lint disables, fixed custom-view constructors, Application lifetime typing, obsolete SDK branches and deprecated DeviceAdmin callbacks, with only narrow manifest/resource suppressions for intentional policy/telemetry heuristics.
- Added a self-contained web-ready privacy page under `docs/privacy.html` for GitHub Pages or another static HTTPS host.


## 0.24.0-beta.1 — beta-freeze lifecycle/recovery hardening

- Reconciles stale transient VPN state after hard process death, including `RECOVERING`, so a fresh process never presents historical tunnel state as live protection.
- Converts an orphaned resilience self-test `RUNNING` record into bounded `FAIL` on process restart when Android could not deliver normal service teardown callbacks.
- Diagnostics now subscribes to live runtime state while visible and removes the listener on stop; runtime/resilience cards no longer require an activity resume or export to refresh.
- Diagnostic export completion is lifecycle-generation guarded and builds from application context, preventing a completed background export from mutating a destroyed Activity.
- The Protection Hub now exposes self-test execution state to its enablement logic and rejects overlapping recovery self-tests before dispatch.
- Added beta-freeze regression gates for transient-state recovery, Diagnostics lifecycle wiring and overlapping self-test prevention.
- Serialized `IntegrityJobService` start/stop ownership so a duplicate scheduler callback cannot invalidate the live generation and strand the active task without `jobFinished`.
- Replaced eager `listFiles()` traversal in both shared-storage malware scanning and private self-integrity scanning with lazy `DirectoryStream` walks and explicit entry budgets, preventing giant-directory allocation spikes from bypassing scan limits.

## 0.23.0-beta.1

- Added a non-exported Diagnostics & Support center with an explicit SAF export flow.
- Diagnostic bundles use the `aggregate-only-v1` privacy profile and exclude package names, IPs, domains, paths, signer/APK hashes, packet/evidence payloads and incident details.
- Added aggregate runtime, scanner timing, XDR, TITAN, setup, Network Port Sentinel, GaiaNet and protection-state diagnostics.
- Resilience self-tests now persist PASS/FAIL plus bounded duration so recovery quality is visible after the test.
- Added `DIAGNOSTICS_RESILIENCE_PASS` to prevent accidental identity/telemetry leakage and self-test regression.


## 0.22.1-beta.1 — FireHOL/GaiaNet policy-ABI startup hotfix

- Fixed a fail-closed Full Flow startup regression introduced when FireHOL Level 1 moved to `ROUTE_BLOCK`: Android/Core correctly granted FireHOL feed bit 7 block authority, while the process-isolated GaiaNet policy ABI still classified bit 7 as correlation-only and therefore rejected the immutable policy with an authority mismatch.
- Updated GaiaNet's shipped feed-authority ABI to match the nine-feed catalog exactly: Feodo + Spamhaus v4/v6 + FireHOL L1 block, CINS/blocklist.de/Emerging Threats/IPsum correlate, and Tor exits annotate. Block authority dominates mixed matches.
- Added exhaustive Go feed-bit authority tests plus a release audit that checks the Kotlin catalog and GaiaNet authority mapping together so future policy changes cannot silently diverge across the process boundary.
- Added sanitized Full Flow startup reason codes and explicit helper failure acknowledgements for policy rejection / engine initialization, replacing the previous single `full_flow_start_failed` bucket for these paths.

## 0.22.0-beta.1 — live-device hardening, network exposure & signer provenance

- Promoted the public-prefix portion of FireHOL Level 1 from correlation-only to route/full-flow blocking. GeDefense still rejects private, CGNAT, link-local, multicast, documentation and other non-public prefixes before they enter the threat index, so FireHOL fullbogon entries cannot sinkhole the local LAN or carrier-private space.
- Reworked battery-readiness detection to distinguish Android Doze allowlisting from `ActivityManager.isBackgroundRestricted()`. HyperOS/OEM "No restrictions" can therefore satisfy the background-readiness check even when the package is not on Android's Doze allowlist, while a real OS background restriction remains visible.
- Expanded LAN Port Sentinel into **Network Port Sentinel**. The bounded passive decoy listeners now follow the preferred physical Wi-Fi, Ethernet or cellular underlay, support IPv4/IPv6 addresses and classify carrier/private versus public source zones. Carriers using CGNAT or inbound filtering may naturally expose no reachable mobile listener.
- Added generic signer provenance. Package baselines persist the Android-verified signing-certificate lineage and system/updated-system provenance; verified key rotation no longer becomes a critical signer alert, and an unprovable transition on a system package becomes low-weight review context rather than independent 100/100 evidence. No Google/package-name whitelist is used.
- Added reconciliation that removes stale signer-only XDR events when current Android provenance proves a verified rotation lineage or system-package context.
- Excluded GeDefense's own Device Administrator from third-party-admin hardening findings. TITAN Light remains visible as first-party protection state instead of inflating device-posture risk.
- Added `LIVE_HARDENING_PROVENANCE_PASS` to lock these live-device invariants into release auditing.

## 0.21.0-beta.1 — behavioral intelligence & independent XDR signal families

- Extended Behavioral EDR with robust per-app baselines for egress ratio, flow fanout, destination/country cardinality, activity hours and variance-aware traffic thresholds.
- Added explicit behavioral confidence and observation counts; automatic behavioral quarantine requires CRITICAL severity plus at least 85% confidence.
- XDR now counts independent detector families rather than treating multiple emitters from the same subsystem as independent corroboration.
- Added direct Live Activity app-to-forensics drill-down while keeping presentation paths separate from enforcement.

## 0.20.1-beta.1 — analysis-restore / Integrity Guard hotfix

- Fixed a startup migration race where 0.20.0 restored the previous malware baseline by launching a full synchronized `AppRiskScanner.scan()` in the background. A user-triggered device scan could then finish Integrity Guard but block before the first app-scan progress event, making the UI appear stuck on “Prüfe Integrity Guard”.
- Replaced startup deep-scan migration with a read-only, authenticated cache restoration path. It revalidates current package fingerprints, signer identity, dynamic permission/AppOps/admin/accessibility state and current Threat Intelligence without opening APK ZIPs or taking the full-scan monitor.
- Restore is bounded to eight seconds, cancelable by any explicit user scan and falls back to IDLE/fresh scan rather than remaining indefinitely in `RESTORING`.
- Added a bounded 15-second Integrity Guard deadline with cancellation propagation and a private-filesystem entry ceiling. A genuine I/O/traversal stall now becomes explicit fail-closed `integrity_scan_timeout` evidence instead of an endless scanner phase.
- Device scan now publishes the APPS phase before entering the app scanner, preventing a downstream scanner wait from being misreported as an Integrity Guard hang.
- Added `ANALYSIS_RESTORE_INTEGRITY_HOTFIX_PASS` to lock these invariants into the release audit.

## 0.20.0-beta.1 — TITAN Light, adaptive XDR trust & persistent analysis

- Added **TITAN Light** for classic Android Device Administrator deployments. It is automatically recognized and visually distinguished from both Standard and full Device Owner TITAN.
- Setup Wizard can request Device Administrator without factory reset; full Device Owner provisioning remains the upgrade path for enterprise-only policy controls.
- TITAN Light uses supported legacy admin controls: force-lock, password policy, failed-login monitoring, maximum-time-to-lock and opt-in failed-password wipe threshold.
- Reworked app-risk scoring so declared capabilities are context, active/granted privileges carry more weight, and capability-only static evidence cannot create a user-facing incident without independent evidence.
- XDR now deduplicates static scanner evidence into one signal family and surfaces low static context only after behavior/network/signer/integrity corroboration.
- Added authenticated signer/capability-bound **App Approval**. Approval never suppresses TI, signer drift, network/behavior anomalies or integrity evidence and becomes stale when reviewed capabilities change.
- Fixed forensics raw-score/reason mismatch by deriving the displayed scanner score and reasons from the same scanner event snapshot.
- Persisted the last completed malware analysis in an authenticated no-backup snapshot across application updates.
- Added “powered by VisionGaiaTechnology” branding and a non-exported local **Support VGT** page for PayPal, Bitcoin and ETH/USDT addresses.


## 0.19.0-beta.1 — Always-on resilience & security-preserving power governor

- Added a bounded two-stage security bootstrap gate so Android Always-on/process recovery waits only for integrity, authenticated evidence health and cached Threat Intelligence required for fail-closed tunnel readiness; non-critical UI/XDR enrichment remains asynchronous.
- Added Full Flow self-healing with bounded 0.5/1.5/4 second recovery attempts, persisted recovery counters and generation/pending guards that prevent stale or duplicate recovery jobs from churning the tunnel.
- Added an operator-confirmed Recovery Self-Test. It is enabled only while Full Flow is guarded behind Android Lockdown/Kill Switch and deliberately recycles the real GaiaNet transport so the production EOF/recovery path is exercised.
- Added an adaptive GaiaNet power governor. Policy matching, block decisions, flow open/close and critical telemetry remain immediate; byte/statistics snapshots are coalesced according to UI visibility, active-flow load, screen state, Doze and Battery Saver.
- Replaced fixed TCP housekeeping polling with event-driven wakeups: retransmission/half-open work retains 1-second urgency, established idle flows use 15/30-second housekeeping, and an empty flow table can sleep for minutes until a new flow wakes it.
- Removed the periodic UDP manager sweeper. Per-socket read deadlines are refreshed by both outbound and inbound activity, preserving UDP/QUIC lifetimes without a background polling loop.
- Preserved established TCP and UDP/QUIC idle lifetimes during Doze to avoid battery-expensive reconnect storms; only incomplete TCP handshakes retain a tighter constrained timeout.
- Converted LAN Port Sentinel to a blocking selector with explicit wakeup/rebind semantics so an idle LAN no longer produces a one-second polling wakeup.
- Stopped decorative `Choreographer` tickers completely while their window is hidden/backgrounded instead of polling invisible views, while retaining adaptive foreground animation cadence.
- Added bounded UID-to-package attribution caching and O(1) active-flow counting to remove repeated PackageManager work and full analytics snapshots from high-rate Full Flow telemetry.
- Added `VPN_RESILIENCE_POWER_PASS` to lock the battery/resilience invariants into the release gate.


## 0.18.0-beta.1 — Scanner performance, detection quality & app-wide hardening

- Reworked installed-app scanning around authenticated whole-package incremental state. Unchanged package/version/update-time/APK-split fingerprints reuse bounded static evidence without reopening APK ZIPs, while Threat Intelligence is re-correlated on every scan.
- Added bounded parallel app analysis, deferred forensic APK hashing, throttled progress delivery and explicit scanner timing/byte/cache metrics so performance bottlenecks are measurable on-device.
- Added confidence and heuristic-score separation to app-risk results so generic capability heuristics cannot masquerade as high-confidence malware evidence.
- Hardened scanner caches with Android-Keystore-backed HMAC authentication, bounded records and fail-closed cache rejection. Legacy unauthenticated cache state is not trusted or promoted.
- Fixed a storage-scanner cache weakness where an incomplete budget-limited content inspection could be reused as if it were complete. Only fully completed deep analysis is now cache-eligible.
- Strengthened shared-storage cache identity with private content sampling in addition to metadata, while avoiding a mandatory full-file hash on every unchanged file.
- Added archive/ZIP work ceilings, cancellation propagation and bounded worker shutdown so hostile corpora cannot silently convert scanner acceleration into unbounded CPU or stale trusted state.
- Hardened temporary security-file creation with exclusive private files and tightened atomic-replacement fallback behavior.
- Explicitly disabled legacy full-backup and Android 12+ cloud/device-transfer extraction paths in the manifest, with a release gate enforcing the backup boundary.
- Hardened TITAN managed-uninstall result routing with cryptographically random one-shot PendingIntent identity and strict callback validation.
- Added `SCANNER_PERFORMANCE_QUALITY_PASS` and `APP_WIDE_HARDENING_PASS` release gates.

## 0.17.1-beta.1 — Live activity restoration hotfix

- Restored the complete live Full-Flow activity surface after the 0.17.0 information-architecture refactor.
- Activity now owns live per-app traffic, destination world map, country analytics, traffic usage and threat-feed state.
- `TrafficWorldMapView` is again a reachable release path, preventing R8/resource shrinking from stripping `world_map_ambient.png`.
- Added a release regression gate that fails if the live map path becomes unreachable again.

## 0.17.0-beta.1 — Resilience & information architecture

- Added Android Always-on VPN / lockdown visibility and guided setup. TITAN Device Owner can enforce Always-on VPN with lockdown directly; consumer mode opens the authoritative Android VPN settings instead of pretending an app-level toggle can provide a platform kill switch.
- Added persisted resilience intent and live observation of `VpnService.isAlwaysOn` / `isLockdownEnabled`; the VPN service remains `START_STICKY` while active and exposes a bounded resilience probe.
- Reorganized the five primary domains to Start, Activity, Protection, Analysis and System. Existing specialist activities remain intact behind the relevant hubs.
- Added a compact Current Analysis block to the dashboard with live malware-scan progress, recent findings and direct navigation to Scanner / Analysis.
- Reduced the bottom dock height and moved gesture-navigation inset handling to the dock margin so the glass bar floats above the system gesture area instead of becoming visually oversized.
- Added static resilience / UX regression gates and retained local-first, fail-closed behavior.

# 0.16.0-beta.1

- Split the XDR Security Center into **Findings** and **Forensics** views so operational response and diagnostic analysis no longer compete in one endless incident feed.
- Added incident drill-down with the exact XDR correlation recipe: counted event points, cross-category bonus, critical-event bonus, volume bonus, unclamped score and final bounded score.
- Added structured detector evidence to XDR events: scanner raw score, individual finding codes and weights, package/version/installer, signer SHA-256, APK SHA-256 and threat-intelligence matches.
- Kept the detector raw score separate from the XDR correlation score. This exposes the previous 80/100 pattern where a severe app-scan event contributed 70 XDR points plus the 10-point critical-event correlation bonus.
- Added evidence-timeline marking that shows which events currently contribute to the incident score and which are retained only as forensic context.
- Kept XDR event-store schema compatibility: new forensic fields are optional and older authenticated event stores remain readable.

# 0.15.2-beta.1

- Hotfix: GaiaNet V2 now uses Android's supported `LocalSocket.connect(endpoint)` API for the authenticated helper control channel. The `connect(endpoint, timeout)` overload is intentionally unimplemented by Android and caused `UnsupportedOperationException` on protection activation.
- Kept the existing bounded 4-second helper startup deadline/retry loop and post-connect socket I/O timeout; fail-closed semantics remain unchanged.
- Added a static regression gate that forbids the unsupported LocalSocket timeout-connect overload from returning to the GaiaNet V2 bridge.

# 0.15.1-beta.1

- Hotfix: VPN activation is now fail-closed at the UI/service boundary instead of allowing OEM/runtime start exceptions to terminate GeDefense.
- Hotfix: integrity activation failures expose the concrete integrity issue code rather than only `application_integrity_unhealthy`.
- Hotfix: versionCode advanced to 24 so an authenticated forward update can legitimately advance the local install-integrity baseline.
- UI: TITAN and LAN Port Sentinel cards now apply glass backgrounds before explicit content padding, preventing drawable padding from collapsing text against card edges.
- UI: additional internal spacing for TITAN command/cards and LAN Port Sentinel status, scope, and hit cards.

# GeDefense Mobile 0.15.0-beta.1

- Promoted Full Flow to the process-isolated GaiaNet V2 helper and packaged reproducible arm64-v8a/x86_64 helper artifacts from in-tree pure-Go source.
- Added authenticated Unix-domain helper startup with random token and `SCM_RIGHTS` transfer of exactly the TUN, telemetry and immutable threat-policy descriptors.
- Added TCP Window Scale handling, 1 MiB per-flow / 32 MiB global downstream unacknowledged budgets, bounded 64-worker dial concurrency, ownership-safe buffer pools, 1024 UDP-flow ceiling and power-constrained flow deadlines.
- Added Android physical-network tracking and controlled V2 helper restart on Wi-Fi/cellular handover; optional cgo `android_setsocknetwork()` binder remains future-only and is not claimed active.
- Rebuilt TITAN into a spacious managed-device console with status hero, three-tile command deck, separated capability cards and four-step provisioning guidance.
- Added Xiaomi/Redmi/POCO HyperOS assistant that distinguishes Xiaomi Enterprise Mode from Android Device Owner provisioning.
- Added an app-wide TITAN MDM visual mode with managed banner, gold/cyan panel/navigation treatment and bounded animated background accents whenever Android confirms GeDefense as Device Owner.
- Added visible GaiaNet V2 readiness state under More and extended i18n parity across all four shipped locales.

# GeDefense Mobile 0.14.0-beta.1

- Added optional **TITAN** Device Policy Controller / Device Owner mode while retaining the full Standard Mode for non-managed consumer devices.
- Added modern Android managed-device provisioning components (`GET_PROVISIONING_MODE` / `ADMIN_POLICY_COMPLIANCE`) plus an in-app ADB provisioning command and QR/factory-reset guidance.
- Added OS-level user-app suspension as an opt-in escalation after GeDefense network quarantine; system packages and GeDefense itself are protected from suspension/removal.
- Added Device Owner Always-on GeDefense VPN with Android lockdown. Lockdown requires healthy Full Flow prerequisites and cannot silently fall back to Selective semantics.
- Added Device Owner hardware/interface restrictions for debugging features, unknown-source installation, Safe Boot, USB file transfer and app verification.
- Added high password-complexity enforcement and an explicitly confirmed, disabled-by-default failed-unlock wipe threshold.
- Added operator-confirmed managed package removal through `PackageInstaller`; automatic XDR uninstall remains forbidden.
- Added explicit managed X.509 CA installation with dependency-free bounded CA validation, SHA-256 fingerprint confirmation and no persistent copy of selected certificate bytes.
- Added HMAC-authenticated TITAN local policy preferences while treating Android `DevicePolicyManager` readback as the authority for effective state.
- Added passive TCP/UDP LAN Port Sentinel telemetry, bounded port-scan/ADB/Telnet correlation, authenticated source denylist, and Selective-mode private `/32` sink routes.
- Added physical `NOT_VPN` network handover tracking, underlying-network updates and debounced Full Flow restart to retire stale upstream sockets on Wi-Fi/cellular transitions.
- Extended XDR sensor coverage, trust-state recovery, Security Center and More/TITAN UI for the new privileged policy plane.

# GeDefense Mobile 0.12.0-beta.1

- Added adaptive UI performance governance using `Choreographer`: animations remain enabled while decorative cadence adapts to recent interaction, high-refresh displays, power-save mode and low-RAM devices.
- Reworked shield, scanner-radar and traffic-map renderers to cache static shaders/geometry and avoid per-frame gradient/path allocation while preserving the existing animated visual language.
- Coalesced high-rate Full Flow telemetry UI notifications and limited primary-screen refreshes to the visible destination; detection, policy evaluation and XDR ingestion remain real-time.
- Added snapshot-diff rendering to heavy Security and Network Discovery surfaces to avoid rebuilding unchanged lists during live telemetry.
- Added schema-v3 authenticated LAN behavioral baselines with per-device observations, exposure-risk EWMA, network device/elevated-count history and bounded candidate promotion for newly observed ports/services.
- Added dependency-free `LanBehaviorEvaluator` decisions for mature service bursts, exposure-risk spikes, returning-device surface drift, device-count surges and elevated-risk surges.
- Added LAN behavioral signals to the shared XDR incident plane and surfaced LEARNING/NORMAL/ANOMALOUS state in Network Discovery and XDR sensor coverage.
- Prevented one-off LAN anomalies from immediately becoming normal by requiring repeated observation before new service/port promotion and excluding behavioral anomalies from normal-risk EWMA training.

# GeDefense Mobile 0.11.0-beta.1

- Added bounded mDNS/DNS-SD discovery using a new dependency-free core DNS codec with compression-loop, truncation, record-count and size guards.
- Added DNS-SD service inventory for common local protocols plus bounded dynamic service-type discovery. Advertisements are kept separate from TCP-confirmed service exposure.
- Added Wireless Android Debugging (`_adb-tls-*`) and other elevated DNS-SD service correlation into LAN XDR.
- Added explicit device identity-source classification (`MAC`, `MDNS_HOST`, `IP`) and stronger-identity migration without synthetic new-device alerts.
- Added authenticated schema-v2 LAN baselines tracking advertised service types and stable-device hostname/role drift while retaining schema-v1 compatibility.
- Added XDR events for newly advertised local services and device identity drift, plus richer Network Discovery UI metadata.
- Added Wi-Fi multicast-state permissions only for local mDNS discovery; no arbitrary target input, shell scanner or Internet-scope discovery was introduced.

# GeDefense Mobile 0.10.0-beta.1

- Added bounded local Wi-Fi/Ethernet Network Discovery with private-IPv4-only scope.
- Added authenticated LAN device/service baseline and XDR correlation for new devices and service exposure drift.
- Added high-risk local service detections including ADB/5555, Telnet, RDP and VNC.
- Added SSDP-assisted discovery and ARP enrichment when the Android platform exposes neighbor data.
- Hardened SSDP source admission to the planner-approved local target set, made IPv4 parsing strict, and replaced broad Throwable swallowing with explicit interruption/exception handling.
- Centralized system-bar/inset compatibility across security activities to remove duplicated Android version branches.
- Hardened behavioral, XDR, package-baseline and firewall state with authenticated atomic persistence from the 0.9.1 hardening pass.

# Changelog

## 0.9.0-beta.1

- Added local Behavioral EDR baselines for per-app Full Flow telemetry.
- Baselines track bounded traffic rates, observed DNS destinations, network geographies and activity-hour history without storing payload content.
- Added anomaly detectors for potential exfiltration patterns, unusual traffic-volume spikes, new-destination bursts, new network geographies and activity outside learned hours.
- Behavioral signals correlate into the existing XDR incident key for the affected package, allowing signer, permission, malware and network signals to compound the same incident.
- Added HMAC-SHA-256 authentication for mutable behavioral baseline state with fail-closed reset on integrity failure.
- Added Behavioral EDR UI with learning maturity, per-app baseline metrics, recent anomalies and a reset workflow.
- Added opt-in automatic network quarantine for CRITICAL behavioral anomalies; default policy remains alert-and-correlate only.
- Behavioral evaluation is live-throttled to avoid per-packet disk/CPU overhead and session baselines are committed only at Full Flow session boundaries.


## 0.8.1-beta.1

### Device hardening, XDR visibility and posture correlation

- Added a dedicated Device Hardening Center with a local 0-100 posture score derived only from observable Android controls; inaccessible state is reported as UNKNOWN and never silently converted into PASS.
- Added checks for secure credential lock screen, Android security-patch age, ADB, Developer Options, SELinux enforcement, Verified Boot/bootloader metadata where exposed, common root indicators, storage encryption, Private DNS, third-party Accessibility services, notification listeners and legacy device administrators.
- Added per-control evidence, severity, remediation guidance and direct links into relevant Android settings without attempting to mutate privileged state.
- Added hardening posture directly to the Device Security screen and Control Center so the feature is visible without navigating through the XDR internals.
- Added Hardening -> XDR correlation. Failed/high-review controls become bounded SYSTEM signals in the authenticated local event plane and participate in incident scoring.
- Extended the periodic integrity job to reassess hardening every six hours, allowing posture drift to surface even without manually opening the Hardening Center.
- Expanded the XDR Security Center with active-risk + hardening posture, live sensor-coverage status across package monitoring, malware scanning, GaiaNet, Integrity Guardian and hardening, plus severity-aware response guidance on incident cards.
- Added static security gates for hardening observability, UNKNOWN-state semantics, internal-activity export state, Security Center visibility and XDR integration.

## 0.8.0-beta.1

### XDR / EDR correlation and response foundation

- Added a persistent local XDR event plane that correlates PackageManager drift, sensitive permission changes, signing-certificate changes, malware-scan findings, integrity failures and GaiaNet threat blocks into per-subject incidents.
- Added package baselining across versionCode, current signing certificate, requested/granted permissions and privileged component capabilities including Accessibility, Device Admin, Notification Listener, VPN, overlay, package-install and boot-persistence surfaces.
- Added package-change monitoring for install, update, removal and changed-package broadcasts plus reconciliation on app startup to recover changes missed while GeDefense was not running.
- Added bounded incident scoring using category diversity and strongest recent evidence rather than treating any single heuristic as a malware verdict. XDR events remain local and are mirrored into the authenticated Evidence ledger.
- Added a dedicated XDR Security Center with incident cards, security timeline, risk score, source/category context and per-package network-quarantine actions.
- Added network quarantine state to the firewall policy. Quarantined packages are forcibly removed from the Lockdown allowlist and cannot be re-allowed until quarantine is explicitly cleared.
- Added Emergency Lockdown from the XDR Security Center to switch into default-deny VPN enforcement, including the Android VPN consent path where required.
- Added GaiaNet Selective and Full Flow threat-block ingestion into the XDR correlation plane with bounded deduplication.
- Added XDR ingestion of high/severe installed-app and shared-storage findings plus self-integrity failures.
- Added static security gates for XDR receiver export state, event-store bounds, package baseline primitives, correlation inputs and quarantine integration.

## 0.7.1-beta.1

### Default-deny app firewall and accelerated malware scanning

- Added a third VPN protection mode, **Lockdown**, that routes all non-allowlisted IPv4/IPv6 traffic into a local drop-only TUN while explicitly permitted apps and selected system packages bypass the VPN. GeDefense excludes only its own package as an operational invariant.
- Added a dedicated local Network Firewall surface with user/system/allowed filters and persistent package allowlisting. Policy changes can refresh an active Lockdown tunnel without disabling protection.
- Added persistent private scanner state with a seven-day forced deep-rescan ceiling. Unchanged shared-storage files reuse static findings and extracted public network indicators while Threat Intelligence correlation is recalculated against the current policy on every scan.
- Added 2-4 bounded storage-inspection workers, a deliberate 64-byte media fast path, and an allocation-light binary token scanner that avoids converting full binary chunks into Java/Kotlin strings.
- Added per-APK-entry delta scanning for installed apps. Unchanged DEX, native-library and selected asset entries are identified by ZIP entry name/CRC/size and reused across app updates; only changed entries are decompressed and rescanned.
- Added cached APK artifact hashing for unchanged installed package files while retaining bounded total hash/static-scan budgets.
- Scanner cache data remains private, bounded and non-authoritative: it cannot itself grant malware or firewall verdicts, and stale/invalid cache data fails back to normal scanning.

## 0.7.0-beta.1

### Guided setup and deep local scanner

- Added a first-run setup assistant that checks battery-optimization exemption, OEM autostart settings, all-files scanner access, usage access and notification permission without silently granting privileged state.
- Added safe OEM-autostart deep links with platform application-details fallback; reboot/package replacement restores scheduled Threat Intelligence and Integrity jobs without silently starting the VPN.
- Added optional Android 11+ `MANAGE_EXTERNAL_STORAGE` support for the on-demand scanner, isolated from the VPN protection path. Pre-Android-11 devices use the bounded legacy read permission path where applicable.
- Added a dedicated Device Security Scanner surface with animated radar/progress state, cancel support and Overview / Apps / Files result tabs.
- Added a bounded read-only shared-storage malware scanner with canonical-root jail checks, symlink rejection, file-magic/type mismatch detection, deceptive double-extension detection, executable-artifact signals, APK metadata/signing/permission review, bounded APK/ZIP inspection and Threat Intelligence correlation against embedded public IP indicators.
- Added explicit scan resource ceilings for file count, traversal depth, archive entries, bytes inspected and bytes hashed to prevent scanner-driven resource exhaustion.
- Extended the installed-app risk scanner with live progress/cancellation callbacks and integrated Integrity -> Apps -> Storage -> Evidence orchestration.
- Critical self-integrity failure during a deep scan still suspends active protection; heuristic file/app findings never independently authorize destructive remediation.
- Added localized setup/scanner UI copy with German, English, Russian and Simplified Chinese parity.
- Expanded static security gates for privileged-access isolation, setup activity/receiver export rules, bounded deep scanning and read-only storage semantics.

## 0.6.3-beta.1

- Increased adaptive screen gutters and vertical section spacing across Home, Activity, Device Security, Evidence and Control surfaces to remove edge crowding on 350-430dp phones while preserving narrow-device reflow.
- Added an in-app offline 2.5D Data-Flow Atlas to Device Security. It renders bounded app-to-country routes from GaiaNet live telemetry with app-colored arcs, animated flow particles, tappable destinations and a local app legend.
- Added a bundled dark GeDefense world-map graphic and a richer hero energy texture; both are local APK resources with no runtime image/map dependency.
- Added privacy-tiered origin positioning: country-centroid fallback by default, optional coarse Android location using last-known NETWORK/PASSIVE fixes quantized to 0.25 degrees. Fine/background location and active location subscriptions remain forbidden.
- Added country-level destination disclosure so the UI never implies that GeoIP country anchors are exact server coordinates.
- Added a generated ISO country-centroid table used only for the offline atlas.
- Extended source/security gates for map privacy, bounded route count, location-permission constraints and bundled-map invariants.
- No Threat Intelligence authority, GaiaNet forwarding, Evidence, Integrity or scanner enforcement semantics changed in this release.

## 0.6.2-beta.1

- Rebuilt the visual system around restrained glass panels, neutral borders and localized accent energy instead of full-card neon outlines.
- Added state-aware protection hero rendering: active Full Flow/Selective protection receives animated cyan/gold energy rings and particles behind the transparent GeDefense shield; inactive protection remains intentionally calm.
- Redesigned Home metrics, Quick Actions and Session XDR hierarchy for denser, more premium information composition.
- Redesigned Threat Intelligence rows with neutral glass cards, narrow action accents, compact modern icon wells and chevrons while preserving BLOCK/CORRELATE/ANNOTATE authority semantics.
- Redesigned Device Security cards with accent rules, quieter surfaces and compact action controls.
- Reworked bottom navigation into a lighter glass dock with a gold focus rail instead of a large selected-tab block.
- Refined typography to system sans-serif-medium/sans-serif roles, reduced background grid prominence and added subtle atmospheric light streaks.
- No networking, policy, evidence, scanner, integrity or threat-enforcement semantics changed in this UI release.

## 0.6.1-beta.1

### VGT premium UI refinement

- Reworked all five navigation surfaces around a shared dependency-free glassmorphism design system with denser cards, controlled cyan/gold depth, consistent status pills and custom-drawn security icons.
- Replaced font-dependent symbol/emoji navigation and security glyphs with the in-repository `VgtIconView` vector renderer.
- Refined the protection hero with a compact mode badge, animated energy arcs, mode-aware threat-vector labels and stronger visual hierarchy.
- Replaced the dashboard XDR summary sentence with a responsive 2x2 session-metric grid for active flows, blocks, threat destinations and attributed apps.
- Redesigned Threat Intelligence feed cards with explicit BLOCK / CORRELATE / ANNOTATE iconography while preserving enforcement authority semantics.
- Redesigned Device Security with integrity status matrix, app-risk result cards, per-app live traffic cards, local country progress bars, DNS summaries and 24-hour traffic bars.
- Refined Evidence & Policy and Control Center surfaces to the same component language.
- Reduced grid/background visual noise while keeping safe-area and display-cutout isolation unchanged.
- Added full German, English, Russian and Simplified Chinese string parity for the new UI states.

## 0.6.0-beta.1

### GaiaNet Full Flow

- Added an in-repository Go userspace network core with zero external Go modules.
- Added optional Full Flow beta routes (`0.0.0.0/0`, `::/0`) while retaining Selective Shield mode.
- Added bounded IPv4/IPv6 parsing, fragment reassembly, TCP proxy/state handling, UDP forwarding, DNS observation, global flow quotas, telemetry backpressure handling and finite timeouts/retransmission.
- Added fragment-overlap rejection, cryptographic TCP ISNs with fail-closed entropy failure, client SYN-ACK acknowledgement gating and flow-local goroutine shutdown.
- Added narrow JNI start/stop/API-version bridge and reproducible arm64-v8a/x86_64 Go/NDK build path.
- Bound the JNI policy snapshot to the deterministic full-policy SHA-256; GaiaNet recomputes it and rejects tampering, trailing data, duplicate/non-canonical prefixes and feed-authority escalation.
- Hardened client FIN handling so backpressure can never acknowledge a half-close that was not accepted by the bounded upstream queue.

### Live XDR-style network analytics

- Added per-flow UID/package attribution through Android's VPN connection-owner API.
- Added live per-app bytes, active flows, block/correlation/annotation counters, visible DNS names and Top-3 country summaries.
- Added bounded native telemetry framing and fail-closed behavior for critical-event loss.

### Local Geo-country plane

- Added local PDDL user-country IPv4/IPv6 dataset ingestion with upstream SHA-256 verification and compact binary range lookup.
- Added Android-Keystore-HMAC authenticated manifests and active generation pointers.
- Added transactional active-pointer publication/rollback, last-known-good retention and startup recovery of the newest valid authenticated generation.
- Added fixed allowed download hosts, no-proxy HTTPS path and bounded file/line/record sizes.
- Added periodic Geo refresh to the existing background security-data job.

### Verification

- Added hostile-input Go fuzz targets for packet parsing, policy decoding, DNS parsing and fragment reassembly.
- Expanded source security gates for GaiaNet, Geo generation transactionality and Full Flow JNI/analytics boundaries.
- Promoted version line from alpha to first Full Flow beta.

## 0.5.0-alpha.1

### TUN policy invariant correction

- Filter non-public local OS/kernel traffic (IPv6 DAD, MLD, router solicitation, multicast, link-local, ULA/interface-local and IPv4 local/multicast traffic) before flow accounting and selective-route policy evaluation.
- Keep `POLICY_INVARIANT_FAILED` intact for public destinations, where a route/evaluator disagreement remains a real security invariant violation.
- Added direct `IpAddress.isPublic()` coverage for TUN-local IPv4/IPv6 control traffic.

### Integrity Guard

- Added a Keystore-HMAC authenticated installation baseline binding package identity, version, installed APK-set SHA-256 and signing identity.
- Same-version APK changes, signing-identity changes, version rollback, baseline MAC tampering, private-filesystem symlinks/jail escape and unexpected executable artifacts fail integrity.
- Valid forward app updates may advance the baseline only under the same signing identity.
- Added six-hour JobScheduler verification and fail-closed VPN shutdown when integrity becomes unhealthy.

### Malware & App Risk Scanner

- Added local installed-app inventory using the security-product package-visibility permission.
- Added bounded metadata risk rules, APK SHA-256, signing fingerprints and install-source context.
- Added bounded base/split-APK ZIP/DEX/native/static-asset scanning without loading or executing inspected code, including IPv4/IPv6 Threat-Intel literal correlation and global scan budgets.
- Embedded public IP literals are correlated against the current nine-feed ThreatIndex; block-authority and correlate-only hits remain distinct evidence.
- Scanner results stay runtime-local and never authorize automatic app deletion or process termination.

### Traffic Insights

- Added user-granted Android Usage Access integration and bounded `NetworkStatsManager.querySummary` passes (Wi-Fi + mobile + Ethernet) for previous-24-hour per-UID RX/TX totals.
- Added a Device Security screen with integrity, app-risk and per-app traffic summaries.
- Country ranking intentionally remains disabled until Full-Flow exists because Android usage accounting does not expose destination IPs.


## 0.4.0-alpha.1

### GeDefense mobile interface

- Replaced the single long diagnostic screen with a production-style four-tab interface: Dashboard, Live Threat Intelligence, Evidence & Policy, and Control Center.
- Added a dependency-free GeDefense design system with obsidian/graphite surfaces, metallic-gold accents, electric-blue/cyan status lighting, translucent glass panels, responsive cards and branded shield presentation.
- Added an atmospheric custom-drawn cyber background and shield pulse treatment without adding AndroidX, Compose, image libraries or third-party UI dependencies.
- Preserved all existing protection, threat-feed synchronization, evidence verification and evidence-recovery controls inside the new UI.
- Threat-feed cards preserve enforcement semantics: route-block, correlate-only and annotate-only are visually distinct rather than being presented as equivalent blocking sources.

### Responsive / display-cutout safety

- Added explicit edge-to-edge system-bar handling with `WindowInsets` and `DisplayCutout` safe insets.
- App content now stays below centered/offset hole-punch cameras and notches, clear of the status bar, above gesture/navigation insets, and inside landscape side-cutout safe areas.
- Only the decorative background renders behind system bars; interactive content lives inside the safe-area host.
- Replaced brittle fixed-width layouts with weighted responsive grids and a narrow-screen fallback that stacks metric cards vertically.
- Added a UI design/test specification covering cutouts, small displays, font scaling and rotation.

## 0.3.0-alpha.1

### Protection / policy integrity

- Added a pure local `PolicyEngine` separating feed evidence from enforcement authority.
- TUN readers are now bound to the exact immutable `ThreatIndex` snapshot used to install their route set.
- Removed a route-refresh race where a packet entering an older TUN could be evaluated against a newer global threat index and be silently dropped despite no longer matching that policy.
- Route installation is now all-or-nothing; one rejected route refuses the entire protection activation/refresh.
- Added `POLICY_INVARIANT_FAILED`: any disagreement between the installed selective-sinkhole route policy and local evaluator suspends protection rather than silently broadening blocking.
- Added deterministic SHA-256 fingerprints for exact installed blocking route policies and records them in local Evidence events.
- Added bounded persisted reason codes for degraded/offline VPN states; normal states clear stale reasons.

### Threat intelligence

- Background feed synchronization is cancellation-aware and JobScheduler cancellation no longer intentionally leaves untracked work running.
- Interrupted syncs never publish a partially built threat index.
- Switched Tor annotation data to the Tor Project bulk exit list rather than a third-party mirror.
- Switched FireHOL Level 1 to FireHOL's direct upstream list endpoint.
- Added static release gates that enforce those source choices, the Tor annotation-only invariant and immutable TUN-policy snapshots.

### Evidence

- Unexpected Evidence verification failures now produce fail-closed degraded health instead of escaping the verification worker.
- Recovery manifests are now HMAC-SHA-256 authenticated and bind archive filename, SHA-256, size, timestamp, reason and invalid record.
- Recovery verifies the archive+manifest pair before resetting the active ledger.
- The fresh post-recovery ledger is re-read from disk and must verify empty before recovery succeeds.
- Added recovery-manifest tamper regression coverage.

### Verification / operations

- Expanded real-device beta gates for route compaction, partial-route refusal, immutable policy snapshots, JobScheduler cancellation, process death and Evidence failure.
- Added explicit Windows/Android Studio build instructions and debug APK path.
- Expanded security audit with `VPN_POLICY_SNAPSHOT_PASS`.

## 0.2.0-alpha.1

- Added exact CIDR route compaction for `ROUTE_BLOCK` intelligence.
- Added hard route-candidate and compacted-route budgets; overflow refuses partial enforcement.
- Added per-feed freshness/record health state to the UI.
- Added bounded session XDR metrics for blocked packets, bytes, destinations, apps and active flows.
- Added bounded UID/package attribution caching to reduce per-packet Android framework calls.
- Evidence degradation now suspends active blocking rather than continuing unaudited enforcement.
- Added explicit operator-triggered Evidence re-verification.
- Added notification action to stop protection.
- Disabled Android Always-on capability until full-flow forwarding exists.
- Threat-index loading is now incremental across feed generations instead of retaining an aggregate record list.
- Added upstream-informed single-VPN WireGuard transport design.

## 0.1.0-alpha.1

Initial Android source alpha.

### Protection

- native Android `VpnService` selective threat-route sinkhole
- IPv4/IPv6/TCP/UDP packet metadata parser
- bounded flow tracking and event deduplication
- best-effort UID/package attribution

### Threat intelligence

- nine-source VGT threat-intelligence catalog
- Feodo and Spamhaus DROP/DROPv6 high-confidence route enforcement
- CINS, blocklist.de, Emerging Threats, IPsum and FireHOL correlation sources
- Tor exits annotation only
- modernized Spamhaus eDROP handling to current DROP v4/v6 datasets
- bounded HTTPS downloader with no proxy and same-host redirect policy
- authenticated, generation-based, crash-tolerant feed cache
- freshness/staleness budgets and anomalous-shrink refusal

### Evidence

- Android-Keystore-backed HMAC-SHA-256 chained local Evidence Ledger
- explicit forensic archive recovery path

### UI

- native dark GeDefense UI
- English, German, Russian and Simplified Chinese resources

### Explicitly not included

- full-flow forwarding
- WireGuard transport
- TLS MITM
- cloud account/telemetry

### Supreme pre-release audit (VC55, no version bump)

- Telemetry Shield is now a prominent Privacy step in the setup assistant with explicit Full-Flow/non-MITM boundaries.
- GaiaNet release toolchain moved from unsupported Go 1.23.x to pinned Go 1.26.8; both Android helper ABIs rebuilt reproducibly.
- WireGuard Android socket-protection IPC re-arms a fresh 5-second read deadline before its second control-channel read; regression coverage proves a stale startup deadline cannot poison the ACK phase.
- Security-critical file publication is staged, fsynced, verified, atomically replaced without downgrade, and directory-fsynced; recovery enumerations are bounded/no-follow.
- Empty catch blocks were removed; non-critical failures use bounded privacy-safe reporting and critical Evidence/XDR/Integrity failures propagate.
- Added exact Go dependency reachability gate and deterministic CycloneDX 1.6 SBOM gate.

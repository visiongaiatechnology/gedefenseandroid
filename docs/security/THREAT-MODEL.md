# Threat Model — GeDefense Mobile 0.32

Status: architecture baseline for the consumer non-root build. Last reviewed: 2026-12-08.
Scope: `Mobile/0.31.0` onwards (Phase 0 hotfix `0.31.2`, telemetry/privacy hotfix `0.31.3`,
Phase 1 target `0.32.0`).

## 1. System overview

GeDefense Mobile is a local-first Android anti-spyware and network-protection app. It does not
require root, a Google Play dependency, a remote SOC or cloud telemetry collection.

Main components:

- `:app` — Activities, `VpnService`, foreground notification, package/storage scanners, XDR,
  privacy intelligence, behavior analytics and UI.
- `:core` — dependency-free Kotlin security primitives: bounded parsers, policy engine, evidence
  ledger, authenticated stores, vault envelope, threat index and scoring logic.
- `NativeGaiaNet` — a bundled, process-isolated Go helper (`netstack/`) that owns the TUN data path.
  Control and telemetry use bounded LocalSocket frames; the helper holds no Android permissions.
- Android Keystore/vault — non-exportable wrapping keys and domain-separated AES-GCM/HMAC material.
- `noBackupFilesDir` — evidence ledger, authenticated snapshots, encrypted XDR/behavior stores,
  threat/privacy/Geo generations and recovery archives.

### Data flow

```
untrusted network / apps
        │
        ▼
Android VPN/TUN boundary ──► NativeGaiaNet helper (bounded frames, policy, flow limits)
        │                              │
        │                              └──► FullFlow telemetry (UDS frames)
        ▼
GeDefenseVpnService ──► policy decisions ──► Evidence ledger / XDR / Behavior / metrics
        │
        ├──► foreground notification
        ├──► runtime state (coalesced, durable)
        └──► Activities (FLAG_SECURE, overlay hidden, no screenshots/recents preview)
```

## 2. Assets

- Device network availability and fail-closed VPN continuity.
- Integrity of Selective, Full Flow and Lockdown policy decisions.
- Threat-intelligence, privacy-intelligence and Geo-country generation integrity.
- Evidence ledger continuity, archive/manifest integrity and recovery auditability.
- Android Keystore keys, wrapped domain keys, encrypted snapshots and recovery archives.
- Application/package identity, signer digests and installed-app inventory.
- User privacy: observed destinations, DNS queries, flow metadata, atlas origin.
- UI confidentiality: screenshots, recents previews and overlay-assisted capture.

## 3. Adversaries

- Hostile or compromised network destinations, including C2, botnet, malware and telemetry
  endpoints.
- Malformed TUN packets, TLS/QUIC/HTTP-3 frames, DNS queries, fragments, archives and APK files.
- Resource-exhaustion attempts: flow/fragment/reassembly floods, retry storms, archive bombs.
- Hostile or repackaged APKs, including polyglot files and embedded native/DEX payloads.
- Malicious apps attempting overlay attacks, screenshots, accessibility abuse or permission abuse.
- Local non-root attackers with app-private file access through backup, shared-storage or a
  compromised same-UID component.
- Root/kernel attackers and physical attackers.
- Supply-chain attackers targeting feeds, vendored dependencies, build toolchains or update
  artifacts.

## 4. Trust boundaries

| Boundary | Input | Primary controls |
|---|---|---|
| Android VPN/TUN → helper | raw IP packets | kernel VPN permission, packet bounds, flow/fragment/reassembly limits, protocol allowlist |
| helper → service | LocalSocket control/telemetry frames | fixed frame sizes, authenticated control channel, bounded parser, process isolation |
| helper → file system | no direct app-private writes | helper has no Android permissions; service owns persistence |
| UI → system | windows, notifications, overlays | `FLAG_SECURE`, `setHideOverlayWindows` on API 31+, no exported security activities except device-admin entry points |
| Keystore → app | wrapped domain keys | non-exportable AndroidKeyStore root, AES-GCM wrapping, domain/store/schema-bound AAD |
| app → noBackup store | encrypted snapshots/evidence | authenticated encryption, HMAC separation, atomic publication, fsync |
| app → feeds | HTTPS datasets | pinned HTTPS hosts, bounded downloads, TUF-like generation guard, no observed-IP upload |
| Device Owner/Titan | platform policy | explicit admin consent, API-gated calls, fail-safe when not owner |
| build/release | source, Go helper, APK | source manifest, SBOM, pinned toolchains, release signing and `apksigner` verification |

## 5. Failure behavior

### Evidence unavailable, corrupt or at capacity

Protection is suspended rather than continuing unaudited. A full healthy ledger rotates only after
full verification into an independent archive + HMAC-bound manifest; the next segment starts with
an HMAC head anchored to the predecessor. A tampered or unhealthy ledger is never rotated. Recovery
is operator-confirmed, archives the damaged prefix, binds the recovery archive/manifest into the new
header, and writes a fresh head. SELinux forbids hard links for `untrusted_app`, so archive and
recovery paths use verified same-directory copies, never `link`/`linkat`.

Residual: the rollover head is HMAC-authenticated but stored in app-private storage. A local actor
that can delete both the evidence directory and the sibling head can still present a fresh ledger;
Keystore protects the key, not deletion. Intra-segment tail truncation above the last head is not
detected by the segment head.

### Full Flow telemetry loss

Loss of a security-critical native event marks the telemetry path unhealthy and Full Flow
terminates. Best-effort periodic byte snapshots may be dropped without changing enforcement
authority. Every accepted flow is counted in the session telemetry; active vs. opened flow counts
are deliberately distinct.

### Flow / fragment exhaustion

New flows are refused when global/per-protocol/half-open bounds are exhausted. Fragment overlap and
reassembly-capacity violations are dropped. TCP entropy failure has no predictable fallback.

### Threat/Geo generation failure

The previous authenticated generation remains until its configured maximum age. A malformed,
oversized or interrupted generation is never partially published. Active-pointer publication is
transactional and rolls back on post-publish verification failure.

### UI capture / overlay attempt

All 21 security-relevant activities set `FLAG_SECURE`. On API 31+ they call
`Window.setHideOverlayWindows(true)`, so non-system overlays cannot draw over security UI while the
activity is visible. The QR scanner and Device Owner provisioning/compliance activities use the same
guard. This does not defeat a rooted device, a malicious system component or a camera pointed at the
screen.

### Privacy / encrypted DNS

`PrivacyProfile.CONSERVATIVE` observes DoT/DoQ port 853 rather than blocking it. OBSERVE and BLOCK
counters are separate; OBSERVE never increments blocked telemetry. The Privacy screen explains when
port 853 was observed in CONSERVATIVE and recommends BALANCED or STRICT for enforcement. `BALANCED`
and `STRICT` are explicit user choices because blocking private DNS can break captive portals and
OEM connectivity.

### State persistence failure

Runtime state is coalesced off the main thread. A failed durable write is surfaced through bounded
failure counters/codes. Evidence append failures latch write health false and can only be cleared by
a successful append or explicit recovery. Degraded Evidence state is durably committed before a
service stop.

## 6. Security controls

- Bounded parsing for packets, telemetry frames, DNS, TLS/QUIC, archives and APK metadata.
- Fail-closed policy invariants on the Selective route.
- AES-256-GCM domain-separated vault envelopes, independent HMAC chains and no-backup storage.
- Atomic same-directory publication with fsync and post-write verification.
- No cleartext traffic, no custom trust manager, no WebView or dynamic class loading in the
  protection path.
- No root requirement for the consumer path; Titan/Device Owner features are optional and
  API-gated.
- Nightly/CI static audits: SELinux hard-link ban, forbidden dangerous APIs, bounded storage,
  main-thread I/O, silent-failure audit, i18n, SBOM, source manifest and 16 KiB ELF alignment.
- Release APK is signed and verified with `apksigner`; the expected fallback certificate digest is
  pinned for in-place updates.

## 7. Explicit non-goals

- Defeating root/kernel compromise or a malicious system image.
- Decrypting TLS/QUIC application content.
- Sandbox execution of foreign APK code.
- Guaranteed classification of all malware.
- Automatic malware deletion or process killing.
- Forwarding every exotic L4 protocol.
- Remote SOC/cloud collection.
- Guaranteeing privacy against a compromised OS or a camera aimed at the screen.

## 8. Residual risks and open evidence

- No real-device/emulator validation of the 16 MiB rollover path or notification pulse behavior in
  this workspace; those remain `NOT_TESTED` until a device run.
- Local deletion/rollback of the evidence directory plus the sibling head cannot be prevented by an
  app-private HMAC file.
- The verifier checks the newest rollover anchor; older retained archives are not recursively
  chain-walked after pruning.
- `CONSERVATIVE` intentionally does not block encrypted DNS; the UI must keep the observe-vs-block
  distinction visible.
- Older Android/OEM behavior can differ from the Android 16 baseline; API-gated code paths need
  target-device verification.

## 9. Review triggers

Re-review this model when any of the following changes:

- a new Activity, exported component or foreground service type;
- evidence/vault storage format, key custody or recovery flow;
- native helper protocol, TUN ownership or Go dependency graph;
- Device Owner, Shizuku or Titan X privileged path;
- feed/license/SBOM policy;
- Android target SDK or minimum SDK;
- a new network egress endpoint or observed-data upload.

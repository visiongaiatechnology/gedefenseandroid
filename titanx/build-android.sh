#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# GeDefense Titan X opt-in lab — aarch64-linux-android build helper.
#
# This script only builds the standalone `titanx/` crate. It does not touch the
# Android app, Gradle, the manifest, version files or the git history, and it
# performs no root/nftables/signal action.
#
# Target:  aarch64-linux-android (API 29 by default)
# Toolchain: Android NDK r27c = 27.2.12479018 (override with TITANX_NDK_VERSION)
#
# Result: target/aarch64-linux-android/release/gedefense-titanx-core
#   - PIE executable, statically linked Rust std
#   - dynamic bionic dependencies: libc.so, libdl.so (not a fully static ELF)
#
# NOTE: the resulting binary is NOT device-tested and must stay opt-in
# (titan_x.enabled = false) unless an operator runs it on a dedicated lab
# device that they own.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TARGET="aarch64-linux-android"
NDK_VERSION="${TITANX_NDK_VERSION:-27.2.12479018}" # NDK r27c
ANDROID_API="${TITANX_ANDROID_API:-29}"
CARGO_PROFILE="${TITANX_CARGO_PROFILE:-release}"

fail() {
  echo "titanx-build: $*" >&2
  exit 1
}

command -v cargo >/dev/null 2>&1 || fail "cargo not found (install a Rust toolchain)"
command -v rustup >/dev/null 2>&1 || fail "rustup not found (required to verify the Android target)"

# --- locate the NDK ---------------------------------------------------------
NDK=""
if [[ -n "${ANDROID_NDK_HOME:-}" && -d "${ANDROID_NDK_HOME}" ]]; then
  NDK="${ANDROID_NDK_HOME}"
elif [[ -n "${ANDROID_NDK_ROOT:-}" && -d "${ANDROID_NDK_ROOT}" ]]; then
  NDK="${ANDROID_NDK_ROOT}"
else
  for candidate in \
    "${ANDROID_HOME:-}/ndk/${NDK_VERSION}" \
    "${ANDROID_SDK_ROOT:-}/ndk/${NDK_VERSION}" \
    "${HOME}/Android/Sdk/ndk/${NDK_VERSION}" \
    "/opt/android-sdk/ndk/${NDK_VERSION}" \
    "/usr/local/android-sdk/ndk/${NDK_VERSION}"; do
    if [[ -n "${candidate}" && -d "${candidate}" ]]; then
      NDK="${candidate}"
      break
    fi
  done
fi
[[ -n "${NDK}" && -d "${NDK}" ]] || fail \
  "Android NDK r27c (${NDK_VERSION}) not found; set ANDROID_NDK_HOME or TITANX_NDK_VERSION"

# --- host prebuilt toolchain ------------------------------------------------
case "$(uname -s)" in
  Linux*)   HOST_TAG="linux-x86_64" ;;
  Darwin*)  HOST_TAG="darwin-x86_64" ;;
  MINGW*|MSYS*|CYGWIN*) HOST_TAG="windows-x86_64" ;;
  *) fail "unsupported build host: $(uname -s)" ;;
esac
LLVM_BIN="${NDK}/toolchains/llvm/prebuilt/${HOST_TAG}/bin"
SYSROOT="${NDK}/toolchains/llvm/prebuilt/${HOST_TAG}/sysroot"
[[ -d "${LLVM_BIN}" ]] || fail "NDK LLVM toolchain not found at ${LLVM_BIN}"
[[ -d "${SYSROOT}" ]] || fail "NDK sysroot not found at ${SYSROOT}"

if ! rustup target list --installed 2>/dev/null | grep -qx "${TARGET}"; then
  fail "Rust target ${TARGET} is not installed; run: rustup target add ${TARGET}"
fi

# --- linker selection -------------------------------------------------------
# On Windows the NDK ships `*-clang.cmd` wrappers, which rustc cannot execute
# directly. Use clang.exe with explicit --target/--sysroot link arguments
# instead (verified with NDK 27.2.12479018 on a Windows host).
if [[ "${HOST_TAG}" == windows-* ]]; then
  CLANG="${LLVM_BIN}/clang.exe"
  [[ -f "${CLANG}" ]] || fail "clang.exe not found at ${CLANG}"
  export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${CLANG}"
  # CARGO_ENCODED_RUSTFLAGS uses US (0x1f) as separator, so paths with spaces
  # are safe; it takes precedence over RUSTFLAGS.
  export CARGO_ENCODED_RUSTFLAGS="-Clink-arg=--target=${TARGET}${ANDROID_API}"$'\x1f'"-Clink-arg=--sysroot=${SYSROOT}"
else
  CLANG="${LLVM_BIN}/${TARGET}${ANDROID_API}-clang"
  [[ -x "${CLANG}" ]] || fail "NDK clang wrapper not found at ${CLANG}"
  export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${CLANG}"
fi

# --- build ------------------------------------------------------------------
cd "${SCRIPT_DIR}"
echo "titanx-build: NDK=${NDK}"
echo "titanx-build: target=${TARGET} api=${ANDROID_API} host=${HOST_TAG}"
echo "titanx-build: offline build (zero crate dependencies)"

if [[ "${CARGO_PROFILE}" == "release" ]]; then
  cargo build --offline --release --locked --target "${TARGET}"
else
  cargo build --offline --locked --target "${TARGET}"
fi

ARTIFACT="${SCRIPT_DIR}/target/${TARGET}/${CARGO_PROFILE}/gedefense-titanx-core"
[[ -f "${ARTIFACT}" ]] || fail "build artifact missing: ${ARTIFACT}"

echo "titanx-build: artifact=${ARTIFACT}"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "${ARTIFACT}"
elif command -v shasum >/dev/null 2>&1; then
  shasum -a 256 "${ARTIFACT}"
fi

READELF="${LLVM_BIN}/llvm-readelf"
if [[ -f "${READELF}" || -f "${READELF}.exe" ]]; then
  echo "titanx-build: dynamic dependencies (expected: libc.so, libdl.so only):"
  "${READELF}" -d "${ARTIFACT}" 2>/dev/null | grep -E 'NEEDED|FLAGS' || true
fi

echo "titanx-build: OK"
echo "titanx-build: NOT device-tested. Keep titan_x.enabled = false outside a dedicated lab device."
echo "titanx-build: 'static Rust std, dynamically linked against Android bionic libc/libdl - not a fully static ELF.'"

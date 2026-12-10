#!/usr/bin/env bash
# Linux/WSL build path for the Android GaiaNet helper. This is the reproducible path used by
# security-audit.sh; the Windows PowerShell entry point delegates here when WSL is available.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NETSTACK="$ROOT/netstack"
JNI_ROOT="$ROOT/app/src/main/jniLibs"

if [ -x "$HOME/go1268/go/bin/go" ]; then
    export PATH="$HOME/go1268/go/bin:$PATH"
fi
GO="$(command -v go || true)"
[ -n "$GO" ] || { echo 'GO_TOOLCHAIN_MISSING' >&2; exit 1; }
GO_VERSION="$("$GO" version)"
case "$GO_VERSION" in
    *"go1.26.8"*) ;;
    *) echo "UNREVIEWED_GO_TOOLCHAIN: $GO_VERSION; expected go1.26.8" >&2; exit 1 ;;
esac

NDK_ROOT="${GEDEFENSE_WSL_NDK_ROOT:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK_ROOT" ]; then
    for candidate in "$HOME/ndk-clean/android-ndk-r27c" "$HOME/android-ndk-r27c"; do
        if [ -x "$candidate/toolchains/llvm/prebuilt/linux-x86_64/bin/lld" ]; then
            NDK_ROOT="$candidate"
            break
        fi
    done
fi
[ -n "$NDK_ROOT" ] || { echo 'GEDEFENSE_WSL_NDK_ROOT is required' >&2; exit 1; }
CC="$NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android29-clang"
CXX="$NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android29-clang++"
[ -x "$CC" ] || { echo "NDK clang missing: $CC" >&2; exit 1; }

export GOTOOLCHAIN=local
export GOFLAGS=-mod=readonly
export GOPROXY=off
export GOSUMDB=off

cd "$NETSTACK"
echo '[GaiaNet V2 1/4] Module integrity + static/race gates'
"$GO" mod verify
"$GO" test ./...
"$GO" vet ./...
"$GO" test -race ./...
"$GO" test -tags=gdandroidhelper ./...
"$GO" vet -tags=gdandroidhelper ./...

echo '[GaiaNet V2 2/4] Build arm64-v8a pure-Go Android helper'
mkdir -p "$JNI_ROOT/arm64-v8a"
ARM_HELPER="$JNI_ROOT/arm64-v8a/libgedefense_gaianet_v2.so"
CGO_ENABLED=0 GOOS=android GOARCH=arm64 \
    "$GO" build -trimpath -buildvcs=false -ldflags='-s -w -buildid= -R 0x4000' -o "$ARM_HELPER" .

echo '[GaiaNet V2 3/4] Build x86_64 Android helper with pinned NDK linker'
mkdir -p "$JNI_ROOT/x86_64"
X64_HELPER="$JNI_ROOT/x86_64/libgedefense_gaianet_v2.so"
CGO_ENABLED=1 GOOS=android GOARCH=amd64 CC="$CC" CXX="$CXX" \
    "$GO" build -trimpath -buildvcs=false \
    -ldflags='-s -w -buildid= -extldflags=-Wl,-z,max-page-size=16384' -o "$X64_HELPER" .

echo '[GaiaNet V2 4/4] Artifact sanity'
python3 - "$ARM_HELPER" "$X64_HELPER" <<'PY'
import hashlib
import struct
import sys
from pathlib import Path

for name in sys.argv[1:]:
    path = Path(name)
    data = path.read_bytes()
    if data[:4] != b"\x7fELF":
        raise SystemExit(f"GaiaNet helper is not ELF: {path}")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize = struct.unpack_from("<H", data, 54)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    seen = 0
    for index in range(phnum):
        off = phoff + index * phentsize
        if struct.unpack_from("<I", data, off)[0] != 1:
            continue
        seen += 1
        p_offset = struct.unpack_from("<Q", data, off + 8)[0]
        p_vaddr = struct.unpack_from("<Q", data, off + 16)[0]
        p_align = struct.unpack_from("<Q", data, off + 48)[0]
        if p_align < 0x4000 or (p_align & (p_align - 1)) != 0:
            raise SystemExit(f"16 KiB PT_LOAD alignment missing: {path}")
        if (p_vaddr - p_offset) % p_align != 0:
            raise SystemExit(f"ELF PT_LOAD congruence invalid: {path}")
    if seen == 0:
        raise SystemExit(f"ELF contains no PT_LOAD segments: {path}")
    print(f"{path} SHA-256={hashlib.sha256(data).hexdigest()}")
PY

echo 'GAIANET_V2_BUILD_PASS'

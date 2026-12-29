#!/bin/bash
set -euo pipefail
export LC_ALL=C
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
source "$ROOT/tools/toolchain.sh"
SCRIPT_DIR="$ROOT/src"
OUT_DIR="${AEROMTK_BUILD_DIR:-$ROOT/build}"
PYTHON="${PYTHON:-python3}"
KERNEL_SDK_DIR="${KERNEL_SDK_DIR:-$ROOT/MacKernelSDK}"
KERNEL_HEADERS="$KERNEL_SDK_DIR/Headers"
KMOD_ARCHIVE="$KERNEL_SDK_DIR/Library/x86_64/libkmod.a"
RESOURCE_DIR="$("$CXX" --print-resource-dir)"
KMODCXX_ARCHIVE="$SDKROOT/usr/lib/libkmodc++.a"
CC_KEXT_ARCHIVE="$RESOURCE_DIR/lib/darwin/libclang_rt.cc_kext.a"
SYSTEM_HEADERS="${SYSTEM_HEADERS:-$SDKROOT/System/Library/Frameworks/Kernel.framework/Versions/A/Headers}"
FW_DIR="${AEROMTK_FIRMWARE_DIR:-$ROOT/firmware}"
for file in "$KMOD_ARCHIVE" "$KMODCXX_ARCHIVE" "$CC_KEXT_ARCHIVE" \
    "$SYSTEM_HEADERS/IOKit/network/IONetworkInterface.h" "$KERNEL_HEADERS/IOKit/network/IONetworkInterface.h"; do
    [[ -r "$file" ]] || { echo "Missing build dependency: $file" >&2; exit 1; }
done
VERSION="$(plutil -extract CFBundleVersion raw -o - "$SCRIPT_DIR/Info.plist")"
[[ "$VERSION" == "$(plutil -extract CFBundleShortVersionString raw -o - "$SCRIPT_DIR/Info.plist")" ]]
[[ "$VERSION" =~ ^[0-9]+[.][0-9]+[.][0-9]+$ ]]
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd -P)"
"$PYTHON" "$ROOT/tools/network_header.py" "$SYSTEM_HEADERS" "$KERNEL_HEADERS" "$OUT_DIR/include"
STAGE="$(mktemp -d "$OUT_DIR/.stage.XXXXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
KEXT="$STAGE/AeroMTK.kext"
BIN="$KEXT/Contents/MacOS/AeroMTK"
mkdir -p "$KEXT/Contents/MacOS" "$OUT_DIR/obj"
PATCH_BIN="$FW_DIR/mwx_mt7922_patch_mcu_1_1_hdr.bin"
RAM_BIN="$FW_DIR/mwx_mt7922_ram_code_1.bin"
if [[ ! -f "$PATCH_BIN" || ! -f "$RAM_BIN" ]]; then
    echo "Missing MT7922 firmware in $FW_DIR" >&2
    echo "Provide mwx_mt7922_patch_mcu_1_1_hdr.bin and mwx_mt7922_ram_code_1.bin via AEROMTK_FIRMWARE_DIR." >&2
    exit 1
fi
"$PYTHON" - "$PATCH_BIN" "$RAM_BIN" "$OUT_DIR/firmware_embed.cpp" <<'PY'
import sys, pathlib
patch = pathlib.Path(sys.argv[1]).read_bytes()
ram = pathlib.Path(sys.argv[2]).read_bytes()
def emit(name, data):
    lines = [f"extern const unsigned char {name}[] = {{"]
    for i in range(0, len(data), 16):
        chunk = ",".join(f"0x{b:02x}" for b in data[i:i+16])
        lines.append(f"  {chunk},")
    lines.append("};")
    lines.append(f"extern const unsigned int {name}Size = {len(data)}u;")
    return "\n".join(lines)
src = "#include <stdint.h>\n" + emit("kMt7922PatchData", patch) + "\n" + emit("kMt7922RamData", ram) + "\n"
src = src.replace("kMt7922PatchDataSize", "kMt7922PatchSize").replace("kMt7922RamDataSize", "kMt7922RamSize")
pathlib.Path(sys.argv[3]).write_text(src)
PY

CXXFLAGS=(
    -arch x86_64
    -target x86_64-apple-macos10.15
    -std=c++17
    -O2
    -Wall -Wextra -Werror -Wno-deprecated-declarations -Wno-unused-parameter
    -mkernel
    -fapple-kext
    -fno-rtti
    -fno-exceptions
    -fno-common
    -fno-builtin
    -fno-stack-protector
    -mno-red-zone
    -nostdinc
    -nostdinc++
    -isystem "$ROOT/include"
    -isystem "$OUT_DIR/include"
    -isystem "$SYSTEM_HEADERS"
    -isystem "$KERNEL_HEADERS"
    -isystem "$RESOURCE_DIR/include"
    "-I$SCRIPT_DIR"
    "-DAEROMTK_VERSION=\"$VERSION\""
    -DKERNEL
    -DKERNEL_PRIVATE
    -DDRIVER_PRIVATE
    -DAPPLE
    -DNeXT
)

"$CXX" "${CXXFLAGS[@]}" -c "$SCRIPT_DIR/AeroMTK.cpp" -o "$OUT_DIR/obj/AeroMTK.o"
"$CXX" "${CXXFLAGS[@]}" -c "$OUT_DIR/firmware_embed.cpp" -o "$OUT_DIR/obj/firmware_embed.o"
"$CXX" "${CXXFLAGS[@]}" -c "$SCRIPT_DIR/Module.cpp" -o "$OUT_DIR/obj/Module.o"
"$CXX" \
    -arch x86_64 \
    -mmacosx-version-min=10.15 \
    -isysroot "$SDKROOT" \
    -nostdlib \
    -Xlinker -kext \
    -Xlinker -export_dynamic \
    "$OUT_DIR/obj/AeroMTK.o" \
    "$OUT_DIR/obj/firmware_embed.o" \
    "$OUT_DIR/obj/Module.o" \
    "$KMOD_ARCHIVE" \
    "$KMODCXX_ARCHIVE" \
    "$CC_KEXT_ARCHIVE" \
    -o "$BIN"

cp "$SCRIPT_DIR/Info.plist" "$KEXT/Contents/Info.plist"
chmod 0755 "$BIN"
/usr/bin/plutil -lint "$KEXT/Contents/Info.plist"
ARCHS="$(lipo -archs "$BIN")"
[ "$ARCHS" = x86_64 ] || { echo "非 x86_64: $ARCHS" >&2; exit 1; }
codesign --force --sign - "$KEXT"
codesign --verify --deep --strict "$KEXT"
if [[ -e "$OUT_DIR/AeroMTK.kext" ]]; then
    mv "$OUT_DIR/AeroMTK.kext" "$STAGE/previous.kext"
fi
if ! mv "$KEXT" "$OUT_DIR/"; then
    if [[ -d "$STAGE/previous.kext" ]]; then
        mv "$STAGE/previous.kext" "$OUT_DIR/AeroMTK.kext" || { trap - EXIT; echo "Previous build kept in $STAGE" >&2; }
    fi
    exit 1
fi
KEXT="$OUT_DIR/AeroMTK.kext"
shasum -a 256 "$KEXT/Contents/MacOS/AeroMTK"
echo "AeroMTK: BUILD_PASS $KEXT"

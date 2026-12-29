#!/bin/bash
set -euo pipefail
export LC_ALL=C
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
source "$ROOT/tools/toolchain.sh"
SCRIPT_DIR="$ROOT/tests"
OUT_DIR="${AEROMTK_BUILD_DIR:-$ROOT/build}/tests"
mkdir -p "$OUT_DIR"

COMMON=(-std=c++17 -isysroot "$SDKROOT" -Wall -Wextra -Werror "-I$ROOT/src" "-I$ROOT/include")
SAN=(-O1 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)

echo "[1/6] test_online_scan (ASan+UBSan)"
"$CXX" "${COMMON[@]}" "${SAN[@]}" "$SCRIPT_DIR/test_online_scan.cpp" -o "$OUT_DIR/test_online_scan"
"$OUT_DIR/test_online_scan"

echo "[2/6] test_tx_backpressure (ASan+UBSan)"
"$CXX" "${COMMON[@]}" "${SAN[@]}" "$SCRIPT_DIR/test_tx_backpressure.cpp" -o "$OUT_DIR/test_tx_backpressure"
"$OUT_DIR/test_tx_backpressure"

echo "[3/6] test_hwcrypto_phy (ASan+UBSan)"
"$CXX" "${COMMON[@]}" "${SAN[@]}" "$SCRIPT_DIR/test_hwcrypto_phy.cpp" -o "$OUT_DIR/test_hwcrypto_phy"
"$OUT_DIR/test_hwcrypto_phy"

echo "[4/6] test_core_hwcrypto (ASan+UBSan)"
"$CXX" "${COMMON[@]}" "${SAN[@]}" "$SCRIPT_DIR/test_core_hwcrypto.cpp" -o "$OUT_DIR/test_core_hwcrypto"
"$OUT_DIR/test_core_hwcrypto"

echo "[5/6] test_roam_linkwatch (ASan+UBSan)"
"$CXX" "${COMMON[@]}" "${SAN[@]}" "$SCRIPT_DIR/test_roam_linkwatch.cpp" -o "$OUT_DIR/test_roam_linkwatch"
"$OUT_DIR/test_roam_linkwatch"

echo "[6/6] test_kernel_wpa2 (-O2 + ASan+UBSan)"
"$CXX" "${COMMON[@]}" -Wno-missing-braces -Wno-missing-field-initializers -Wno-unused-function \
    -O2 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
    "$SCRIPT_DIR/test_kernel_wpa2.cpp" -o "$OUT_DIR/test_kernel_wpa2"
"$OUT_DIR/test_kernel_wpa2"

echo "AeroMTK: ALL_6_OFFLINE_TESTS_PASS"

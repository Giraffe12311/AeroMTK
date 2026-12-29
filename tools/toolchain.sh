# Shared by the macOS build and host tests.
[[ "$(uname -s)" == Darwin ]] || { echo "macOS is required" >&2; exit 1; }
if [[ -n "${AEROMTK_TOOLCHAIN:-}" ]]; then
    export PATH="$AEROMTK_TOOLCHAIN/usr/bin:$PATH"
    CXX="${CXX:-$AEROMTK_TOOLCHAIN/usr/bin/clang++}"
    SDKROOT="${SDKROOT:-$AEROMTK_TOOLCHAIN/SDKs/MacOSX.sdk}"
fi
CXX="${CXX:-$(xcrun --find clang++)}"
SDKROOT="${SDKROOT:-$(xcrun --sdk macosx --show-sdk-path)}"
export SDKROOT CXX

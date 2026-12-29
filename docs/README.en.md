# AeroMTK

[简体中文](../README.md) · [Build](BUILD.md) · [Test installation and rollback](INSTALL.md) · [Status](STATUS.md)

AeroMTK is an experimental native Wi-Fi kernel extension for the MediaTek MT7922 / AMD RZ616 on **x86_64 macOS 27.2 (26B123)**. The driver matches PCI ID `14c3:0616`. It uses the system Wi-Fi menu and runs without a custom driver daemon.

**0.4.11 is the first public test release.** The renamed Kext has passed host tests and offline ABI checks. Boot and hardware validation of this build are pending. Keep a known-good boot option and test on a separate EFI.

## Scope

- 2.4 and 5 GHz, including 802.11ax. The region reported by this build is fixed to CN.
- Open networks and WPA2-Personal. No 6 GHz, WPA3-only or enterprise 802.1X support.
- Online scan completion, private address changes, roaming, fault recovery and sleep/wake still need hardware testing.

## Build

Run `bash tools/test.sh` on macOS with Apple Clang to run six host test suites. No firmware or card is required for these tests.

Building the Kext requires Python 3, a compatible x86_64 toolchain, kernel headers for the target OS, [MacKernelSDK](https://github.com/acidanthera/MacKernelSDK), and user-supplied firmware. The tested toolchain used the 26.5 link SDK with 27.2 kernel headers. Set `SYSTEM_HEADERS` to the target Kernel.framework Headers directory if it differs from the link SDK. The firmware directory must contain `mwx_mt7922_patch_mcu_1_1_hdr.bin` and `mwx_mt7922_ram_code_1.bin`.

```bash
export KERNEL_SDK_DIR="/path/to/MacKernelSDK"
export AEROMTK_FIRMWARE_DIR="/path/to/mt7922-firmware"
bash tools/build.sh
python3 -B tools/verify_vtables.py --system-abi
```

The output is `build/AeroMTK.kext` with bundle ID `org.aeromtk.AeroMTK`. The scripts do not install it. The compiled Kext contains firmware. Keep generated files out of source submissions.

When reporting issues, include the OS build, PCI ID, driver version, symptoms and sanitized counters. Remove network names, addresses, credentials, identifiers and local paths. Do not post entire system logs or EFI folders.

The project is distributed under the [GNU GPL v2](../LICENSE). External dependencies and firmware retain their respective terms.

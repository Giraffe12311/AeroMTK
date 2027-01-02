# AeroMTK

[简体中文](../README.md) · [Build](BUILD.md) · [Test installation and rollback](INSTALL.md) · [Status](STATUS.md)

AeroMTK is an experimental native Wi-Fi kernel extension for the MediaTek MT7922 / AMD RZ616 on **x86_64 macOS 27.2 (26B123)**. The driver matches PCI ID `14c3:0616`. It uses the system Wi-Fi menu and runs without a custom driver daemon.

**0.4.28 is a source preview.** The renamed Kext has passed host tests and offline ABI checks. One RZ616 system booted and completed two connected scans without a timeout. Keep a known-good boot option and test on a separate EFI.

Version 0.4.28 keeps a menu refresh pending for up to 100 ms when the transmit queue is congested. The worker continues to process traffic and rechecks at intervals of at least 5 ms. Duplicate BSS status messages no longer extend a batch deadline. The latest scan covered 22 channels in eight batches. Latency under load and long-term reliability remain unverified.

Version 0.4.27 accepts up to three zero padding bytes on type-7 scan notices when the RX descriptor and MCU lengths agree. The scan tool reports queue progress sampled before cancellation. A fetched request alone cannot confirm scan completion. Hardware validation is pending.

Version 0.4.26 uses the RXD0 flag to separate type-7 firmware events from ordinary MCU frames. Scan notices must have a valid MCU length. A simulated 22-channel sweep completed in eight batches. The timeouts seen on 0.4.25 hardware still need a device retest.

Version 0.4.25 traces additional WA control records and checks untagged scan completions and BSS notices against their declared length. The command waiter can now process these notices without losing the following reply. Host tests reproduce a tracking gap seen in 0.4.24. Hardware scan completion and latency still need testing.

Version 0.4.24 handles a length-checked, untagged type-4 scan completion interleaved with a WA command reply. Run `python3 tools/scan_status.py` for read-only ring and completion counters. The missed event was reproduced in a simulation. Its relevance to the 0.4.22 hardware timeouts is still unknown.

Version 0.4.23 retries a blocked scan submission at 25 ms intervals for up to 150 ms. It rechecks RX when the collection deadline falls between polling and cancellation. A valid BSS absence notice temporarily reduces the TX burst limit until return or 24 ms, whichever comes first. Hardware validation is pending.

Version 0.4.22 checks up to a full data ring for a queued completion at the scan deadline. While waiting for a batch, the worker checks WM first, polls WA after at most 32 data frames and shortens TX bursts. Host tests cover all 256 completion positions. Hardware timing and scan success rates remain unverified.

Version 0.4.21 requests firmware split scanning and default dwell times within each short batch. It checks for framed WA completions before TX status processing and allows a bounded wait for a late reply after a BSS notification. Hardware scan results are pending.

Version 0.4.20 waits for the worker to finish before DMA shutdown. At the scan collection deadline, the driver checks for queued completions before cancellation. Online scans still timed out in a 0.4.19 boot test. Hardware validation of the new code is pending.

Version 0.4.19 detects persistent TX submission failures even when RX traffic continues. After a verified clean shutdown of the DMA rings, one Wi-Fi off/on cycle can request a single additional recovery attempt. Hardware recovery is still unverified.

Version 0.4.18 scans 22 non-DFS channels in eight short batches while connected and 38 channels when disconnected. It handles interleaved completion events, paces scans under load and reduces redundant TX resource checks. Hardware throughput and latency results are pending.

## Scope

- 2.4 and 5 GHz, including 802.11ax. The region reported by this build is fixed to CN.
- Open networks and WPA2-Personal. No 6 GHz, WPA3-only or enterprise 802.1X support.
- Online scan completion, private address changes, roaming, fault recovery and sleep/wake still need hardware testing.

## Build

Run `bash tools/test.sh` on macOS with Apple Clang to run eight host test suites. No firmware or card is required for these tests.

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

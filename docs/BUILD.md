# 构建与验证

[返回首页](../README.md) · [安装与回退](INSTALL.md)

## 1. 选择工具链

在 macOS 上使用 Bash、Python 3、Apple Clang、系统链接器、`lipo`、`nm`、`otool` 和 `codesign`。以下命令均从项目根目录执行。主机测试使用 C++17、ASan 和 UBSan。

默认通过 `xcrun` 选择编译器和 SDK。验证环境使用可运行于 x86_64 的 Command Line Tools、26.5 链接 SDK 以及 27.2 内核头文件。编译器必须能在当前机器上运行。需要分开指定时，按实际位置设置以下变量。

```bash
export AEROMTK_TOOLCHAIN="/path/to/CommandLineTools"
export SDKROOT="$AEROMTK_TOOLCHAIN/SDKs/MacOSX26.5.sdk"
export SYSTEM_HEADERS="/path/to/MacOSX27.2.sdk/System/Library/Frameworks/Kernel.framework/Versions/A/Headers"
```

脚本只在输出目录内生成 IONetworkInterface 和 IONetworkController 的头文件副本。若保留槽布局不匹配，脚本会停止，原 SDK 不变。

## 2. 先运行主机测试

```bash
bash tools/test.sh
```

成功标志为 `ALL_8_OFFLINE_TESTS_PASS`。测试覆盖扫描事件与缓存、发送重试、恢复及工作线程停止、硬件加解密与 PHY、核心收发及软件回退、漫游与链路检测、WPA2 协议、DMA 收发环和 MCU 队列。第七组额外验证 C++11 接口兼容性。测试使用模拟输入与公开测试向量，无法验证真实射频、关联成功率或持续吞吐。

## 3. 准备构建依赖

- [MacKernelSDK](https://github.com/acidanthera/MacKernelSDK) 根目录需包含 `Headers/` 与 `Library/x86_64/libkmod.a`。
- 在独立目录准备与网卡匹配、来源可信且有权使用的 MT7922 固件。补丁文件名为 `mwx_mt7922_patch_mcu_1_1_hdr.bin`，主固件文件名为 `mwx_mt7922_ram_code_1.bin`。
- 脚本默认读取项目根目录的 `MacKernelSDK/` 和 `firmware/`。如果放在其他位置，请设置下列变量。

```bash
export KERNEL_SDK_DIR="/path/to/MacKernelSDK"
export AEROMTK_FIRMWARE_DIR="/path/to/mt7922-firmware"
bash tools/build.sh
```

构建版本取自 [Info.plist](../src/Info.plist)。脚本将固件编译进可执行文件，生成临时签名的 `build/AeroMTK.kext`。输出目录包含固件数据，请勿提交。可设置 `AEROMTK_BUILD_DIR` 将所有产物放在源码目录之外。

## 4. 校验产物

在目标 macOS 27.2 上执行以下命令。校验工具读取本机 BootKernelExtensions.kc，检查外部符号、三个类的虚表和指定的继承槽位。

```bash
KEXT="${AEROMTK_BUILD_DIR:-build}/AeroMTK.kext"
plutil -lint "$KEXT/Contents/Info.plist"
codesign --verify --deep --strict "$KEXT"
python3 -B tools/verify_vtables.py --system-abi
```

0.4.28 复核基线为 864 个导入符号、1,483 个虚表槽位，缺失和不匹配均为 0。若校验失败，请保留当前启动配置，核对工具链、内核头文件和系统构建号。通过后仍需单独做实机启动验证。

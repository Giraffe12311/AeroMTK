# AeroMTK

**面向 macOS 27.2（x86_64）的实验性 MediaTek MT7922 / AMD RZ616 原生 Wi-Fi 驱动。**

[English](docs/README.en.md) · [构建与验证](docs/BUILD.md) · [安装与回退](docs/INSTALL.md) · [架构与已知限制](docs/STATUS.md) · [GPL v2](LICENSE)

AeroMTK 将 PCIe 设备控制、固件加载、无线扫描、关联、WPA2 握手和数据收发放在一个内核扩展中。macOS 的 Wi-Fi 菜单负责选择网络，无需额外安装驱动守护进程或菜单客户端。

> **AeroMTK 0.4.11，首个公开测试版。** 已通过离线测试、构建和目标系统 ABI 检查。改名后的 Kext 尚未启动验收。正在使用稳定配置时，请保留可启动的回退方案，在独立测试 EFI 上验证。

## 适用范围

| 项目 | 当前范围 |
| --- | --- |
| 设备 | MediaTek MT7922 / AMD RZ616，PCI ID `14c3:0616` |
| 系统 | macOS 27.2（26B123），x86_64。其他系统构建未验证 |
| 无线 | 2.4 GHz、5 GHz，38 个扫描信道，含 802.11ax 路径 |
| 认证 | 开放网络、WPA2-Personal。校园网网页认证仍由网络服务处理 |
| 产物 | `AeroMTK.kext`，标识符 `org.aeromtk.AeroMTK` |

暂未支持 6 GHz、WPA3-only 或企业 802.1X。联网扫描、私有地址切换、断线恢复和睡眠唤醒仍需实机验证。请先阅读[测试范围与限制](docs/STATUS.md)。

## 快速开始

完整的主机测试需要 macOS 和可用的 Apple Clang 工具链。可在没有网卡和固件的情况下运行。

```bash
bash tools/test.sh
```

构建驱动还需要 [MacKernelSDK](https://github.com/acidanthera/MacKernelSDK)、相应系统头文件及两份 MT7922 固件。按[构建说明](docs/BUILD.md)准备后，在项目根目录运行以下命令。

```bash
bash tools/build.sh
python3 -B tools/verify_vtables.py --system-abi
```

产物位于 `build/AeroMTK.kext`。脚本不会挂载 EFI、加载驱动或更改网络。源码不包含固件和预编译 Kext。预编译驱动可从本项目的 GitHub Releases 下载，内含适用于 MediaTek 设备的固件，固件许可见压缩包。

## 目录导航

| 路径 | 内容 |
| --- | --- |
| [src/](src/) | 控制器、无线接口、扫描、关联、安全和故障恢复 |
| [src/hardware/](src/hardware/) | PCIe、DMA 内存、WFDMA 队列、MCU 和链路探针 |
| [include/](include/) | macOS 27.2 无线接口声明 |
| [tools/](tools/) | 构建、主机测试、SDK 头文件适配与 ABI 校验 |
| [tests/](tests/) | 六套主机回归、参考实现及虚表基线 |
| [docs/](docs/) | 环境配置、测试安装、回退步骤和待验证项目 |

## 报告问题

请提供系统版本和构建号、PCI ID、驱动版本、复现步骤、频段和错误计数。请移除账号、密码、网络名称、MAC / IP 地址、设备序列号和个人路径。请勿上传完整 EFI、固件、原始抓包或未经处理的系统日志。

## 许可与致谢

项目沿用 [GNU GPL v2](LICENSE)。保留各文件原有版权及许可声明。感谢 [MacKernelSDK](https://github.com/acidanthera/MacKernelSDK) 和开源无线驱动社区。外部 SDK 与固件由使用者自行准备，各自的许可条款仍然适用。

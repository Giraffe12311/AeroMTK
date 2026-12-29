# 测试安装与回退

[返回首页](../README.md) · [构建与 ABI 校验](BUILD.md)

AeroMTK 是实验性内核扩展。以下步骤适用于已经具备 OpenCore 维护和回退条件的测试机。构建和测试脚本不会执行安装。

1. 确认目标设备的 PCI ID 为 `14c3:0616`，系统为 x86_64 macOS 27.2。先完成源码构建、签名和 ABI 校验。
2. 备份原有 EFI 和配置，并确认能从独立介质启动。优先仅修改测试 EFI，保留已验证的启动入口和备用联网方式。
3. 将完整的 `AeroMTK.kext` 放入测试 EFI 的 `EFI/OC/Kexts/`。在 OpenCore 的 `Kernel → Add` 中配置下表字段。不要只替换旧驱动文件名。
4. 对目标内核仅启用一个匹配该网卡的驱动。避免旧驱动、旧桥接组件和自定义用户态网卡服务同时接管硬件。保持其他系统的引导项不变。
5. 用匹配当前 OpenCore 版本的配置检查工具验证测试配置。准备好切换网络后，再从测试 EFI 重启。

| 字段 | 值 |
| --- | --- |
| BundlePath | `AeroMTK.kext` |
| ExecutablePath | `Contents/MacOS/AeroMTK` |
| PlistPath | `Contents/Info.plist` |
| Arch | `x86_64` |
| Enabled | `true` |
| MinKernel | `27.0.0` |

`MinKernel` 只限制最低内核版本。当前仅对 27.2（26B123）做过离线 ABI 检查。不要将同一测试配置直接用于其他系统构建。

## 启动后核对

```bash
kmutil showloaded --list-only | grep -F org.aeromtk.AeroMTK
ioreg -r -c AeroMTK -l | grep -E '"aeromtk-(fw|wfdma|link|online-scan-done|online-scan-timeout|tx-sent|rx-ok)"'
```

确认固件就绪、DMA 活动、可见热点和实际收发。再检查租约、默认路由、网关和直接 HTTPS。校园网可能需要额外网页认证。接口名称由系统分配，不应假定固定编号。

## 回退

如果无法启动、连接不稳定或网卡失联，从保留的入口启动。恢复原有 Kext 与配套配置，确认没有重复启用驱动。不要在传输过程中尝试卸载正在使用的无线内核扩展。

# VPN-Doctor

Windows VPN 日志诊断助手，使用 C# 和 WinForms 编写。支持粘贴或导入日志、识别常见 VPN 客户端，并生成诊断建议与主动网络检查结果。

在 Windows 上可直接运行 [VPN诊断助手.exe](./VPN诊断助手.exe)。在左栏载入示例或导入日志，右栏会列出发现的问题、对应的日志原文和处理建议。

![VPN Doctor 使用示例日志生成的诊断报告](docs/workspace.png)

## 从源码构建

在安装了 .NET Framework 4.x 的 Windows 上，打开 PowerShell：

```powershell
.\build.ps1
.\build\VPNDoctor.exe
```

运行内置回归测试：

```powershell
.\build.ps1 -Test
```

测试结果写入 `build/selftest_result.txt`。默认测试不访问外网，覆盖规则命中、配置解析、IPv6、证书验证、客户端目录隔离、日志去重、配置选择及 HTML 转义。GitHub Actions 在 Windows 上自动编译并运行同一组测试，构建产物可在对应 Actions 运行的 Artifacts 中下载。

需要额外检查本机网卡、进程、系统时间和端口时运行 `./build.ps1 -NetworkTest`；该模式会访问校时服务并尝试网络连接。

## 源码结构

原来的 1545 行单文件按职责拆分，入口 `OpenVPNDoctor.cs` 只负责启动和自测参数。仍使用系统自带的 .NET Framework 4 编译器，无需安装新的工具包；报告 CSS 内嵌在 exe，运行时只需一个可执行文件。

| 位置 | 职责 |
| --- | --- |
| `src/Models.cs` | 诊断、客户端与日志来源数据 |
| `src/Rules/` | OpenVPN、其他客户端及通用诊断规则 |
| `src/Profiles.cs` | 客户端识别、规则组合和目录展开 |
| `src/Diagnostics/` | 配置元数据、规则分析与主动检查 |
| `src/Logs/LogFiles.cs` | 日志扫描、共享读取和关联配置选择 |
| `src/Reporting/` | HTML 报告与内嵌样式 |
| `src/UI/MainForm.Layout.cs` | WinForms 布局和事件绑定 |
| `src/UI/MainForm.cs` | 窗口操作和异步诊断结果更新 |
| `tests/` | 可离线运行的回归测试及可选网络检查 |

新增规则时修改对应的 `src/Rules/` 文件；改扫描行为时修改 `LogFiles`，不必进入窗口代码。`build.ps1` 自动收集源码，新增 `.cs` 文件无需手工维护编译清单。详细边界见 [源码维护说明](docs/architecture.md)。

## OpenVPN 配置解析

`remote` 参数仅在同一行内解析，支持 `tcp4/tcp6/udp4/udp6`，显式的 `remote` 协议优先于全局 `proto`。IPv6 日志可识别 `[AF_INET6][地址]:端口`。注释里的证书验证设置不会被当成已启用。

协议选项参考 [OpenVPN 官方手册](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/)。

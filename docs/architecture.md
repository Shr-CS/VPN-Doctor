# 源码维护说明

启动入口 → MainForm → Engine / LogFiles / ActiveChecks → HtmlReport。

窗口用 `partial class MainForm` 分开布局和操作逻辑；其他模块均为独立类。保持 .NET Framework 4 自带编译器支持的 C# 语法，不引入 NuGet 依赖。

- **Engine** 只分析文本并返回结果；每次分析只分行一次，证据行长度限制与严重等级排序保持原行为。UDP 定向建议复制规则，不回写规则库。
- **Rules / Profiles** 保留现有五类客户端及通用规则，统一追加一次 Windows 错误码规则。检测客户端时生成带安装目录的独立资料，避免修改全局模板。
- **LogFiles** 集中扫描、排序、去重和共享读取。重叠目录只列出一份日志；无权限或不存在的目录跳过。关联配置仍优先同名，否则选最新修改的配置。
- **ActiveChecks** 通过六个独立方法执行原有网卡、进程、时间、DNS 与 TCP 探测，UI 继续在后台线程调用。探测不会纳入默认离线自测；`-NetworkTest` 才会执行。
- **HtmlReport** 保留原有呈现和转义行为。样式作为 `OpenVPNDoctor.report.css` 编译进 exe；不依赖安装目录中的 CSS 文件。
- **MainForm** 仍以分析版本号过滤过期后台结果，保证清空或新诊断后，旧线程不会覆盖当前报告。

## 验证

`./build.ps1 -Test` 在 Windows 编译并运行离线回归。测试临时输入保存在构建目录下的 `work/selftest-*`，不会读取真实 VPN 日志或扫描用户配置目录。主动探测单独使用 `./build.ps1 -NetworkTest`。

保留 `VPNDoctor.exe --selftest` 入口，新增 `--selftest-network`。所有诊断规则和建议文案均保留；测试覆盖共享规则无累积修改、客户端目录隔离、证据截断、报告转义及资源嵌入、重复日志来源、占用文件读取和配置选择。

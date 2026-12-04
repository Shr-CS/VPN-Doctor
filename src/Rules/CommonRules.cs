using System.Collections.Generic;

namespace OpenVPNDoctor
{
    static class CommonRules
    {
        public static Rule Create(string sev, string title, string[] patterns, string why, string[] causes, string[] fixes)
        {
            return new Rule { Id = title, Severity = sev, Title = title, Patterns = patterns, Why = why, Causes = causes, Fixes = fixes };
        }

        public static readonly List<Rule> Windows = new List<Rule>
        {
            Create("high", "Windows 错误 809：IKEv2 服务器无响应", new[] { @"错误\s*809", @"error\s*809" },
                "建立 IKEv2 连接时服务器没有任何回应，报文在中途被丢弃。",
                new[] { "防火墙/运营商阻断了 UDP 500、4500 或 ESP 协议", "服务器 IKEv2 服务未运行", "服务器地址错误或已下线" },
                new[] { "换网络环境再试（如手机热点），判断是否本地防火墙问题", "改用 SSTP（走 TCP 443）或 OpenVPN TCP 443 模式", "联系 VPN 提供方确认服务器状态" }),
            Create("high", "Windows 错误 789：L2TP/IPSec 协商失败", new[] { @"错误\s*789", @"error\s*789" },
                "L2TP/IPSec 在安全层协商阶段失败。",
                new[] { "预共享密钥（PSK）错误", "本地 IPSec 服务未启动", "NAT 环境缺少注册表项 AssumeUDPEncapsulationContextOnSendRule" },
                new[] { "核对预共享密钥", "services.msc 中确认 IKEEXT、PolicyAgent 服务已启动", "NAT 后连接需在注册表 HKLM\\SYSTEM\\CurrentControlSet\\Services\\PolicyAgent 新建 DWORD AssumeUDPEncapsulationContextOnSendRule = 2，然后重启" }),
            Create("medium", "Windows 错误 691：用户名或密码被拒绝", new[] { @"错误\s*691", @"error\s*691" },
                "服务器拒绝了登录凭据。",
                new[] { "用户名/密码错误", "账号过期或被停用", "域（Domain）前缀多余" },
                new[] { "重新输入凭据，注意大小写", "到服务商后台确认账号状态", "域一栏留空重试" }),
            Create("medium", "Windows 错误 619/629：端口被断开", new[] { @"错误\s*(619|629)", @"error\s*(619|629)" },
                "PPTP 连接被中途断开。",
                new[] { "防火墙阻断 TCP 1723 或 GRE 协议", "路由器不支持 VPN Passthrough" },
                new[] { "路由器开启 PPTP Passthrough", "PPTP 安全性差且极易被阻断，建议改用其他协议" }),
            Create("medium", "Windows 错误 720：PPP 协议故障", new[] { @"错误\s*720", @"error\s*720" },
                "本机 PPP/WAN 微型端口驱动损坏。",
                new[] { "WAN 微型端口驱动损坏", "TCP/IP 协议栈异常" },
                new[] { "管理员命令行执行 netsh int ip reset 后重启", "设备管理器卸载所有“WAN 微型端口”设备后重启自动重装" })
        };

        public static readonly List<Rule> Generic = new List<Rule>
        {
            Create("medium", "连接超时", new[] { @"timed? ?out", @"超时" },
                "日志中出现超时，说明对端无响应。",
                new[] { "服务器宕机或端口被封", "本地网络质量差", "中间防火墙丢包" },
                new[] { "换节点/换端口重试", "用手机热点交叉验证是否本地网络问题", "确认服务器地址端口正确" }),
            Create("medium", "连接被拒绝", new[] { @"connection refused", @"拒绝连接", @"actively refused" },
                "目标主机明确拒绝了连接——报文到达了，但端口没有服务在监听。",
                new[] { "VPN 服务未运行", "端口配置错误", "服务器防火墙未放行该端口" },
                new[] { "确认端口与服务商给出的一致", "联系服务商确认服务状态" }),
            Create("medium", "认证失败", new[] { @"auth\w*\s*fail", @"authentication failed", @"密码错误", @"认证失败", @"unauthorized" },
                "账号验证未通过。",
                new[] { "用户名/密码/密钥错误", "订阅或账号已过期" },
                new[] { "重新填写凭据", "检查订阅/账号是否过期" }),
            Create("medium", "证书问题", new[] { @"certificate", @"证书", @"x509" },
                "TLS 证书验证相关错误。",
                new[] { "系统时间不准", "证书过期或被替换（中间人）", "客户端跳过证书校验配置不当" },
                new[] { "校准系统时间", "重新导入/更新证书", "不要在不明网络下关闭证书校验" }),
            Create("low", "权限不足", new[] { @"permission denied", @"access is denied", @"权限不足", @"拒绝访问", @"requires elevation" },
                "程序权限不足以完成操作。",
                new[] { "未以管理员身份运行" },
                new[] { "右键 → 以管理员身份运行" })
        };

    }
}

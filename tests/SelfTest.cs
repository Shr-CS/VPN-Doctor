using System;
using System.IO;
using System.Text;

namespace OpenVPNDoctor
{
    static partial class SelfTest
    {
        static int fails = 0;
        static StringBuilder sb = new StringBuilder();

        static void Assert(bool cond, string msg)
        {
            sb.AppendLine((cond ? "PASS: " : "FAIL: ") + msg);
            if (!cond) fails++;
        }

        public static int Run(bool network)
        {
            fails = 0;
            sb.Clear();
            string sample = SampleLog.Text;

            var r = Engine.Analyze(sample);
            sb.AppendLine("META: server=" + r.Meta.Server + " port=" + r.Meta.Port + " proto=" + r.Meta.Proto + " restarts=" + r.Meta.Restarts);
            foreach (var i in r.Issues) sb.AppendLine("[" + i.Rule.Severity + "] " + i.Rule.Id);

            bool hasTls = false, hasCert = false;
            Rule tlsRule = null;
            foreach (var i in r.Issues)
            {
                if (i.Rule.Id == "TLS_HANDSHAKE_FAILED") { hasTls = true; tlsRule = i.Rule; }
                if (i.Rule.Id == "CERT_VERIFY_MISSING") hasCert = true;
            }
            Assert(hasTls, "检出 TLS 握手失败");
            Assert(hasCert, "检出缺少证书验证");
            Assert(r.Meta.Proto == "UDP", "协议识别为 UDP (实际:" + r.Meta.Proto + ")");
            Assert(r.Meta.Server == "39.175.58.175", "服务器 IP 识别 (实际:" + r.Meta.Server + ")");
            Assert(r.Meta.Port == "1341", "端口识别为 1341 (实际:" + r.Meta.Port + ")");
            Assert(r.Meta.Restarts == 1, "重启次数为 1 (实际:" + r.Meta.Restarts + ")");
            Assert(tlsRule != null && tlsRule.Fixes[0].Contains("针对您的日志"), "UDP 定向建议已注入");
            Assert(r.Issues.Count > 0 && r.Issues[0].Rule.Severity == "high", "严重级别排在最前");

            string cfg = string.Join("\n", new[] { "client", "dev tun", "proto udp", "remote vpn.example.com 1194", "ca ca.crt", "cert c.crt", "key c.key", "cipher BF-CBC" });
            var r2 = Engine.Analyze(cfg);
            bool hasCert2 = false, hasCipher = false;
            foreach (var i in r2.Issues)
            {
                if (i.Rule.Id == "CERT_VERIFY_MISSING") hasCert2 = true;
                if (i.Rule.Id == "CIPHER_MISMATCH") hasCipher = true;
            }
            Assert(hasCert2, "配置缺 remote-cert-tls 应告警");
            Assert(hasCipher, "BF-CBC 弱算法应告警");
            Assert(r2.Meta.IsConfig, "识别为配置内容");

            var noProto = Engine.GetMeta("client\r\nremote vpn.example.com 1194\r\nca ca.crt\r\n");
            Assert(noProto.IsConfig && noProto.Server == "vpn.example.com" && noProto.Port == "1194", "CRLF 配置正确识别服务器");
            Assert(noProto.Proto == "", "remote 未指定协议时不能吞入下一行 ca");
            var remoteOverride = Engine.GetMeta("client\nproto udp\nremote vpn.example.com 443 tcp6\nca ca.crt\n");
            Assert(remoteOverride.Proto == "TCP", "remote 的 tcp6 覆盖全局 udp 并归一化为 TCP");
            var udp6 = Engine.GetMeta("client\nproto udp6\nremote vpn.example.com 1194\n");
            Assert(udp6.Proto == "UDP", "全局 udp6 归一化为 UDP");
            var ipv6 = Engine.GetMeta("UDPv6 link remote: [AF_INET6][2001:db8::1]:1194");
            Assert(ipv6.Server == "2001:db8::1" && ipv6.Port == "1194" && ipv6.Proto == "UDP", "IPv6 日志识别地址、端口及协议");
            var commented = Engine.Analyze("client\nremote vpn.example.com 443\n# remote-cert-tls server\n; verify-x509-name vpn.example.com name\n");
            Assert(commented.Issues.Exists(i => i.Rule.Id == "CERT_VERIFY_MISSING"), "注释里的证书验证指令不能抑制告警");
            var verified = Engine.Analyze("client\nremote vpn.example.com 443\nremote-cert-tls server\n");
            Assert(!verified.Issues.Exists(i => i.Rule.Id == "CERT_VERIFY_MISSING"), "启用服务器证书验证后不误报");
            var named = Engine.Analyze("client\nremote vpn.example.com 443\nverify-x509-name vpn.example.com name\n");
            Assert(!named.Issues.Exists(i => i.Rule.Id == "CERT_VERIFY_MISSING"), "启用证书名称验证后不误报");

            var ok = Engine.Analyze("Wed Sep 16 17:01:25 2026 Initialization Sequence Completed");
            Assert(ok.Issues.Count == 0, "正常日志不应命中 (实际:" + ok.Issues.Count + ")");

            if (network) CheckNetwork();

            // 多 VPN 识别与各特征库
            Assert(Profiles.Detect(@"C:\x\wireguard.exe") != null && Profiles.Detect(@"C:\x\wireguard.exe").Id == "wireguard", "按文件名识别 WireGuard");
            Assert(Profiles.Detect(@"C:\x\openvpn-gui.exe") != null && Profiles.Detect(@"C:\x\openvpn-gui.exe").Id == "openvpn", "按文件名识别 OpenVPN");
            Assert(Profiles.Detect(@"C:\x\clash-verge.exe") != null && Profiles.Detect(@"C:\x\clash-verge.exe").Id == "clash", "按文件名识别 Clash Verge");
            Assert(Profiles.Detect(@"C:\x\whatever.exe") == null, "未知程序应返回 null 进入通用模式");
            var wg = Profiles.All.Find(p => p.Id == "wireguard");
            var wr = Engine.Analyze("[TUN] Handshake for peer 1 (1.2.3.4:51820) did not complete after 5 seconds, retrying", wg.Rules);
            Assert(wr.Issues.Count >= 1, "WireGuard 握手失败应命中 (实际:" + wr.Issues.Count + ")");
            var cr = Engine.Analyze("time=\"2026-09-16\" level=warning msg=\"[TCP] dial proxy: connect: connection refused\"", Profiles.All.Find(p => p.Id == "clash").Rules);
            Assert(cr.Issues.Count >= 1, "Clash 连接拒绝应命中");
            var gr = Engine.Analyze("连接 VPN 时远程计算机没有响应，错误 809", Profiles.MakeGeneric(@"C:\x\foo.exe").Rules);
            Assert(gr.Issues.Count >= 1, "Windows 错误 809 应命中通用库 (实际:" + gr.Issues.Count + ")");

            CheckRuleIsolation();
            CheckReport();
            CheckLogFiles();

            sb.AppendLine(fails == 0 ? "=== 全部通过 ===" : ("=== 失败 " + fails + " 项 ==="));
            string outPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "selftest_result.txt");
            File.WriteAllText(outPath, sb.ToString(), Encoding.UTF8);
            return fails == 0 ? 0 : 1;
        }
        static void CheckNetwork()
        {
            // 主动检测模块冒烟（不应抛异常，且至少包含基础检查项）
            try
            {
                var checks = ActiveChecks.Run(new Meta { Server = "127.0.0.1", Port = "9", Proto = "UDP" });
                Assert(checks.Count >= 4, "主动检测返回 " + checks.Count + " 项（应≥4）");
                bool hasNet = false, hasTime = false, hasTcp = false;
                foreach (var c in checks)
                {
                    if (c.Name == "本地网络连接") hasNet = true;
                    if (c.Name == "系统时间校准") hasTime = true;
                    if (c.Name == "服务器端口连通性") hasTcp = true;
                }
                Assert(hasNet && hasTime && hasTcp, "主动检测包含 网络/时间/端口 检查项");
            }
            catch (Exception ex)
            {
                Assert(false, "主动检测抛异常：" + ex.Message);
            }

        }
    }
}

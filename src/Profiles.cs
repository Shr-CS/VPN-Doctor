using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;

namespace OpenVPNDoctor
{
    static class Profiles
    {
        public static List<VpnProfile> All;
        public static List<Rule> WinVpnRules { get { return CommonRules.Windows; } }
        public static List<Rule> GenericRules { get { return CommonRules.Generic; } }
        public static VpnProfile OpenVpn;

        static Profiles()
        {
            OpenVpn = new VpnProfile
            {
                Id = "openvpn", Name = "OpenVPN",
                ExeNames = new[] { "openvpn.exe", "openvpn-gui.exe", "openvpnconnect.exe", "openvpn-connect.exe" },
                ProductKeywords = new[] { "openvpn" },
                LogDirs = new[]
                {
                    "{USER}\\OpenVPN\\log", "{PF}\\OpenVPN\\log", "{PF}\\OpenVPN\\log-auto",
                    "{PF86}\\OpenVPN\\log", "{APPDATA}\\OpenVPN Connect\\logs", "{LOCALAPPDATA}\\OpenVPN Connect\\logs"
                },
                Rules = WithWindowsRules(Engine.Rules)
            };

            All = new List<VpnProfile>
            {
                OpenVpn,
                new VpnProfile
                {
                    Id = "wireguard", Name = "WireGuard",
                    ExeNames = new[] { "wireguard.exe" },
                    ProductKeywords = new[] { "wireguard" },
                    LogDirs = new[] { "{PF}\\WireGuard\\Data\\log", "{EXEDIR}\\log", "{EXEDIR}" },
                    Rules = WithWindowsRules(ClientRules.WireGuard)
                },
                new VpnProfile
                {
                    Id = "clash", Name = "Clash 系（Clash/CFW/Verge）",
                    ExeNames = new[] { "clash.exe", "clash-windows.exe", "clash for windows.exe", "clash-verge.exe", "clash-verge-service.exe", "verge.exe" },
                    ProductKeywords = new[] { "clash" },
                    LogDirs = new[] { "{EXEDIR}\\logs", "{EXEDIR}\\log", "{APPDATA}\\clash", "{APPDATA}\\clash-verge", "{APPDATA}\\io.github.clash-verge-rev.clash-verge-rev\\logs", "{LOCALAPPDATA}\\Clash for Windows", "{APPDATA}\\clash_win\\logs" },
                    Rules = WithWindowsRules(ClientRules.Clash)
                },
                new VpnProfile
                {
                    Id = "shadowsocks", Name = "Shadowsocks",
                    ExeNames = new[] { "shadowsocks.exe" },
                    ProductKeywords = new[] { "shadowsocks" },
                    LogDirs = new[] { "{EXEDIR}", "{EXEDIR}\\logs", "{APPDATA}\\Shadowsocks" },
                    Rules = WithWindowsRules(ClientRules.Shadowsocks)
                },
                new VpnProfile
                {
                    Id = "v2ray", Name = "V2Ray / v2rayN",
                    ExeNames = new[] { "v2ray.exe", "v2rayn.exe", "xray.exe" },
                    ProductKeywords = new[] { "v2ray", "xray" },
                    LogDirs = new[] { "{EXEDIR}", "{EXEDIR}\\logs", "{EXEDIR}\\guiLogs" },
                    Rules = WithWindowsRules(ClientRules.V2Ray)
                }
            };
        }

        static List<Rule> WithWindowsRules(IEnumerable<Rule> rules)
        {
            var combined = new List<Rule>(rules);
            combined.AddRange(WinVpnRules);
            return combined;
        }

        // 按 exe 文件名 + 文件元数据识别 VPN 类型
        public static VpnProfile Detect(string exePath)
        {
            string fn = Path.GetFileName(exePath).ToLowerInvariant();
            string meta = fn;
            try
            {
                var fvi = FileVersionInfo.GetVersionInfo(exePath);
                meta = (fn + " " + (fvi.ProductName ?? "") + " " + (fvi.CompanyName ?? "") + " "
                    + (fvi.FileDescription ?? "") + " " + (fvi.OriginalFilename ?? "")).ToLowerInvariant();
            }
            catch { }
            foreach (var p in All)
            {
                foreach (var n in p.ExeNames)
                    if (fn == n) return p.AtDirectory(Path.GetDirectoryName(exePath));
                foreach (var k in p.ProductKeywords)
                    if (meta.Contains(k)) return p.AtDirectory(Path.GetDirectoryName(exePath));
            }
            return null;
        }

        // 未识别软件的通用兜底：扫描程序目录与 AppData 同名目录，只用通用规则
        public static VpnProfile MakeGeneric(string exePath)
        {
            string baseName = Path.GetFileNameWithoutExtension(exePath);
            return new VpnProfile
            {
                Id = "generic",
                Name = "通用模式（" + baseName + "）",
                ExeDir = Path.GetDirectoryName(exePath),
                LogDirs = new[] { "{EXEDIR}", "{EXEDIR}\\logs", "{EXEDIR}\\log", "{APPDATA}\\" + baseName, "{LOCALAPPDATA}\\" + baseName },
                Rules = WithWindowsRules(GenericRules)
            };
        }

        public static List<string> ExpandDirs(VpnProfile p)
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                { "{USER}", Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) },
                { "{PF}", Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) },
                { "{PF86}", Environment.GetEnvironmentVariable("ProgramFiles(x86)") ?? "" },
                { "{APPDATA}", Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData) },
                { "{LOCALAPPDATA}", Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) },
                { "{EXEDIR}", p.ExeDir ?? "" }
            };
            var dirs = new List<string>();
            foreach (var d in p.LogDirs)
            {
                string x = d;
                foreach (var kv in map) x = x.Replace(kv.Key, kv.Value);
                // 占位符未展开（如无 EXEDIR）或展开后非法的路径跳过
                if (string.IsNullOrEmpty(x) || x.IndexOf('{') >= 0 || x.StartsWith("\\")) continue;
                dirs.Add(x);
            }
            return dirs;
        }
    }
}

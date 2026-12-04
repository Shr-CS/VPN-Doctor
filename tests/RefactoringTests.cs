using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace OpenVPNDoctor
{
    static partial class SelfTest
    {
        static void CheckRuleIsolation()
        {
            var originalFix = Engine.Rules.Find(r => r.Id == "TLS_HANDSHAKE_FAILED").Fixes[0];
            var first = Engine.Analyze(SampleLog.Text);
            var second = Engine.Analyze(SampleLog.Text);
            Assert(Engine.Rules.Find(r => r.Id == "TLS_HANDSHAKE_FAILED").Fixes[0] == originalFix,
                "UDP 定向建议不修改共享规则");
            Assert(first.Issues.Find(i => i.Rule.Id == "TLS_HANDSHAKE_FAILED").Rule.Fixes.Length ==
                second.Issues.Find(i => i.Rule.Id == "TLS_HANDSHAKE_FAILED").Rule.Fixes.Length, "反复诊断不累积定向建议");

            var firstExe = Profiles.Detect(@"C:\first\wireguard.exe");
            var secondExe = Profiles.Detect(@"C:\second\wireguard.exe");
            Assert(firstExe.ExeDir == @"C:\first" && secondExe.ExeDir == @"C:\second", "选择多个同类客户端时安装目录相互独立");
            Assert(Profiles.All.Find(p => p.Id == "wireguard").ExeDir == null, "客户端识别不修改全局资料库");
            Assert(Profiles.All.Count == 5, "保留全部五类客户端");
            foreach (var profile in Profiles.All)
            {
                foreach (var common in CommonRules.Windows)
                    Assert(profile.Rules.FindAll(r => r.Id == common.Id).Count == 1,
                        profile.Id + " 的 Windows 规则只追加一次：" + common.Id);
                foreach (var rule in profile.Rules)
                    if (rule.Patterns != null)
                        foreach (var pattern in rule.Patterns) new Regex(pattern);
            }
            Assert(true, "全部规则的正则表达式可以编译");

            string line = "AUTH_FAILED " + new string('x', 300);
            var evidence = Engine.Analyze(line).Issues.Find(i => i.Rule.Id == "AUTH_FAILED").Line;
            Assert(evidence == line.Substring(0, 220) + " …", "日志只分行一次后仍保留原来的证据截断规则");
        }

        static void CheckReport()
        {
            var res = new Result { Meta = new Meta { Server = "<host>&\"" } };
            res.Issues.Add(new Issue
            {
                Line = "<script>alert(1)</script>",
                Rule = new Rule { Severity = "high", Title = "<title>", Why = "<&>",
                    Causes = new[] { "<cause>" }, Fixes = new[] { "<fix>" }, Config = "<config>" }
            });
            var html = HtmlReport.Render(res, null, false);
            Assert(html.Contains("&lt;script&gt;") && !html.Contains("<script>"), "报告转义日志原文");
            Assert(html.Contains("&lt;host&gt;&amp;&quot;") && html.Contains("&lt;config&gt;"), "报告转义服务器与配置内容");
            Assert(HtmlReport.Head().Contains(".summary") && HtmlReport.Head().Contains("</style>"), "报告样式已嵌入 exe，不依赖外部文件");
            Assert(HtmlReport.Render(res, null, true).Contains("正在进行本机与网络探测"), "后台检查时显示进行中状态");
            var checks = new List<CheckResult> { new CheckResult { Name = "probe", Status = "ok", Detail = "<detail>", Advice = "<advice>" } };
            html = HtmlReport.Render(res, checks, false);
            Assert(html.Contains("&lt;detail&gt;") && html.Contains("&lt;advice&gt;"), "主动检测报告也转义输入");
        }

        static void CheckLogFiles()
        {
            string root = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "work", "selftest-" + Guid.NewGuid().ToString("N"));
            string logs = Path.Combine(root, "logs");
            Directory.CreateDirectory(logs);
            string older = Path.Combine(logs, "office.log"), newer = Path.Combine(logs, "recent.txt");
            File.WriteAllText(older, "first\r\nsecond\n第三行", Encoding.UTF8);
            File.WriteAllText(newer, "recent", Encoding.UTF8);
            File.WriteAllText(Path.Combine(logs, "ignore.ovpn"), "config");
            File.SetLastWriteTime(older, new DateTime(2026, 1, 1));
            File.SetLastWriteTime(newer, new DateTime(2026, 1, 2));
            var profile = new VpnProfile { Id = "test", Name = "test", ExeDir = root,
                LogDirs = new[] { "{EXEDIR}\\logs", "{EXEDIR}\\logs", "{EXEDIR}\\missing" } };
            var sources = LogFiles.Scan(new[] { profile, profile });
            Assert(sources.Count == 2, "重叠目录和重复客户端只列出一次日志，并跳过缺失目录");
            Assert(sources[0].Path == newer && sources[1].Path == older, "统一按日志修改时间降序排列");
            using (var locked = new FileStream(older, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete))
                Assert(LogFiles.ReadShared(older) == "first\r\nsecond\n第三行", "共享读取保留换行与 UTF-8 中文");

            string configDir = Path.Combine(root, "configs");
            Directory.CreateDirectory(configDir);
            string exact = Path.Combine(configDir, "office.ovpn"), recent = Path.Combine(configDir, "recent.ovpn"), found;
            File.WriteAllText(exact, "exact"); File.WriteAllText(recent, "fallback");
            File.SetLastWriteTime(exact, new DateTime(2026, 1, 1));
            File.SetLastWriteTime(recent, new DateTime(2026, 1, 2));
            Assert(LogFiles.FindConfig("office", new[] { configDir }, out found) == "exact" && found == exact, "同名配置优先于更新的配置");
            Assert(LogFiles.FindConfig("unknown", new[] { configDir }, out found) == "fallback" && found == recent, "没有同名配置时回退到最新配置");
            Assert(LogFiles.FindConfig("missing", new[] { Path.Combine(root, "missing") }, out found) == null && found == null, "缺失配置目录正常返回空结果");
        }
    }
}

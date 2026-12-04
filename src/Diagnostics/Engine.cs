using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace OpenVPNDoctor
{
    static class Engine
    {
        const RegexOptions IC = RegexOptions.IgnoreCase;
        const RegexOptions ICM = RegexOptions.IgnoreCase | RegexOptions.Multiline;

        public static List<Rule> Rules { get { return OpenVpnRules.All; } }

        static int SevRank(string s)
        {
            if (s == "high") return 0;
            if (s == "medium") return 1;
            if (s == "low") return 2;
            return 3;
        }

        public static Meta GetMeta(string text) { return MetadataParser.Parse(text); }

        static string MatchLine(string[] lines, string[] patterns)
        {
            foreach (var line in lines)
            {
                foreach (var p in patterns)
                {
                    if (Regex.IsMatch(line, p, IC))
                    {
                        var t = line.Trim();
                        return t.Length > 220 ? t.Substring(0, 220) + " …" : t;
                    }
                }
            }
            return "";
        }

        public static Result Analyze(string text) { return Analyze(text, Rules); }

        public static Result Analyze(string text, IList<Rule> rules)
        {
            var meta = GetMeta(text);
            var res = new Result { Meta = meta };
            var lines = Regex.Split(text, "\r?\n");

            foreach (var r in rules)
            {
                bool hit = false;
                if (r.Patterns != null)
                {
                    foreach (var p in r.Patterns)
                    {
                        if (Regex.IsMatch(text, p, ICM)) { hit = true; break; }
                    }
                }
                if (!hit && r.Custom != null && r.Custom(text, meta)) hit = true;
                if (hit)
                    res.Issues.Add(new Issue { Rule = r, Line = r.Patterns != null ? MatchLine(lines, r.Patterns) : "" });
            }

            // 针对 UDP + TLS 握手失败的定向建议
            foreach (var it in res.Issues)
            {
                if (it.Rule.Id == "TLS_HANDSHAKE_FAILED" && meta.Proto == "UDP")
                {
                    var r2 = it.Rule.Clone();
                    string target = meta.Server.Length > 0 ? meta.Server + (meta.Port.Length > 0 ? ":" + meta.Port : "") : "目标服务器";
                    var fixes = new List<string> { "【针对您的日志】您正在使用 UDP 协议连接 " + target + "。UDP 是最容易被干扰/丢包的方式，强烈建议先把 proto 改为 tcp-client、端口改为 443 再试。" };
                    fixes.AddRange(r2.Fixes);
                    r2.Fixes = fixes.ToArray();
                    it.Rule = r2;
                }
            }

            res.Issues.Sort((a, b) => SevRank(a.Rule.Severity).CompareTo(SevRank(b.Rule.Severity)));
            return res;
        }
    }
}

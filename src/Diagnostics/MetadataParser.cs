using System;
using System.Text.RegularExpressions;

namespace OpenVPNDoctor
{
    static class MetadataParser
    {
        const RegexOptions IC = RegexOptions.IgnoreCase;
        const RegexOptions ICM = RegexOptions.IgnoreCase | RegexOptions.Multiline;
        public static Meta Parse(string text)
        {
            var meta = new Meta();
            const string endpoint = @"\[AF_INET6?\]\[?([\d.a-fA-F:]+)\]?:(\d+)";
            var m = Regex.Match(text, @"(?:UDP|TCP)(?:v[46])? link remote:[ \t]*" + endpoint, IC);
            if (!m.Success) m = Regex.Match(text, @"remote address:[ \t]*" + endpoint, IC);
            if (m.Success) { meta.Server = m.Groups[1].Value; meta.Port = m.Groups[2].Value; }

            if (Regex.IsMatch(text, @"UDP(?:v[46])? link remote", IC)) meta.Proto = "UDP";
            else if (Regex.IsMatch(text, @"TCP(?:v[46])? link remote|Attempting to establish TCP connection", IC)) meta.Proto = "TCP";
            else
            {
                var proto = Regex.Match(text, @"^[ \t]*proto[ \t]+(udp[46]?|tcp[46]?(?:-client|-server)?)(?=[ \t\r\n]|$)", ICM);
                if (proto.Success) meta.Proto = proto.Groups[1].Value.StartsWith("udp", StringComparison.OrdinalIgnoreCase) ? "UDP" : "TCP";
            }

            meta.Restarts = Regex.Matches(text, "process restarting").Count;

            meta.IsConfig = Regex.IsMatch(text, @"^[ \t]*client[ \t]*(?:[#;][^\r\n]*)?\r?$", ICM)
                || (Regex.IsMatch(text, @"^[ \t]*remote[ \t]+\S+[ \t]+\d+", ICM)
                    && Regex.IsMatch(text, @"^[ \t]*(ca|cert|key)[ \t]+\S+", ICM));
            if (meta.IsConfig && meta.Server.Length == 0)
            {
                // 参数间只接受横向空白，不能把下一行 ca/cert/key 当作协议。
                var cm = Regex.Match(text, @"^[ \t]*remote[ \t]+(\S+)[ \t]+(\d+)(?:[ \t]+(udp[46]?|tcp[46]?(?:-client|-server)?))?(?=[ \t\r\n]|$)", ICM);
                if (cm.Success)
                {
                    meta.Server = cm.Groups[1].Value;
                    meta.Port = cm.Groups[2].Value;
                    // remote 的显式协议覆盖全局 proto；统一为主动检测使用的 TCP/UDP。
                    if (cm.Groups[3].Success)
                        meta.Proto = cm.Groups[3].Value.StartsWith("udp", StringComparison.OrdinalIgnoreCase) ? "UDP" : "TCP";
                }
            }
            return meta;
        }

    }
}

using System.Collections.Generic;
using System.IO;
using System.Text;

namespace OpenVPNDoctor
{
    static class HtmlReport
    {
        static string Esc(string s)
        {
            return s.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;");
        }

        static string Li(string[] arr)
        {
            var sb = new StringBuilder("<ul>");
            foreach (var s in arr) sb.Append("<li>").Append(Esc(s)).Append("</li>");
            return sb.Append("</ul>").ToString();
        }

        static readonly string Styles = LoadStyles();

        static string LoadStyles()
        {
            using (var stream = typeof(HtmlReport).Assembly.GetManifestResourceStream("OpenVPNDoctor.report.css"))
            using (var reader = new StreamReader(stream, Encoding.UTF8))
                return reader.ReadToEnd();
        }

        public static string Head()
        {
            return "<!DOCTYPE html><html lang='zh-CN'><head><meta http-equiv='X-UA-Compatible' content='IE=edge'><meta charset='utf-8'><style>"
                + Styles + "</style></head><body>";
        }

        public static string Hint()
        {
            return Head() + "<div class=\"hint\"><h2>等待诊断</h2><p>粘贴或导入日志后，点击「开始诊断」或按 <kbd>Ctrl + Enter</kbd>。</p></div></body></html>";
        }

        public static string Render(Result res, List<CheckResult> checks, bool checking)
        {
            var sb = new StringBuilder(Head());
            var meta = res.Meta;
            var issues = res.Issues;
            int nh = 0, nm = 0, nl = 0;
            foreach (var it in issues)
            {
                if (it.Rule.Severity == "high") nh++;
                else if (it.Rule.Severity == "medium") nm++;
                else nl++;
            }

            sb.Append("<div class='summary'><h2>").Append(issues.Count == 0 ? "未发现已知故障" : "发现 " + issues.Count + " 类问题")
              .Append("</h2><div class='counts'>严重 ").Append(nh).Append(" &nbsp; / &nbsp; 警告 ").Append(nm)
              .Append(" &nbsp; / &nbsp; 提示 ").Append(nl).Append("</div>");
            var bits = new List<string>();
            if (meta.Proto.Length > 0) bits.Add("协议：" + meta.Proto);
            if (meta.Server.Length > 0) bits.Add("服务器：" + meta.Server + (meta.Port.Length > 0 ? ":" + meta.Port : ""));
            if (meta.Restarts > 0) bits.Add("自动重启重试：" + meta.Restarts + " 次（持续性故障，非偶发抖动）");
            if (meta.IsConfig) bits.Add("检测到配置内容，已做交叉检查");
            if (bits.Count > 0) sb.Append("<div class='meta'>").Append(Esc(string.Join("　·　", bits.ToArray()))).Append("</div>");
            sb.Append("</div>");

            // 主动检测结果卡片
            if (checking)
            {
                sb.Append("<div class=\"card\"><div class=\"head\">主动检测</div>")
                  .Append("<div class=\"body\"><span>正在进行本机与网络探测（网卡 / 进程 / 系统时间 / DNS / 端口连通性）…</span></div></div>");
            }
            else if (checks != null && checks.Count > 0)
            {
                sb.Append("<div class=\"card\"><div class=\"head\">主动检测结果</div>")
                  .Append("<div class=\"body\"><table>");
                foreach (var c in checks)
                {
                    string label = c.Status == "ok" ? "正常" : c.Status == "warn" ? "注意" : c.Status == "fail" ? "异常" : "信息";
                    sb.Append("<tr><td><span class='badge ").Append(Esc(c.Status)).Append("'>").Append(label)
                      .Append("</span>").Append(Esc(c.Name)).Append("</td><td>").Append(Esc(c.Detail));
                    if (!string.IsNullOrEmpty(c.Advice))
                        sb.Append("<br><span class='advice'>建议：").Append(Esc(c.Advice)).Append("</span>");
                    sb.Append("</td></tr>");
                }
                sb.Append("</table></div></div>");
            }

            if (issues.Count == 0)
            {
                sb.Append("<div class=\"card sev-info\"><div class=\"head\"><span class=\"badge\">说明</span>未匹配到已知故障模式</div>")
                  .Append("<div class=\"body\">日志中没有命中规则库中的故障特征。建议把 OpenVPN 配置中的 verb 调为 4 复现一次以获取更详细日志，再粘贴分析。</div></div>");
            }

            var sevLabel = new Dictionary<string, string> { { "high", "严重" }, { "medium", "警告" }, { "low", "提示" }, { "info", "说明" } };
            foreach (var it in issues)
            {
                var r = it.Rule;
                sb.Append("<div class=\"card sev-").Append(r.Severity).Append("\">");
                sb.Append("<div class=\"head\"><span class=\"badge\">").Append(sevLabel[r.Severity]).Append("</span>").Append(Esc(r.Title)).Append("</div>");
                sb.Append("<div class=\"body\">");
                if (it.Line.Length > 0) sb.Append("<div class=\"logline\">命中日志：").Append(Esc(it.Line)).Append("</div>");
                sb.Append("<h4>问题说明</h4><div>").Append(Esc(r.Why)).Append("</div>");
                if (r.Causes != null && r.Causes.Length > 0) sb.Append("<h4>可能原因</h4>").Append(Li(r.Causes));
                if (r.Fixes != null && r.Fixes.Length > 0) sb.Append("<h4>解决方案</h4>").Append(Li(r.Fixes));
                if (!string.IsNullOrEmpty(r.Config)) sb.Append("<h4>配置示例</h4><pre>").Append(Esc(r.Config)).Append("</pre>");
                sb.Append("</div></div>");
            }

            // 通用排查清单
            sb.Append("<div class=\"card sev-info\"><div class=\"head\"><span class=\"badge\">说明</span>通用排查清单</div><div class=\"body\">")
              .Append(Li(new[]
              {
                  "始终以管理员身份运行 OpenVPN",
                  "连接优先尝试 TCP 443 端口，被封锁的概率最低",
                  "确保系统日期时间正确，否则证书校验会误报",
                  "把 OpenVPN 客户端升级到最新版",
                  "排查时把配置里的 verb 调到 4，获取更详细日志"
              }))
              .Append("</div></div>");

            return sb.Append("</body></html>").ToString();
        }
    }
}

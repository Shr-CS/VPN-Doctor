using System;
using System.Collections.Generic;
using System.IO;
using System.Windows.Forms;

namespace OpenVPNDoctor
{
    partial class MainForm : Form
    {
        TextBox logInput;
        WebBrowser report;
        Button btnAnalyze, btnImport, btnSample, btnClear, btnRescan, btnSelectVpn;
        ComboBox comboLogs;
        ToolStripStatusLabel statusLabel;
        int analysisVersion;
        List<LogSource> logSources = new List<LogSource>();
        VpnProfile currentProfile = Profiles.OpenVpn;


        void SetLogText(string text)
        {
            logInput.Text = text.Replace("\r\n", "\n").Replace('\r', '\n').Replace("\n", Environment.NewLine);
            logInput.Select(0, 0);
        }

        void DoAnalyze()
        {
            int version = ++analysisVersion;
            var text = logInput.Text;
            if (string.IsNullOrWhiteSpace(text))
            {
                btnAnalyze.Enabled = true;
                report.DocumentText = HtmlReport.Head() + "<div class=\"hint\">请先粘贴日志内容，或点击「导入文件…」或「载入示例」。</div></body></html>";
                return;
            }
            var res = Engine.Analyze(text, currentProfile.Rules);
            // 先展示日志诊断结果，再后台执行主动检测，避免界面卡死
            report.DocumentText = HtmlReport.Render(res, null, true);
            btnAnalyze.Enabled = false;
            var meta = res.Meta;
            var th = new System.Threading.Thread(delegate()
            {
                var checks = ActiveChecks.Run(meta);
                try
                {
                    Invoke(new Action(delegate()
                    {
                        if (version != analysisVersion) return;
                        report.DocumentText = HtmlReport.Render(res, checks, false);
                        btnAnalyze.Enabled = true;
                    }));
                }
                catch { }
            });
            th.IsBackground = true;
            th.Start();
        }

        void ImportFile()
        {
            using (var dlg = new OpenFileDialog())
            {
                dlg.Title = "选择 OpenVPN 日志或配置文件";
                dlg.Filter = "日志/配置文件|*.log;*.txt;*.ovpn;*.conf|所有文件|*.*";
                if (dlg.ShowDialog() == DialogResult.OK)
                {
                    try
                    {
                        using (var sr = new StreamReader(dlg.FileName, Encoding.UTF8, true))
                            SetLogText(sr.ReadToEnd());
                        statusLabel.Text = "已导入 " + dlg.FileName;
                        DoAnalyze();
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show("读取文件失败：" + ex.Message, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                }
            }
        }

        // ======================= 自动扫描本机日志 =======================
        void ShowSources(List<LogSource> sources)
        {
            logSources = sources;
            comboLogs.Items.Clear();
            comboLogs.Enabled = sources.Count > 0;
            foreach (var source in sources) comboLogs.Items.Add(source);
            if (sources.Count == 0) comboLogs.Items.Add("未找到本机日志");
            comboLogs.SelectedIndex = 0;
        }

        void AutoScan(bool manual)
        {
            var list = LogFiles.Scan(Profiles.All);
            ShowSources(list);
            if (logSources.Count > 0)
            {
                statusLabel.Text = "已自动加载最新日志（共找到 " + logSources.Count + " 个日志文件）";
            }
            else
            {
                statusLabel.Text = "未找到本机 VPN 日志，可点「选择VPN程序…」指定客户端位置，或手动粘贴日志";
                if (manual)
                    report.DocumentText = HtmlReport.Head() + "<div class=\"hint\">未找到本机 VPN 日志。已扫描 OpenVPN / WireGuard / Clash / Shadowsocks / V2Ray 的常见日志位置。<br>如果日志不在默认位置，点「选择VPN程序…」指定客户端 exe 后自动定位；或手动粘贴日志后点击「开始诊断」。</div></body></html>";
            }
        }

        // 用户手动选择 VPN 客户端 exe → 识别类型 → 按其资料库扫描日志
        void SelectVpnExe()
        {
            using (var ofd = new OpenFileDialog { Filter = "VPN 客户端程序 (*.exe)|*.exe", Title = "选择 VPN 客户端程序" })
            {
                if (ofd.ShowDialog() != DialogResult.OK) return;
                var prof = Profiles.Detect(ofd.FileName);
                if (prof == null)
                {
                    prof = Profiles.MakeGeneric(ofd.FileName);
                    statusLabel.Text = "未识别的 VPN 程序，已按通用模式扫描其安装目录与 AppData";
                }
                else
                {
                    statusLabel.Text = "已识别：" + prof.Name;
                }
                currentProfile = prof;
                var found = LogFiles.Scan(new[] { prof });
                ShowSources(found);
                if (logSources.Count > 0)
                {
                    statusLabel.Text += "，已加载最新日志";
                }
                else
                {
                    statusLabel.Text += "，但未找到日志——请先运行一次该 VPN 产生日志，或手动粘贴日志后点「开始诊断」";
                }
            }
        }

        void LoadSource(LogSource src)
        {
            try
            {
                if (src.Profile != null) currentProfile = src.Profile;
                string log = LogFiles.ReadShared(src.Path);
                string text = log;
                string cfg = null;
                // 仅 OpenVPN 做 .ovpn 配置交叉检查
                if (src.Profile != null && src.Profile.Id == "openvpn")
                {
                    string cfgPath;
                    cfg = LogFiles.FindConfig(Path.GetFileNameWithoutExtension(src.Path), out cfgPath);
                    if (cfg != null)
                        text += "\n\n# ===== 关联配置 " + cfgPath + " =====\n" + cfg;
                }
                SetLogText(text);
                statusLabel.Text = "已加载: " + src.Path + "（" + src.Modified.ToString("yyyy-MM-dd HH:mm") + "）"
                    + "　特征库: " + currentProfile.Name
                    + (cfg != null ? "　+ 已关联配置交叉检查" : "");
                DoAnalyze();
            }
            catch (Exception ex)
            {
                statusLabel.Text = "读取日志失败：" + ex.Message;
            }
        }

    }
}

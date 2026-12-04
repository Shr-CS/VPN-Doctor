using System.Drawing;
using System.Windows.Forms;

namespace OpenVPNDoctor
{
    partial class MainForm
    {
        public MainForm()
        {
            Text = "VPN Doctor · 连接诊断助手";
            ClientSize = new Size(1180, 750);
            MinimumSize = new Size(900, 600);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Microsoft YaHei UI", 9f);
            BackColor = Canvas;

            var root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1 };
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 72));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            Controls.Add(root);

            var header = new FlowLayoutPanel { Dock = DockStyle.Fill, BackColor = Ink, Margin = Padding.Empty,
                Padding = new Padding(20, 16, 16, 10), WrapContents = false };
            header.Controls.Add(new Label { Text = "VPN Doctor", AutoSize = true, ForeColor = Color.White,
                Font = new Font("Segoe UI", 19f, FontStyle.Bold), Margin = new Padding(0, 0, 16, 0) });
            header.Controls.Add(new Label { Text = "连接诊断助手", AutoSize = true, ForeColor = Color.FromArgb(187, 221, 226),
                Font = new Font(Font.FontFamily, 11f), Margin = new Padding(0, 10, 0, 0) });
            root.Controls.Add(header, 0, 0);

            var workspace = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1,
                Padding = new Padding(12), Margin = Padding.Empty };
            workspace.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 40));
            workspace.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 60));
            workspace.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.Controls.Add(workspace, 0, 1);

            var input = new TableLayoutPanel { Dock = DockStyle.Fill, BackColor = Color.White, ColumnCount = 1, RowCount = 7,
                Margin = new Padding(0, 0, 6, 0), Padding = new Padding(14) };
            input.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            for (int i = 0; i < 7; i++)
                input.RowStyles.Add(i == 5 ? new RowStyle(SizeType.Percent, 100) : new RowStyle(SizeType.AutoSize));
            workspace.Controls.Add(input, 0, 0);

            input.Controls.Add(SectionTitle("日志来源"), 0, 0);
            comboLogs = new ComboBox { Dock = DockStyle.Fill, AccessibleName = "日志来源", DropDownStyle = ComboBoxStyle.DropDownList };
            input.Controls.Add(comboLogs, 0, 1);
            btnRescan = MakeButton("重新扫描", false);
            btnSelectVpn = MakeButton("选择 VPN 程序…", false);
            input.Controls.Add(ActionRow(btnRescan, btnSelectVpn), 0, 2);
            input.Controls.Add(SectionTitle("日志内容"), 0, 3);
            btnImport = MakeButton("导入文件…", false);
            btnSample = MakeButton("载入示例", false);
            btnClear = MakeButton("清空", false);
            input.Controls.Add(ActionRow(btnImport, btnSample, btnClear), 0, 4);
            logInput = new TextBox { Dock = DockStyle.Fill, Multiline = true, ScrollBars = ScrollBars.Vertical,
                AccessibleName = "日志内容", AcceptsReturn = true, Font = new Font("Consolas", 10f),
                BackColor = Ink, ForeColor = Color.FromArgb(224, 239, 241), BorderStyle = BorderStyle.FixedSingle,
                Margin = new Padding(3, 4, 3, 10) };
            input.Controls.Add(logInput, 0, 5);
            btnAnalyze = MakeButton("开始诊断", true);
            btnAnalyze.Dock = DockStyle.Fill;
            input.Controls.Add(btnAnalyze, 0, 6);

            var results = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2,
                Margin = new Padding(6, 0, 0, 0) };
            results.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            results.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            results.Controls.Add(SectionTitle("诊断报告"), 0, 0);
            report = new WebBrowser { Dock = DockStyle.Fill, AccessibleName = "诊断报告",
                Margin = Padding.Empty, ScriptErrorsSuppressed = true, IsWebBrowserContextMenuEnabled = false, AllowWebBrowserDrop = false };
            results.Controls.Add(report, 0, 1);
            workspace.Controls.Add(results, 1, 0);

            var status = new StatusStrip { Dock = DockStyle.Fill, BackColor = Color.White, ForeColor = Ink };
            statusLabel = new ToolStripStatusLabel("就绪") { Spring = true, TextAlign = ContentAlignment.MiddleLeft };
            status.Items.Add(statusLabel);
            root.Controls.Add(status, 0, 2);

            // 事件
            btnAnalyze.Click += (s, e) => DoAnalyze();
            btnSample.Click += (s, e) => { currentProfile = Profiles.OpenVpn; SetLogText(SampleLog.Text); statusLabel.Text = "示例日志"; DoAnalyze(); };
            btnClear.Click += (s, e) => { analysisVersion++; btnAnalyze.Enabled = true; logInput.Clear(); statusLabel.Text = "就绪"; report.DocumentText = HtmlReport.Hint(); };
            btnImport.Click += (s, e) => ImportFile();
            btnRescan.Click += (s, e) => AutoScan(true);
            btnSelectVpn.Click += (s, e) => SelectVpnExe();
            comboLogs.SelectedIndexChanged += (s, e) =>
            {
                var src = comboLogs.SelectedItem as LogSource;
                if (src != null) LoadSource(src);
            };
            logInput.KeyDown += (s, e) => { if (e.Control && e.KeyCode == Keys.Enter) { DoAnalyze(); e.SuppressKeyPress = true; } };

            Shown += (s, e) => { report.DocumentText = HtmlReport.Hint(); AutoScan(false); };
        }

        static readonly Color Ink = Color.FromArgb(23, 52, 71);
        static readonly Color Canvas = Color.FromArgb(237, 242, 245);
        static readonly Color Accent = Color.FromArgb(19, 99, 111);

        Label SectionTitle(string title)
        {
            return new Label { Text = title, AutoSize = true, ForeColor = Ink, Font = new Font(Font.FontFamily, 12f, FontStyle.Bold),
                Margin = new Padding(2, 5, 2, 8) };
        }

        FlowLayoutPanel ActionRow(params Button[] buttons)
        {
            var row = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, Margin = Padding.Empty, WrapContents = true };
            row.Controls.AddRange(buttons);
            return row;
        }

        Button MakeButton(string text, bool primary)
        {
            var b = new Button { Text = text, AutoSize = true, MinimumSize = new Size(0, 33), Padding = new Padding(8, 3, 8, 3),
                FlatStyle = FlatStyle.Flat, BackColor = primary ? Accent : Color.White, ForeColor = primary ? Color.White : Ink,
                Margin = new Padding(3, 3, 4, 5), UseVisualStyleBackColor = false };
            b.FlatAppearance.BorderColor = primary ? Accent : Color.FromArgb(166, 188, 199);
            b.FlatAppearance.MouseOverBackColor = primary ? Color.FromArgb(15, 80, 90) : Canvas;
            return b;
        }

    }
}

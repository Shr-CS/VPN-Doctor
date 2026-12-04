using System;
using System.Diagnostics;
using System.Windows.Forms;
using Microsoft.Win32;

namespace OpenVPNDoctor
{
    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "--selftest")
                return SelfTest.Run(false);
            if (args.Length > 0 && args[0] == "--selftest-network")
                return SelfTest.Run(true);

            // 让 WebBrowser 控件以 IE11 模式渲染（仅影响本程序）
            try
            {
                Registry.SetValue(
                    @"HKEY_CURRENT_USER\Software\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BROWSER_EMULATION",
                    Process.GetCurrentProcess().ProcessName + ".exe", 11001, RegistryValueKind.DWord);
            }
            catch { }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
            return 0;
        }
    }
}

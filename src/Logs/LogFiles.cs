using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace OpenVPNDoctor
{
    static class LogFiles
    {
        public static List<LogSource> Scan(IEnumerable<VpnProfile> profiles)
        {
            var sources = new List<LogSource>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var profile in profiles) ScanInto(profile, sources, seen);
            sources.Sort((a, b) => b.Modified.CompareTo(a.Modified));
            return sources;
        }

        // 按资料库的日志目录扫描（log 目录同时收 *.log 与 *.txt）
        static void ScanInto(VpnProfile p, List<LogSource> into, HashSet<string> seen)
        {
            foreach (var d in Profiles.ExpandDirs(p))
            {
                try
                {
                    if (!Directory.Exists(d)) continue;
                    bool isLogDir = d.IndexOf("log", StringComparison.OrdinalIgnoreCase) >= 0;
                    var patterns = isLogDir ? new[] { "*.log", "*.txt" } : new[] { "*.log" };
                    foreach (var pat in patterns)
                    {
                        foreach (var f in Directory.GetFiles(d, pat))
                        {
                            var fi = new FileInfo(f);
                            if (seen.Add(fi.FullName))
                                into.Add(new LogSource { Path = fi.FullName, Modified = fi.LastWriteTime, Profile = p });
                        }
                    }
                }
                catch { }
            }
        }

        public static string ReadShared(string path)
        {
            // OpenVPN 运行时日志可能被占用，需以共享方式打开
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var sr = new StreamReader(fs, Encoding.UTF8, true))
                return sr.ReadToEnd();
        }

        // 优先匹配同名配置（日志名与配置名一致），否则取最新修改的配置
        public static string FindConfig(string baseName, out string foundPath)
        {
            string up = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pfx86 = Environment.GetEnvironmentVariable("ProgramFiles(x86)");
            var dirs = new List<string>
            {
                Path.Combine(up, "OpenVPN", "config"),
                Path.Combine(pf, "OpenVPN", "config"),
                Path.Combine(pf, "OpenVPN", "config-auto")
            };
            if (!string.IsNullOrEmpty(pfx86)) dirs.Add(Path.Combine(pfx86, "OpenVPN", "config"));
            return FindConfig(baseName, dirs, out foundPath);
        }

        internal static string FindConfig(string baseName, IEnumerable<string> dirs, out string foundPath)
        {
            foundPath = null;
            var all = new List<string>();
            foreach (var d in dirs)
            {
                try
                {
                    if (!Directory.Exists(d)) continue;
                    all.AddRange(Directory.GetFiles(d, "*.ovpn", SearchOption.AllDirectories));
                }
                catch { }
            }
            if (all.Count == 0) return null;
            string match = null;
            foreach (var f in all)
            {
                if (string.Equals(Path.GetFileNameWithoutExtension(f), baseName, StringComparison.OrdinalIgnoreCase)) { match = f; break; }
            }
            if (match == null)
            {
                all.Sort((a, b) => File.GetLastWriteTime(b).CompareTo(File.GetLastWriteTime(a)));
                match = all[0];
            }
            foundPath = match;
            try { return ReadShared(match); } catch { return null; }
        }
    }
}

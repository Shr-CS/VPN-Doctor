using System;
using System.Collections.Generic;

namespace OpenVPNDoctor
{
    class Meta
    {
        public string Server = "";
        public string Port = "";
        public string Proto = "";
        public int Restarts = 0;
        public bool IsConfig = false;
    }

    class Rule
    {
        public string Id, Severity, Title, Why, Config;
        public string[] Causes, Fixes, Patterns;
        public Func<string, Meta, bool> Custom;

        public Rule Clone()
        {
            return new Rule
            {
                Id = Id, Severity = Severity, Title = Title, Why = Why, Config = Config,
                Causes = Causes != null ? (string[])Causes.Clone() : null,
                Fixes = Fixes != null ? (string[])Fixes.Clone() : null,
                Patterns = Patterns, Custom = Custom
            };
        }
    }

    class Issue
    {
        public Rule Rule;
        public string Line;
    }

    class Result
    {
        public Meta Meta;
        public List<Issue> Issues = new List<Issue>();
    }

    class VpnProfile
    {
        public string Id;
        public string Name;
        public string[] ExeNames = new string[0];        // 可识别的 exe 文件名
        public string[] ProductKeywords = new string[0]; // exe 元数据关键词
        public string[] LogDirs = new string[0];         // 支持 {USER} {PF} {PF86} {APPDATA} {LOCALAPPDATA} {EXEDIR}
        public string ExeDir;                            // 用户选择 exe 后填充
        public List<Rule> Rules = new List<Rule>();

        public VpnProfile AtDirectory(string directory)
        {
            return new VpnProfile
            {
                Id = Id, Name = Name, ExeNames = ExeNames, ProductKeywords = ProductKeywords,
                LogDirs = LogDirs, Rules = Rules, ExeDir = directory
            };
        }
    }

    class CheckResult
    {
        public string Name;
        public string Status;  // ok / warn / fail / info
        public string Detail;
        public string Advice;
    }

    class LogSource
    {
        public string Path;
        public DateTime Modified;
        public VpnProfile Profile;
        public override string ToString()
        {
            string tag = Profile != null ? "[" + Profile.Name + "] " : "";
            return tag + System.IO.Path.GetFileName(Path) + "  (" + Modified.ToString("MM-dd HH:mm") + ")";
        }
    }

}

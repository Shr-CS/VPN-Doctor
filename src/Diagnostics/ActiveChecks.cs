using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace OpenVPNDoctor
{
    static class ActiveChecks
    {
        public static List<CheckResult> Run(Meta meta)
        {
            var list = new List<CheckResult>();
            CheckLocalNetwork(list);
            CheckVirtualAdapters(list);
            CheckClientProcesses(list);
            CheckSystemTime(list);
            CheckServerDns(list, meta);
            CheckServerPort(list, meta);
            return list;
        }

        static void CheckLocalNetwork(List<CheckResult> list)
        {
            // 1. 本地网络可用性
            bool netOk = false;
            try { netOk = NetworkInterface.GetIsNetworkAvailable(); } catch { }
            list.Add(new CheckResult
            {
                Name = "本地网络连接",
                Status = netOk ? "ok" : "fail",
                Detail = netOk ? "本机网络接口正常" : "本机当前无可用网络连接",
                Advice = netOk ? "" : "检查 WiFi/网线连接，确认能正常上网后再连 VPN"
            });
        }

        static void CheckVirtualAdapters(List<CheckResult> list)
        {
            // 2. TAP/Wintun 虚拟网卡
            try
            {
                var taps = new List<NetworkInterface>();
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    string d = (ni.Description ?? "") + " " + (ni.Name ?? "");
                    if (d.IndexOf("TAP", StringComparison.OrdinalIgnoreCase) >= 0
                        || d.IndexOf("Wintun", StringComparison.OrdinalIgnoreCase) >= 0
                        || d.IndexOf("OpenVPN", StringComparison.OrdinalIgnoreCase) >= 0)
                        taps.Add(ni);
                }
                if (taps.Count == 0)
                {
                    list.Add(new CheckResult { Name = "TAP/Wintun 虚拟网卡", Status = "fail", Detail = "未找到 TAP-Windows 或 Wintun 虚拟网卡", Advice = "安装/重装 OpenVPN 时勾选 TAP 驱动；或在设备管理器中确认适配器存在且已启用" });
                }
                else
                {
                    bool anyUp = false;
                    foreach (var t in taps) if (t.OperationalStatus == OperationalStatus.Up) anyUp = true;
                    list.Add(new CheckResult
                    {
                        Name = "TAP/Wintun 虚拟网卡",
                        Status = anyUp ? "ok" : "warn",
                        Detail = "找到 " + taps.Count + " 个虚拟网卡" + (anyUp ? "，状态正常" : "，但均未启用（VPN 未连接时属正常）"),
                        Advice = anyUp ? "" : "若连接时报 TAP 错误：设备管理器中启用适配器，或以管理员身份运行 OpenVPN 安装目录 bin\\addtap.bat"
                    });
                }
            }
            catch (Exception ex)
            {
                list.Add(new CheckResult { Name = "TAP/Wintun 虚拟网卡", Status = "info", Detail = "检测失败：" + ex.Message, Advice = "" });
            }
        }

        static void CheckClientProcesses(List<CheckResult> list)
        {
            // 3. OpenVPN 客户端进程
            try
            {
                int n = 0;
                foreach (var name in new[] { "openvpn", "openvpn-gui", "openvpnconnect", "openvpn-connect" })
                    n += Process.GetProcessesByName(name).Length;
                list.Add(new CheckResult
                {
                    Name = "OpenVPN 客户端进程",
                    Status = n > 0 ? "info" : "warn",
                    Detail = n > 0 ? ("检测到 " + n + " 个 OpenVPN 相关进程正在运行") : "未检测到运行中的 OpenVPN 客户端",
                    Advice = n > 0 ? "" : "先启动 OpenVPN 客户端并尝试连接一次，再点「重新扫描」加载最新日志"
                });
            }
            catch { }
        }

        static void CheckSystemTime(List<CheckResult> list)
        {
            // 4. 系统时间校准（证书校验依赖正确时间）
            try
            {
                var req = (HttpWebRequest)WebRequest.Create("http://www.baidu.com");
                req.Method = "HEAD";
                req.Timeout = 5000;
                using (var resp = (HttpWebResponse)req.GetResponse())
                {
                    var dt = DateTime.Parse(resp.Headers["Date"]).ToUniversalTime();
                    var diff = Math.Abs((DateTime.UtcNow - dt).TotalSeconds);
                    list.Add(new CheckResult
                    {
                        Name = "系统时间校准",
                        Status = diff <= 120 ? "ok" : "fail",
                        Detail = diff <= 120 ? "系统时间准确（偏差 " + (int)diff + " 秒）" : "系统时间偏差约 " + (int)(diff / 60) + " 分钟，会导致证书校验失败",
                        Advice = diff <= 120 ? "" : "右键任务栏时钟 → 调整日期/时间 → 开启“自动设置时间”"
                    });
                }
            }
            catch
            {
                list.Add(new CheckResult { Name = "系统时间校准", Status = "info", Detail = "无法访问校时服务器，跳过（离线环境请自行确认系统时间正确）", Advice = "" });
            }
        }

        static void CheckServerDns(List<CheckResult> list, Meta meta)
        {
            // 5. 服务器域名解析（仅当服务器是域名时）
            if (!string.IsNullOrEmpty(meta.Server) && !Regex.IsMatch(meta.Server, @"^[\d.]+$|^[0-9a-fA-F:]+$"))
            {
                try
                {
                    var addrs = Dns.GetHostAddresses(meta.Server);
                    list.Add(new CheckResult
                    {
                        Name = "服务器域名解析",
                        Status = addrs.Length > 0 ? "ok" : "fail",
                        Detail = addrs.Length > 0 ? (meta.Server + " → " + addrs[0]) : "解析结果为空",
                        Advice = addrs.Length > 0 ? "" : "更换 DNS 为 223.5.5.5 / 119.29.29.29，或在配置中改用 IP 直连"
                    });
                }
                catch (Exception ex)
                {
                    list.Add(new CheckResult { Name = "服务器域名解析", Status = "fail", Detail = meta.Server + " 解析失败：" + ex.Message, Advice = "更换 DNS 为 223.5.5.5 / 119.29.29.29，或在配置中改用 IP 直连" });
                }
            }
        }

        static void CheckServerPort(List<CheckResult> list, Meta meta)
        {
            // 6. 服务器 TCP 端口连通性
            int port;
            if (!string.IsNullOrEmpty(meta.Server) && int.TryParse(meta.Port, out port))
            {
                bool udpNote = meta.Proto == "UDP";
                try
                {
                    var sw = Stopwatch.StartNew();
                    using (var tc = new TcpClient())
                    {
                        var ar = tc.BeginConnect(meta.Server, port, null, null);
                        bool ok = ar.AsyncWaitHandle.WaitOne(4000);
                        sw.Stop();
                        if (ok && tc.Client != null && tc.Client.Connected)
                        {
                            list.Add(new CheckResult { Name = "服务器端口连通性", Status = "ok", Detail = meta.Server + ":" + port + " TCP 可连通（" + sw.ElapsedMilliseconds + " ms）", Advice = "" });
                        }
                        else
                        {
                            list.Add(new CheckResult
                            {
                                Name = "服务器端口连通性",
                                Status = udpNote ? "warn" : "fail",
                                Detail = meta.Server + ":" + port + " TCP 连接超时/被拒" + (udpNote ? "（日志显示走 UDP，此端口无 TCP 服务属正常现象，不代表 UDP 一定不通）" : ""),
                                Advice = udpNote ? "UDP 无法从外部直接探测；若 UDP 持续握手失败，大概率被干扰，建议改 TCP 443" : "确认服务器在线、端口正确；或改试 TCP 443 端口"
                            });
                        }
                    }
                }
                catch (Exception ex)
                {
                    list.Add(new CheckResult { Name = "服务器端口连通性", Status = "warn", Detail = "测试 " + meta.Server + ":" + port + " 时出错：" + ex.Message, Advice = "" });
                }
            }
        }

    }
}

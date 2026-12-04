using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace OpenVPNDoctor
{
    static class OpenVpnRules
    {
        const RegexOptions ICM = RegexOptions.IgnoreCase | RegexOptions.Multiline;
        public static readonly List<Rule> All = new List<Rule>
        {
            new Rule
            {
                Id = "TLS_HANDSHAKE_FAILED", Severity = "high",
                Title = "TLS 握手失败：60 秒内未完成密钥协商",
                Patterns = new[] { @"TLS key negotiation failed to occur within", @"TLS handshake failed", @"SIGUSR1\[soft,tls-error\]" },
                Why = "客户端在 60 秒内没能与服务器完成 TLS 握手，连接被重置并自动重启重试。本质是握手报文没有正常往返——服务器根本没收到，或它的回应没能到达你。",
                Causes = new[]
                {
                    "UDP 端口被封锁或严重丢包：运营商/防火墙对境外 UDP VPN 端口的干扰非常常见，这是本类日志最高频的原因",
                    "服务器宕机，或 IP/端口已经失效",
                    "协议不匹配：服务器只监听 TCP，而客户端配置成 UDP（或相反）",
                    "tls-auth / tls-crypt 密钥不匹配，或 key-direction 方向错误（HMAC 校验失败的包会被服务器静默丢弃，表现和完全连不上一样）",
                    "本地防火墙、杀毒软件或企业网关拦截了出站报文",
                    "MTU 问题导致握手大报文被分片丢弃（较少见）"
                },
                Fixes = new[]
                {
                    "确认服务器状态：联系服务商确认服务器 IP/端口是否仍在服务",
                    "改用 TCP 模式：把配置里的 proto udp 改为 proto tcp-client，端口改为 443（TCP 443 伪装成 HTTPS 流量，最难被阻断）",
                    "核对密钥文件：ca.crt、client.crt、client.key、ta.key 必须与服务器端配套；tls-auth 的 key-direction 服务器端为 0、客户端为 1",
                    "临时关闭 Windows 防火墙和第三方杀毒软件测一次，确认是否本地拦截",
                    "换网络测试（如手机热点），排除宽带运营商的干扰"
                },
                Config = "proto tcp-client\nremote 服务器地址 443"
            },
            new Rule
            {
                Id = "CERT_VERIFY_MISSING", Severity = "medium",
                Title = "未启用服务器证书验证（存在中间人攻击风险）",
                Patterns = new[] { @"No server certificate verification method has been enabled" },
                Custom = (t, m) => m.IsConfig && !Regex.IsMatch(t,
                    @"^[ \t]*(?:remote-cert-tls[ \t]+server|verify-x509-name[ \t]+\S+)(?=[ \t\r\n]|$)", ICM),
                Why = "客户端配置中没有 remote-cert-tls 或 verify-x509-name 选项，客户端不会验证服务器的身份。任何持有同一 CA 签发证书的人都可能冒充服务器，进行中间人（MITM）攻击，窃取你的 VPN 流量。",
                Causes = new[] { "服务商导出的 .ovpn 配置文件没有包含 remote-cert-tls 选项" },
                Fixes = new[]
                {
                    "用记事本打开 .ovpn 配置文件，在末尾添加一行：remote-cert-tls server，保存后重新导入连接，警告应消失",
                    "若服务商提供了服务器证书的 CN 名称，可进一步加 verify-x509-name \"服务器CN名\" name 做更严格校验",
                    "注意：如果添加后出现 VERIFY ERROR，说明之前连接的可能不是真正的服务器，请立即核对服务器地址和证书"
                },
                Config = "remote-cert-tls server"
            },
            new Rule
            {
                Id = "AUTH_FAILED", Severity = "high",
                Title = "认证失败（AUTH_FAILED）",
                Patterns = new[] { "AUTH_FAILED", @"auth-failure" },
                Why = "服务器拒绝了客户端的用户名/密码认证。",
                Causes = new[]
                {
                    "用户名或密码错误（注意大小写和多余空格）",
                    "账号已过期、欠费或被封禁",
                    "账号同时在线设备数超限"
                },
                Fixes = new[]
                {
                    "重新核对用户名和密码",
                    "登录服务商后台确认账号状态、续费或重置密码",
                    "退出其他设备上的连接后再试"
                }
            },
            new Rule
            {
                Id = "RESOLVE_FAIL", Severity = "high",
                Title = "无法解析服务器域名（DNS 解析失败）",
                Patterns = new[] { @"RESOLVE: Cannot resolve host address", @"Cannot resolve host" },
                Why = "客户端无法把服务器域名解析成 IP 地址，连接无法发起。",
                Causes = new[] { "域名拼写错误", "本机 DNS 服务器故障或被污染", "域名已过期" },
                Fixes = new[]
                {
                    "核对配置中 remote 一行的域名拼写",
                    "把系统 DNS 换成 223.5.5.5（阿里）或 119.29.29.29（腾讯）后重试",
                    "如果知道服务器 IP，直接把 remote 改为 IP 地址绕过 DNS"
                }
            },
            new Rule
            {
                Id = "CONN_TIMEOUT", Severity = "high",
                Title = "连接超时或被重置",
                Patterns = new[] { "Connection timed out", "Server poll timeout", "Connection reset", "WSAETIMEDOUT", "WSAECONNRESET", @"read UDP.*Unknown error" },
                Why = "TCP 连接建立阶段超时，或已建立的连接被远端/中间设备重置。日志中若出现 Connection reset，常见于防火墙主动发送 RST 包阻断连接。",
                Causes = new[]
                {
                    "服务器端口不可达（宕机、防火墙、端口变更）",
                    "运营商或国家级防火墙识别并阻断了 OpenVPN 特征流量",
                    "本地网络出口限制（公司/校园网）"
                },
                Fixes = new[]
                {
                    "确认服务器在线并核对端口",
                    "换用 443 端口（TCP）降低被识别的概率",
                    "公司/校园网环境尝试改走手机热点验证",
                    "长期方案：考虑带混淆的协议（如 WireGuard + 混淆、Shadowsocks、V2Ray），原生 OpenVPN 特征明显容易被封"
                }
            },
            new Rule
            {
                Id = "CERT_EXPIRED", Severity = "high",
                Title = "证书已过期或尚未生效",
                Patterns = new[] { "certificate has expired", "certificate is not yet valid", "CRL has expired" },
                Why = "TLS 校验发现证书超出有效期，或本机系统时间错误导致误判。",
                Causes = new[] { "服务器或客户端证书已过有效期", "本机系统时间/时区设置错误" },
                Fixes = new[]
                {
                    "先校对 Windows 系统日期、时间和时区（右键任务栏时钟 → 调整日期/时间 → 自动设置）",
                    "时间正确仍报错：需要服务器端重新签发证书，联系服务商更新"
                }
            },
            new Rule
            {
                Id = "VERIFY_ERROR", Severity = "high",
                Title = "证书链校验失败（VERIFY ERROR）",
                Patterns = new[] { "VERIFY ERROR", "unable to get local issuer certificate", "certificate signature failure", @"self.signed certificate in certificate chain" },
                Why = "客户端无法信任服务器出示的证书。",
                Causes = new[]
                {
                    "ca.crt 与服务器实际使用的 CA 不一致（常见于证书轮换后未更新客户端配置）",
                    "证书链不完整",
                    "遭遇中间人攻击（证书被替换）"
                },
                Fixes = new[]
                {
                    "重新从服务商处获取配套的 ca.crt，完整替换旧文件",
                    "确认没有连错服务器地址",
                    "核对服务器证书指纹（若服务商提供）"
                }
            },
            new Rule
            {
                Id = "TAP_ADAPTER", Severity = "high",
                Title = "TAP 虚拟网卡故障",
                Patterns = new[] { "There are no TAP-Windows adapters", "All TAP-Windows adapters on this system are currently in use", "CreateFile failed on TAP", @"Cannot open TUN/TAP", "ERROR: Windows TAP", "open tun device failed" },
                Why = "OpenVPN 找不到可用的 TAP-Windows 虚拟网卡，无法建立隧道。",
                Causes = new[]
                {
                    "TAP 驱动未安装或被卸载",
                    "TAP 适配器被禁用，或已被其他 VPN 进程占用",
                    "驱动损坏"
                },
                Fixes = new[]
                {
                    "设备管理器 → 网络适配器 → TAP-Windows Adapter：确认存在且已启用",
                    "以管理员身份运行 OpenVPN 安装目录下 bin\\addtap.bat 新增一个适配器",
                    "退出其他正在运行的 VPN 软件",
                    "重装 OpenVPN（安装时勾选 TAP 驱动组件），安装后重启"
                }
            },
            new Rule
            {
                Id = "ROUTE_ADD_FAIL", Severity = "medium",
                Title = "添加路由失败",
                Patterns = new[] { "ROUTE: route addition failed", "route add command failed", @"add_route.*failed", "ERROR: Windows route add" },
                Why = "OpenVPN 无法向系统路由表写入路由，流量将无法正确分流进隧道。",
                Causes = new[] { "未以管理员身份运行 OpenVPN（最常见）", "路由与本地已有网段冲突", "TAP 接口未就绪" },
                Fixes = new[]
                {
                    "右键 OpenVPN GUI 图标 → 以管理员身份运行",
                    "检查本地网段是否与 VPN 内网冲突（见“局域网网段冲突”条目）"
                }
            },
            new Rule
            {
                Id = "SUBNET_CONFLICT", Severity = "medium",
                Title = "局域网网段冲突",
                Patterns = new[] { "extremely common subnet address", "conflicts with local" },
                Why = "本地局域网网段（家用路由器常见 192.168.0.x / 192.168.1.x）与 VPN 服务端内网网段相同，会导致路由混乱，表现为“连上了但访问不了内网资源”或流量不走 VPN。",
                Causes = new[] { "两端网段相同" },
                Fixes = new[]
                {
                    "修改自家路由器的 LAN 网段为冷门段（如 192.168.123.0/24）",
                    "或让服务商把 VPN 内网网段改成 10.x.x.x 中的冷门段"
                }
            },
            new Rule
            {
                Id = "LZO_COMPRESS", Severity = "medium",
                Title = "压缩设置问题（comp-lzo）",
                Patterns = new[] { "Bad LZO decompression", "comp-lzo", "Compression for receiving enabled" },
                Why = "两端压缩设置不一致会报 Bad LZO decompression 并大量丢包；且压缩功能存在 VORACLE 安全风险，新版 OpenVPN 已默认禁用。",
                Causes = new[] { "一端开启 comp-lzo，另一端未开启或已禁用" },
                Fixes = new[]
                {
                    "推荐：两端都删除 comp-lzo 配置行（更安全也更稳定）",
                    "或确保两端 comp-lzo 设置完全一致"
                }
            },
            new Rule
            {
                Id = "CIPHER_MISMATCH", Severity = "medium",
                Title = "加密算法不匹配 / 使用了过时弱算法",
                Patterns = new[] { "no shared cipher", "cipher negotiation failed", "unsupported cipher", "DEPRECATED OPTION: --cipher" },
                Custom = (t, m) => m.IsConfig && Regex.IsMatch(t, @"^\s*cipher\s+(BF-CBC|DES|RC2)", ICM),
                Why = "OpenVPN 2.4 及以前用 cipher 指令，2.5+ 改用 data-ciphers 协商；版本跨度大或用了已弃用的弱算法（BF-CBC、DES）会导致协商失败或告警。",
                Causes = new[]
                {
                    "客户端与服务器版本差异大，cipher 协商失败",
                    "配置中仍在使用 BF-CBC / DES 等已弃用的弱算法"
                },
                Fixes = new[]
                {
                    "客户端配置中删除旧的 cipher 行，改为：data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
                    "尽量保持客户端与服务器版本一致（推荐都升级到 2.5 以上）"
                },
                Config = "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"
            },
            new Rule
            {
                Id = "PING_RESTART", Severity = "medium",
                Title = "长时间无活动被断开（ping-restart）",
                Patterns = new[] { "Inactivity timeout", @"--ping-restart.*restart", "ping timeout" },
                Why = "keepalive 检测发现链路长时间没有报文往返，触发了自动重连。",
                Causes = new[] { "链路质量差、丢包严重", "运营商 NAT 会话超时时间过短", "服务器负载过高" },
                Fixes = new[]
                {
                    "检查本地网络质量（WiFi 信号、丢包率）",
                    "配置中加 keepalive 10 60，让保活更频繁",
                    "UDP 频繁掉线时改试 TCP 模式"
                }
            },
            new Rule
            {
                Id = "HMAC_FAIL", Severity = "medium",
                Title = "tls-auth/HMAC 校验失败或 TLS 密钥不同步",
                Patterns = new[] { "cannot locate HMAC", @"tls-auth.*failed", @"Authenticate/Decrypt packet error", "TLS keys are out of sync" },
                Why = "tls-auth 的 HMAC 校验失败，或双方 TLS 密钥状态错位。",
                Causes = new[]
                {
                    "ta.key 与服务器端不匹配",
                    "key-direction 方向错误（服务器 0 / 客户端 1）",
                    "遭受注入攻击；或长时间运行后状态异常（重连可恢复）"
                },
                Fixes = new[]
                {
                    "重新获取 ta.key，确认与服务器配套且 key-direction 正确",
                    "条件允许时升级为 tls-crypt（比 tls-auth 更安全）"
                }
            },
            new Rule
            {
                Id = "MTU_ISSUE", Severity = "low",
                Title = "MTU 设置不一致或分片问题",
                Patterns = new[] { @"tun-mtu.*inconsistent", @"link-mtu.*inconsistent", @"WARNING: 'tun-mtu'", @"WARNING: 'link-mtu'", "oversized packet" },
                Why = "两端 MTU 参数不一致，或链路中间节点 MTU 偏小导致大包被丢弃。表现为“能连上但部分网站打不开/大文件传不动”。",
                Causes = new[] { "两端 tun-mtu / link-mtu 配置不一致", "链路 MTU 小于默认 1500（PPPoE、校园网常见）" },
                Fixes = new[]
                {
                    "删除自定义的 tun-mtu / link-mtu，保持两端默认一致",
                    "链路质量差时客户端加 mssfix 1400 试试"
                }
            },
            new Rule
            {
                Id = "FILE_MISSING", Severity = "high",
                Title = "证书/密钥文件找不到",
                Patterns = new[] { @"Cannot open [^\s]*\.(crt|key|pem|ta)", @"Cannot open .*(ca|cert|key|tls-auth)" },
                Why = "配置中引用的证书或密钥文件在指定路径下不存在。",
                Causes = new[]
                {
                    "ca/cert/key/ta 文件的路径写错",
                    "文件缺失（导入配置时没把证书一起拷贝）",
                    "使用了相对路径，但工作目录不对"
                },
                Fixes = new[]
                {
                    "把所有证书文件与 .ovpn 放在同一目录，配置里直接写文件名（如 ca ca.crt）",
                    "或改为绝对路径（注意路径中的反斜杠要写双份或用引号包住）"
                }
            },
            new Rule
            {
                Id = "OPTIONS_ERROR", Severity = "high",
                Title = "配置文件语法错误",
                Patterns = new[] { "Options error", "Unrecognized option or missing", @"Bad --option" },
                Why = "OpenVPN 启动时解析配置失败，日志中一般会指出出错的行号。",
                Causes = new[] { "配置行拼写错误或参数缺失", "从网页复制配置时混入全角字符/多余空格" },
                Fixes = new[]
                {
                    "按日志提示的行号检查 .ovpn 文件",
                    "注意指令大小写、参数个数，以及不要混入全角空格"
                }
            },
            new Rule
            {
                Id = "DEPRECATED_OPTION", Severity = "low",
                Title = "配置包含已过时的选项",
                Patterns = new[] { "DEPRECATED OPTION" },
                Why = "配置中有被官方标记为弃用的指令，当前版本仍兼容，但未来版本可能移除。",
                Causes = new[] { "旧版配置沿用至今" },
                Fixes = new[] { "按日志提示替换为新指令（最常见的是 ns-cert-type server → remote-cert-tls server）" }
            },
            new Rule
            {
                Id = "REPLAY_BACKTRACK", Severity = "low",
                Title = "乱序包过多（Replay-window backtrack）",
                Patterns = new[] { "Replay-window backtrack occurred" },
                Why = "网络质量差导致大量报文乱序到达。偶尔出现可忽略，频繁出现说明链路抖动严重。",
                Causes = new[] { "链路抖动、双链路负载均衡导致乱序" },
                Fixes = new[] { "偶发：无需处理", "频繁出现：换更稳定的网络，或改 TCP 模式" }
            }
        };

    }
}

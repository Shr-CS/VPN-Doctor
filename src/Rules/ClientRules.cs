using System.Collections.Generic;

namespace OpenVPNDoctor
{
    static class ClientRules
    {
        public static readonly List<Rule> WireGuard = new List<Rule>
        {
            CommonRules.Create("high", "WireGuard 握手失败", new[] { @"Handshake for peer.*did not complete", @"handshake.*did not complete" },
                "与对端的握手每 5 秒重试一次均未完成，隧道无法建立。",
                new[] { "Endpoint 地址/端口错误或服务器已下线", "UDP 端口被运营商/防火墙干扰（WireGuard 只有 UDP）", "双方 PublicKey 不匹配", "PreSharedKey 填错" },
                new[] { "核对 Endpoint 和双方公钥", "换网络（手机热点）交叉验证", "让服务方更换 UDP 端口", "网络受限严重时换 OpenVPN TCP 443 等抗干扰方案" }),
            CommonRules.Create("medium", "密钥格式错误", new[] { @"key is not the correct length", @"invalid key", @"Failed to parse.*key" },
                "配置中的密钥不是合法的 44 位 Base64 格式。",
                new[] { "复制时混入空格/换行", "公钥私钥位置填反" },
                new[] { "重新生成密钥对并完整复制", "确认 PrivateKey 填私钥、PublicKey 填对端公钥" }),
            CommonRules.Create("high", "本地端口绑定失败", new[] { @"unable to bind", @"bind.*failed", @"address already in use", @"Failed to create.*socket" },
                "本地 UDP 端口被占用或无法创建套接字。",
                new[] { "残留的 WireGuard 进程占用端口", "其他程序占用了 ListenPort" },
                new[] { "任务管理器结束残留 wireguard 进程", "删除配置中的 ListenPort 行（客户端无需监听）" }),
            CommonRules.Create("medium", "DNS 解析失败", new[] { @"unable to resolve", @"failed to resolve", @"no such host", @"DNS resolution failure" },
                "Endpoint 域名无法解析。",
                new[] { "DNS 服务器故障或被劫持", "域名已失效" },
                new[] { "把 DNS 改为 223.5.5.5 / 119.29.29.29", "Endpoint 直接填 IP" }),
            CommonRules.Create("medium", "权限不足", new[] { @"access is denied", @"requires administrator", @"not privileged", @"Unable to persist configuration" },
                "WireGuard 需要管理员权限创建虚拟网卡。",
                new[] { "未以管理员身份运行", "WireGuard 服务未安装" },
                new[] { "以管理员身份运行 WireGuard", "重新安装 WireGuard 客户端" })
        };

        public static readonly List<Rule> Clash = new List<Rule>
        {
            CommonRules.Create("high", "节点连接被拒绝", new[] { @"connection refused" },
                "代理节点明确拒绝连接，节点本身有问题。",
                new[] { "节点已下线或被墙", "订阅过期节点失效", "端口被封锁" },
                new[] { "更新订阅", "切换其他节点", "到服务商面板确认节点状态" }),
            CommonRules.Create("medium", "节点连接超时", new[] { @"i/o timeout", @"deadline exceeded", @"timeout" },
                "连接节点超时，链路不通或严重拥堵。",
                new[] { "节点线路拥堵/被 QoS 限速", "本地网络质量差", "节点 IP 被封锁" },
                new[] { "切换节点", "切换规则/全局模式重试", "用本工具主动检测验证本地网络" }),
            CommonRules.Create("medium", "证书校验失败", new[] { @"x509", @"certificate", @"tls: " },
                "节点 TLS 证书验证出错。",
                new[] { "系统时间不准", "节点使用自签证书", "遭遇中间人攻击" },
                new[] { "校准系统时间", "确认节点来源可信后，在配置中加 skip-cert-verify: true（有安全风险）" }),
            CommonRules.Create("medium", "本地代理端口被占用", new[] { @"bind: address already in use", @"listen tcp.*bind", @"address already in use" },
                "Clash 本地混合端口（默认 7890）被其他进程占用。",
                new[] { "残留 Clash 进程", "其他代理软件占用同端口" },
                new[] { "结束残留 clash 进程", "设置中更换混合端口（如 7897）" }),
            CommonRules.Create("medium", "DNS 解析异常", new[] { @"dns.*(fail|error)", @"resolve.*fail", @"no such host" },
                "域名解析失败，可能是 DNS 配置或污染问题。",
                new[] { "DNS 被污染", "Clash DNS 配置错误", "节点域名失效" },
                new[] { "启用 Clash 内置 DNS（fake-ip 模式）", "更换节点" })
        };

        public static readonly List<Rule> Shadowsocks = new List<Rule>
        {
            CommonRules.Create("high", "服务器连接超时", new[] { @"timed out", @"timeout" },
                "连接 Shadowsocks 服务器超时。",
                new[] { "服务器宕机或 IP 被封锁", "密码/加密方式错误导致无法解密（表现为超时）", "端口被封锁" },
                new[] { "核对密码与加密方式（如 aes-256-gcm）是否与服务器一致", "更换服务器或端口" }),
            CommonRules.Create("high", "解密/认证失败（密码或加密方式不匹配）", new[] { @"decrypt", @"authentication failed", @"invalid address", @"bad decrypt", @"unsupported cipher" },
                "数据无法正确解密——两端密码或加密方式不一致。",
                new[] { "密码错误", "加密方式两端不一致", "服务端已更换加密算法" },
                new[] { "逐项核对服务器地址、端口、密码、加密方式", "向服务商获取最新配置" }),
            CommonRules.Create("medium", "连接被拒绝", new[] { @"connection refused" },
                "服务器端口无服务监听。",
                new[] { "服务端 shadowsocks 未运行", "端口填错" },
                new[] { "联系服务商确认服务状态" }),
            CommonRules.Create("medium", "配置文件错误", new[] { @"failed to parse", @"invalid config", @"json", @"gui-config" },
                "配置文件解析失败。",
                new[] { "gui-config.json 损坏", "手动编辑配置引入语法错误" },
                new[] { "删除配置目录下 gui-config.json 让程序重建", "重新添加服务器" })
        };

        public static readonly List<Rule> V2Ray = new List<Rule>
        {
            CommonRules.Create("high", "无法连接服务器", new[] { @"failed to dial", @"dial tcp", @"connection refused" },
                "V2Ray 核心无法连到服务器。",
                new[] { "服务器宕机/IP 被封", "端口错误", "传输层配置（ws/grpc 路径等）与服务器不一致" },
                new[] { "核对地址端口", "核对传输协议、路径、Host 等参数与服务商提供的一致", "更换节点" }),
            CommonRules.Create("high", "用户验证失败（UUID 错误）", new[] { @"invalid user", @"user not found", @"unauthorized", @"invalid id" },
                "服务器拒绝了客户端的身份标识。",
                new[] { "UUID 复制错误", "alterId 不一致（VMess 旧协议）", "订阅过期" },
                new[] { "重新从服务商处复制完整配置/订阅", "更新订阅" }),
            CommonRules.Create("medium", "TLS/证书问题", new[] { @"x509", @"tls: ", @"handshake failure" },
                "TLS 层握手失败。",
                new[] { "系统时间不准", "SNI/Host 配置错误", "证书域名不匹配" },
                new[] { "校准系统时间", "核对 SNI（serverName）与证书域名一致" }),
            CommonRules.Create("medium", "配置文件错误", new[] { @"failed to start", @"failed to parse", @"invalid.*json", @"config.*error" },
                "V2Ray 核心启动失败，配置有误。",
                new[] { "config.json 语法错误", "核心版本与配置不兼容" },
                new[] { "用订阅链接重新导入而非手改 config.json", "更新 v2rayN 及核心" })
        };

    }
}

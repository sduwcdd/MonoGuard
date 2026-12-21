using Microsoft.Win32;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Net.Sockets;

namespace MonoGuard;

public static class Audit
{
    public static string DirectoryPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),"ProxyBridge");
    static readonly string[] Apps = ["ChatGPT.exe","codex.exe","Gemini.exe","GeminiAppLauncher.exe",
        "GeminiConnector.exe","GeminiCrashpadHandler.exe","cc-switch.exe","msedge.exe",
        "agy.exe","codex-code-mode-host.exe","codex-command-runner.exe","codex-exec-server.exe","codex-windows-sandbox-service.exe"];

    public static string Rules(JsonElement profile,IEnumerable<string>? candidates=null)
    {
        var concerns=new List<string>();
        var rules = profile.GetProperty("ProxyRules").EnumerateArray().ToArray();
        var proxies = profile.GetProperty("ProxyConfigs").EnumerateArray().Where(p =>
            p.GetProperty("Host").GetString() is "127.0.0.1" or "localhost" &&
            p.GetProperty("Port").ToString() == "7078" && p.GetProperty("Type").GetString() is "SOCKS5" or "HTTP")
            .Select(p => p.GetProperty("Id").GetInt32()).ToHashSet();
        string Check(string app,string proto)
        {
            foreach (var r in rules)
            {
                if (!r.GetProperty("IsEnabled").GetBoolean()) continue;
                var names = r.GetProperty("ProcessName").GetString()!.Split(';',StringSplitOptions.TrimEntries);
                if (!names.Contains(app,StringComparer.OrdinalIgnoreCase) && !names.Any(x => x.IndexOfAny(['*','?']) >= 0)) continue;
                var type = r.GetProperty("Protocol").GetString();
                if (type == (proto == "UDP" ? "TCP" : "UDP")) continue;
                if ((type != proto && type != "BOTH") || !names.Contains(app,StringComparer.OrdinalIgnoreCase) ||
                    new[]{"TargetHosts","TargetPorts","TargetDomains"}.Any(k => r.GetProperty(k).GetString() != "*"))
                    return "需核对范围或顺序";
                var action = r.GetProperty("Action").GetString();
                if (r.GetProperty("LocalhostViaProxy").GetBoolean()) return "含本机，需复核";
                if (proto == "UDP") return action == "BLOCK" ? "阻断" : "未阻断";
                if (action == "BLOCK") return "阻断，需应用主动连本机代理";
                if (action != "PROXY") return "未代理";
                return proxies.Contains(r.GetProperty("ProxyConfigId").GetInt32()) ? "代理 7078" : "代理目标待核对";
            }
            return "缺失";
        }
        string Row(string app)
        {
            var exact = rules.Where(r => r.GetProperty("IsEnabled").GetBoolean())
                .SelectMany(r => r.GetProperty("ProcessName").GetString()!.Split(';',StringSplitOptions.TrimEntries))
                .Where(p => Path.IsPathFullyQualified(p) && !p.Contains('*') && !p.Contains('?') &&
                    string.Equals(Path.GetFileName(p),app,StringComparison.OrdinalIgnoreCase))
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            var tcp = app=="msedge.exe" ? "未要求" : Check(app,"TCP");
            var udp = Check(app,"UDP");
            bool edge=app=="msedge.exe";
            bool ok=(edge || tcp=="代理 7078") && udp=="阻断";
            if (exact.Length==0)
            {
                if(!ok) concerns.Add($"{app}  TCP {tcp}，UDP {udp}");
                return $"{app}    TCP {tcp}    UDP {udp}";
            }
            int paired=exact.Count(p => (edge || Check(p,"TCP")=="代理 7078") && Check(p,"UDP")=="阻断");
            if(paired!=exact.Length) concerns.Add($"{app}  {exact.Length-paired} 条路径未同时满足规则要求");
            if(!ok && (tcp!="缺失" && !edge || udp!="缺失")) concerns.Add($"{app}  名称规则 TCP {tcp}，UDP {udp}");
            int other=candidates?.Count(p=>string.Equals(Path.GetFileName(p),app,StringComparison.OrdinalIgnoreCase)
                && !exact.Contains(p,StringComparer.OrdinalIgnoreCase))??0;
            if(other>0 && !ok) concerns.Add($"{app}  另发现 {other} 条路径没有匹配的规则");
            if(edge) return $"{app}    精确路径 {paired}/{exact.Length} 已配置 UDP 阻断";
            var byName = tcp=="缺失" && udp=="缺失" ? "" : $"，另有名称规则 TCP {tcp} / UDP {udp}";
            return $"{app}    精确路径 {paired}/{exact.Length} 同时配置 TCP 代理和 UDP 阻断，仅限所列路径{byName}";
        }
        string rows=string.Join("\r\n",Apps.Select(Row));
        if(candidates==null) return rows;
        foreach(var name in candidates.Select(Path.GetFileName).Distinct(StringComparer.OrdinalIgnoreCase))
            if(!Apps.Contains(name,StringComparer.OrdinalIgnoreCase)) concerns.Add($"{name}  未纳入自动检查");
        string summary=concerns.Count==0?"已检查的应用规则未发现缺项。无需重复添加。":
            "请核对以下项目\r\n"+string.Join("\r\n",concerns);
        return $"""
{summary}

检查范围
应用对外连接应通过本机 7078 代理，拦截 UDP 数据报。Edge 仅检查 UDP。
按完整路径设置的规则只覆盖所列文件。软件更新后请重新检查。

{rows}

只读检查当前保存的配置，未实测流量。请勿因未验证就重复添加规则。
如有缺项，请先备份，再在 ProxyBridge 检查对应程序、规则顺序和代理端口。
""";
    }

    internal static string Routes(bool explain=false)
    {
        try
        {
            using var s = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(DirectoryPath,"settings.json")));
            var name = s.RootElement.GetProperty("ActiveProfileName").GetString()!;
            if (string.IsNullOrWhiteSpace(name) || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) throw new InvalidDataException();
            var path = Path.Combine(DirectoryPath,"profiles",name+".pbprofile");
            using var profile = JsonDocument.Parse(File.ReadAllBytes(path));
            if (profile.RootElement.GetProperty("Name").GetString() != name) throw new InvalidDataException();
            if(explain)
            {
                var (files,partial)=AppAudit.Discover();
                return (partial?"部分程序路径无法读取。请在 ProxyBridge 核对规则是否匹配当前版本。\r\n":"")+Rules(profile.RootElement,files);
            }
            return "ProxyBridge 当前配置 · 仅核对磁盘规则，未实测\r\n"+Rules(profile.RootElement);
        }
        catch { return "未能读取 ProxyBridge 活动配置，请在原程序核对。"; }
    }

    static string Policy(string product,string name)
    {
        try
        {
            foreach (var root in new[]{Registry.LocalMachine,Registry.CurrentUser})
            {
                using var key = root.OpenSubKey(@"SOFTWARE\Policies\"+product);
                if (key?.GetValue(name) is string v)
                {
                    if (name == "WebRtcIPHandlingUrl")
                    {
                        using var doc = JsonDocument.Parse(v);
                        if (doc.RootElement.EnumerateArray().Any(x => x.GetProperty("url").GetString() == "*" &&
                            x.GetProperty("handling").GetString() == "disable_non_proxied_udp")) return "已设限制";
                    }
                    return v == "disable_non_proxied_udp" ? "已设限制" : "另有配置，需核对";
                }
            }
            return "未发现";
        }
        catch { return "未知"; }
    }

    static string Network()
    {
        try
        {
            var nics = NetworkInterface.GetAllNetworkInterfaces().Where(n =>
                n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .Select(n => n.GetIPProperties()).ToList();
            var ipv6 = nics.Any(n => n.UnicastAddresses.Any(a => a.Address.AddressFamily == AddressFamily.InterNetworkV6 && Probe.Public(a.Address)));
            return $"本机  {nics.Count(n => n.DnsAddresses.Count > 0)} 个接口配置 DNS（域名解析）    公网 IPv6 地址{(ipv6 ? "可见" : "未见")}";
        }
        catch { return "本机 DNS 与 IPv6 状态未知"; }
    }

    public static string Report() => $"""
{AppAudit.Summary()}
{AppAudit.WebView()}
{Routes(true)}

浏览器实时通信（WebRTC）配置 · 只读检查
Chrome    WebRtcIPHandling  {Policy(@"Google\Chrome","WebRtcIPHandling")}
Edge    WebRtcLocalhostIpHandling  {Policy(@"Microsoft\Edge","WebRtcLocalhostIpHandling")}
Edge    WebRtcIPHandlingUrl  {Policy(@"Microsoft\Edge","WebRtcIPHandlingUrl")}
Chrome 缺少限制时，请管理员将 WebRtcIPHandling 设为 disable_non_proxied_udp，重启浏览器。
Edge 请管理员设置 WebRtcLocalhostIpHandling 和所有网址的 WebRtcIPHandlingUrl，限制非代理 UDP。
Edge 还需 ProxyBridge 服务运行，并在活动配置中为 msedge.exe 阻断外部 UDP。
若发现异常或未完成，请确认浏览器可启动、上述限制已配置，再点连接诊断中的“重新检测”。
{Network()}
接口信息不能判定泄漏。请核对代理的远程解析与 IPv6 路由，未做外网泄漏测试。
""";

}

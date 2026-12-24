using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace MonoGuard;

public enum Link { Unknown, Other, Off, Lost, Online }

public record Exit(IPAddress Address, string Country, string Zone, string WindowsZone)
{
    public override string ToString() => $"{Country}  ·  {Zone}  ·  IPv{(Address.AddressFamily == AddressFamily.InterNetwork ? 4 : 6)}";
}

public static class Probe
{
    public static bool Public(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (b.Length == 16)
            return (b[0] & 224) == 32 && ip.ScopeId == 0 &&
                !(b[0] == 32 && b[1] == 1 && (b[2] < 2 || b[2] == 13 && b[3] == 184)) &&
                !(b[0] == 32 && b[1] == 2) && !(b[0] == 63 && (b[1] & 240) == 240);
        return b[0] is > 0 and < 224 and not 10 and not 127 &&
            !(b[0] == 100 && b[1] is >= 64 and <= 127) &&
            !(b[0] == 169 && b[1] == 254 || b[0] == 172 && b[1] is >= 16 and <= 31) &&
            !(b[0] == 192 && (b[1] == 168 || b[1] == 0 && b[2] is 0 or 2 || b[1] == 88 && b[2] == 99)) &&
            !(b[0] == 198 && (b[1] is 18 or 19 || b[1] == 51 && b[2] == 100)) &&
            !(b[0] == 203 && b[1] == 0 && b[2] == 113);
    }

    internal static async Task<(IPAddress Ip,string Country)> Trace(Func<string,Task<string>> fetch)
    {
        var trace = (await fetch("https://chatgpt.com/cdn-cgi/trace")).Split('\n')
            .Select(s => s.Trim().Split('=',2)).Where(a => a.Length == 2).ToDictionary(a => a[0],a => a[1]);
        if (!trace.TryGetValue("ip",out var raw) || !IPAddress.TryParse(raw,out var ip) ||
            !Public(ip) || raw.Contains('%') || (ip.AddressFamily == AddressFamily.InterNetwork && raw != ip.ToString()) ||
            !trace.TryGetValue("loc",out var country) || !Regex.IsMatch(country,@"\A[A-Z]{2}\z"))
            throw new InvalidDataException();
        return (ip,country);
    }

    internal static async Task<IPAddress> ScoreAddress(IPAddress exit,Func<string,Task<string>> fetch)
    {
        if(!Public(exit)) throw new InvalidDataException();
        if(exit.AddressFamily==AddressFamily.InterNetwork) return exit;
        string raw=(await fetch("https://v4.api.ipinfo.io/ip")).Trim();
        if(!IPAddress.TryParse(raw,out var ip) || ip.AddressFamily!=AddressFamily.InterNetwork ||
            !Public(ip) || raw!=ip.ToString()) throw new InvalidDataException();
        return ip;
    }

    internal static async Task<int?> Badge(IPAddress ip, Func<string,Task<string>> fetch)
    {
        if(ip.AddressFamily!=AddressFamily.InterNetwork || !Public(ip)) throw new InvalidDataException();
        string svg=await fetch($"https://iprisk.top/badge/{ip}");
        // Read only the public badge's accessibility label. Never render remote SVG.
        var label=Regex.Match(svg,"^<svg(?=\\s)[^>]*?\\saria-label=\"([0-9.]+): (100|[1-9]?[0-9])/100\"[^>]*>");
        if(label.Success) return label.Groups[1].Value==ip.ToString()?int.Parse(label.Groups[2].Value):null;
        if(!svg.StartsWith("<svg ",StringComparison.Ordinal) ||
           !svg.Contains($"<title>{ip} — 检测中…</title>")) return null;
        // The badge cache can lag behind the public report. Only accept its own title.
        string html=await fetch($"https://iprisk.top/ip/{ip}?lang=zh");
        var title=Regex.Match(html,@"<title>([^<]*)</title>");
        var score=Regex.Match(title.Groups[1].Value,@"\A([0-9.]+) IP查询：质量评分 (100|[1-9]?[0-9])/100 · [^<>]*\| IPRisk\z");
        return score.Success && score.Groups[1].Value==ip.ToString()?int.Parse(score.Groups[2].Value):null;
    }

    public static async Task<Exit> Detect(Func<string,Task<string>> fetch)
    {
        var (ip,country)=await Trace(fetch);
        using var doc = JsonDocument.Parse(await fetch($"https://ipinfo.io/{ip}/json"));
        var info = doc.RootElement;
        string? zone = info.GetProperty("timezone").GetString();
        if (!IPAddress.TryParse(info.GetProperty("ip").GetString(),out var echo) || !ip.Equals(echo) ||
            info.GetProperty("country").GetString() != country || zone is null ||
            !Regex.IsMatch(zone,@"\A[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)+\z") ||
            !TimeZoneInfo.TryConvertIanaIdToWindowsId(zone,out var win)) throw new InvalidDataException();
        return new(ip,country,zone,TimeZoneInfo.FindSystemTimeZoneById(win).Id);
    }
}

public class Guard
{
    public const string Home = "China Standard Time";
    public Link State { get; private set; }
    public bool Auto { get; set; }
    public int Version { get; private set; }
    public Exit? Result { get; private set; }
    public string Notice { get; private set; } = "";
    public long Next { get; private set; }
    long offSince, started;
    Exit? previous;

    public void Invalidate()
    {
        Version++;
        Result = null;
        Next = 0;
        offSince = -1;
    }

    public void Observe(Link state,long now)
    {
        if (State != state) Invalidate();
        State = state;
        if (state == Link.Off && offSince < 0) offSince = now;
    }

    public int Begin(long now)
    {
        started = now;
        return ++Version;
    }

    public bool Finish(int token,Exit? value,long now)
    {
        if (token != Version || State != Link.Online) return false;
        Version++;
        if (now - started > 22000) value = null;
        Result = value;
        Next = now + (value == null ? 30000 : 120000);
        if (value != null)
        {
            if (previous != null && previous != value)
                Notice = $"出口变化  {DateTimeOffset.UtcNow:HH:mm:ss} UTC    {previous} → {value}";
            previous = value;
        }
        return true;
    }

    internal IPAddress? CurrentAddress(long now) =>
        State==Link.Online && now<Next ? Result?.Address : null;

    public bool OffConfirmed(long now) => State==Link.Off && offSince>=0 && now-offSince>=30000;

    string? failedZone;
    int attempts;
    long retryAt;
    internal string RetryHint { get; private set; } = "";

    internal void ResetRetry()
    {
        failedZone=null;
        attempts=0;
        retryAt=0;
        RetryHint="";
    }

    // Invalidating an exit probe must not restart the write budget.
    internal bool CanWrite(string target,string current,long now)
    {
        if(target!=failedZone || target==current) ResetRetry();
        return Auto && target!=current && current!="未知" && now>=retryAt;
    }

    internal void WriteFailed(string target,long now)
    {
        failedZone=target;
        retryAt=++attempts>=3 ? long.MaxValue : now+30000*attempts;
        RetryHint=attempts>=3?"时区未生效，检查权限后刷新":"时区未生效，稍后重试";
    }

    public string? Target(long now) =>
        !Auto ? null :
        OffConfirmed(now) ? Home :
        State == Link.Online && now < Next ? Result?.WindowsZone : null;
}

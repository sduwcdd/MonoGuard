using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace MonoGuard;

internal sealed class ProxyWatch : IDisposable
{
    [DllImport("advapi32.dll")]
    static extern int RegNotifyChangeKeyValue(SafeRegistryHandle key, bool subtree, uint flags,
        SafeWaitHandle signal, bool async);
    readonly AutoResetEvent signal = new(false);
    readonly RegistryKey? key;
    public bool Enabled { get; private set; }

    public ProxyWatch()
    {
        try
        {
            key = Registry.CurrentUser.OpenSubKey(Local.Settings);
            Arm();
        }
        catch { Enabled = false; }
    }
    void Arm() => Enabled = key != null &&
        RegNotifyChangeKeyValue(key.Handle,true,4,signal.SafeWaitHandle,true) == 0;
    public bool Changed()
    {
        if (!Enabled || !signal.WaitOne(0)) return false;
        Arm();
        return true;
    }
    public void Dispose() { key?.Dispose(); signal.Dispose(); }
}

public record Snapshot(Link State, bool Port, string Zone, bool Core, bool Service, bool Bridge, bool NoDst=false)
{
    public string Status => State switch
    {
        Link.Online => "系统代理已匹配",
        Link.Lost => "代理仍启用，端口失联 · 保留时区",
        Link.Other => "其他代理或自动配置 · 暂停跟随",
        Link.Off => "系统代理已关闭",
        _ => "代理状态未知 · 保留时区"
    };
    static string Seen(bool ok) => ok ? "可见" : "未见";
    public string Health => $"127.0.0.1:7078 {(Port ? "可连接" : "不可连接")}    核心 {Seen(Core)}    服务进程 {Seen(Service)}    ProxyBridge 服务进程 {Seen(Bridge)}";
}

public static class Local
{
    internal const string Settings = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    public static Link Classify(int? enabled,string? server,bool automatic,bool port)
    {
        if (automatic) return Link.Other;
        if (enabled == 0) return Link.Off;
        if (enabled != 1 || string.IsNullOrWhiteSpace(server)) return Link.Unknown;
        var addr = server.Trim().ToLowerInvariant();
        if (addr.Contains('='))
        {
            var entries = addr.Split(';').Select(x => x.Split('=',2))
                .Where(x => x.Length == 2 && x[0].Trim() == "https").ToArray();
            if (entries.Length != 1) return Link.Other;
            addr = entries[0][1].Trim();
        }
        if (addr.StartsWith("http://")) addr = addr[7..];
        if (addr != "127.0.0.1:7078" && addr != "localhost:7078") return Link.Other;
        return port ? Link.Online : Link.Lost;
    }

    static bool ProcessSeen(string name)
    {
        var list = Process.GetProcessesByName(name);
        foreach (var p in list) p.Dispose();
        return list.Length > 0;
    }

    public static Snapshot Read()
    {
        bool port = false;
        using var tcp = new TcpClient();
        try { tcp.ConnectAsync(IPAddress.Loopback,7078).WaitAsync(TimeSpan.FromMilliseconds(450)).GetAwaiter().GetResult(); port = true; }
        catch (Exception e) when (e is SocketException or TimeoutException) { }
        Link state = Link.Unknown;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(Settings);
            using var con = key?.OpenSubKey("Connections");
            int? enabled = key?.GetValue("ProxyEnable") as int?;
            var data = con?.GetValue("DefaultConnectionSettings") as byte[];
            bool pac = !string.IsNullOrWhiteSpace(key?.GetValue("AutoConfigURL") as string);
            if (data is { Length: > 8 } && ((data[8] & 2) >> 1) == enabled)
                state = Classify(enabled,key?.GetValue("ProxyServer") as string,pac || (data[8] & 12) != 0,port);
        }
        catch { state = Link.Unknown; }
        string zone;
        bool noDst=false;
        try
        {
            using var tz=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\TimeZoneInformation");
            zone=(tz?.GetValue("TimeZoneKeyName") as string)?.TrimEnd('\0') ?? "未知";
            noDst=tz?.GetValue("DynamicDaylightTimeDisabled") is 1;
        }
        catch { zone = "未知"; }
        return new(state,port,zone,ProcessSeen("monocloud_core"),ProcessSeen("monocloud-service"),ProcessSeen("ProxyBridgeSvc"),noDst);
    }

    // Never pair a pre-switch wall clock with a post-switch offset.
    static (string,bool)? lastZone;
    public static DateTimeOffset Stamp(DateTimeOffset instant,string id,bool noDst=false)
    {
        if(lastZone!=(id,noDst))
        {
            TimeZoneInfo.ClearCachedData();
            lastZone=(id,noDst);
        }
        try
        {
            var zone=TimeZoneInfo.FindSystemTimeZoneById(id);
            return noDst ? instant.ToOffset(zone.BaseUtcOffset) : TimeZoneInfo.ConvertTime(instant,zone);
        }
        catch(Exception ex) when(ex is TimeZoneNotFoundException or InvalidTimeZoneException or System.Security.SecurityException)
        {
            return instant.ToUniversalTime();
        }
    }

    internal static ProcessStartInfo SystemTool(string name,params string[] args)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,name))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
            RedirectStandardInput = true, RedirectStandardError = true
        };
        foreach (var arg in args) psi.ArgumentList.Add(arg);
        return psi;
    }

    // Keep the lookup address out of process listings and curl diagnostics.
    public static ProcessStartInfo Curl(int seconds=7,bool report=false)
    {
        var psi = SystemTool("curl.exe","-q","-fs","--proxy","http://127.0.0.1:7078",
            "--noproxy","","--proto","=https","--max-time",seconds.ToString(System.Globalization.CultureInfo.InvariantCulture),"--max-filesize",report?"524288":"32768",
            "--write-out","\n%{http_code}","--config","-");
        psi.StandardOutputEncoding = System.Text.Encoding.UTF8;
        foreach (var key in psi.Environment.Keys.ToArray())
            if (key.EndsWith("proxy",StringComparison.OrdinalIgnoreCase) || key is "SSLKEYLOGFILE" or "CURL_CA_BUNDLE")
                psi.Environment.Remove(key);
        return psi;
    }

    public static async Task<string> Fetch(string url,CancellationToken token,int seconds=7)
    {
        token.ThrowIfCancellationRequested();
        using var p = Process.Start(Curl(seconds,url.StartsWith("https://iprisk.top/ip/",StringComparison.Ordinal)))!;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(seconds*1000+2500);
        try
        {
            await p.StandardInput.WriteLineAsync($"url = \"{url}\"");
            p.StandardInput.Close();
            var body = await p.StandardOutput.ReadToEndAsync(timeout.Token);
            await p.WaitForExitAsync(timeout.Token);
            if (p.ExitCode != 0 || !body.EndsWith("\n200",StringComparison.Ordinal)) throw new IOException();
            return body[..^4];
        }
        finally { if (!p.HasExited) p.Kill(); }
    }

    internal static void LogFault(string folder,Link link,string reason)
    {
        try
        {
            Directory.CreateDirectory(folder);
            string path=Path.Combine(folder,"follow.log");
            var log=new FileInfo(path);
            if(log.Exists && log.Length>=65536) log.MoveTo(path+".1",true);
            File.AppendAllText(path,$"{DateTimeOffset.UtcNow:O} {link} {reason}\n");
        }
        catch { } // Diagnostic storage must never disable monitoring.
    }

    internal static string? Apply(string id)
    {
        using var p = Process.Start(SystemTool("tzutil.exe","/s",id))!;
        if (!p.WaitForExit(5000))
        {
            if (!p.HasExited) p.Kill();
            return "时区命令超时";
        }
        TimeZoneInfo.ClearCachedData();
        if(p.ExitCode!=0) return "时区命令失败，退出码 "+p.ExitCode;
        return Read().Zone==id ? null : "时区读回不一致";
    }
}

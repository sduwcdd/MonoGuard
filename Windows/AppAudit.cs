using Microsoft.Win32;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace MonoGuard;

internal static class AppAudit
{
    public static string Summary()
    {
        string profiles="状态未知";
        try
        {
            dynamic firewall = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!;
            string State(int id) => firewall.FirewallEnabled[id] ? "开" : "关";
            profiles=$"域 {State(1)} / 专用 {State(2)} / 公用 {State(4)}";
            Marshal.ReleaseComObject(firewall);
        }
        catch { }
        return $"Windows 防火墙  {profiles}\r\n应用接管、二次分流和最终出口均未证实。";
    }

    public static string WebView()
    {
        var lines=new List<string>();
        foreach(var name in new[]{"cc-switch.exe","com.ccswitch.desktop"})
        {
            string result="未发现";
            try
            {
                foreach(var root in new[]{Registry.LocalMachine,Registry.CurrentUser})
                {
                    using var k=root.OpenSubKey(@"Software\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments");
                    if(k?.GetValue(name) is not string v) continue;
                    var args=v.Split(' ',StringSplitOptions.RemoveEmptyEntries);
                    bool proxy=args.Any(a=>a is "--proxy-server=127.0.0.1:7078" or "--proxy-server=http://127.0.0.1:7078" or "--proxy-server=socks5://127.0.0.1:7078");
                    result=$"7078 参数{(proxy?"存在":"待核对")}  禁用 QUIC 参数{(args.Contains("--disable-quic")?"存在":"未见")}";
                    break;
                }
            }
            catch { result="读取失败"; }
            lines.Add($"WebView2  {name}    {result}，未验证生效");
        }
        return string.Join("\r\n",lines);
    }

    internal static bool Dedicated(string name)=>name.ToLowerInvariant() is
        "chatgptlauncher.exe" or "codex-windows-sandbox.exe" or "gpt.exe" or "chatgpt.exe" or "codex.exe" or "codex-code-mode-host.exe" or "codex-command-runner.exe"
        or "codex-exec-server.exe" or "codex-windows-sandbox-service.exe" or "gemini.exe"
        or "geminiapplauncher.exe" or "geminiconnector.exe" or "geminicrashpadhandler.exe"
        or "cc-switch.exe" or "agy.exe" or "monoguard-gemini-node.exe" or "monoguard-codex-node.exe";

    public static (SortedSet<string>,bool) Discover()
    {
        var files=new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        bool partial=false;
        void Add(string? path)
        {
            if(path==null || path.Length<4 || path[1]!=':' || path[2]!='\\') return;
            try
            {
                if(new DriveInfo(path[..3]).DriveType!=DriveType.Fixed || !File.Exists(path)) return;
                var name=Path.GetFileName(path).ToLowerInvariant();
                if(Dedicated(name)) files.Add(path);
            }
            catch { partial=true; }
        }
        void Scan(string? dir)
        {
            if(string.IsNullOrEmpty(dir) || dir.Length<4 || dir[1]!=':' || dir[2]!='\\') return;
            try
            {
                if(new DriveInfo(dir[..3]).DriveType!=DriveType.Fixed || !Directory.Exists(dir)) return;
                foreach(var p in Directory.EnumerateFiles(dir,"*.exe",new EnumerationOptions {
                    RecurseSubdirectories=true,MaxRecursionDepth=3,AttributesToSkip=FileAttributes.ReparsePoint,
                    IgnoreInaccessible=true }).Take(300)) Add(p);
            }
            catch { partial=true; }
        }
        Scan(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),@"Google\Gemini"));
        Scan(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),@"orca\agent-runtimes\codex"));
        try
        {
            using var pkgs=Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages");
            foreach(var name in pkgs?.GetSubKeyNames() ?? [])
            {
                if(!name.StartsWith("OpenAI.",StringComparison.OrdinalIgnoreCase)) continue;
                using var key=pkgs!.OpenSubKey(name);
                Scan(key?.GetValue("PackageRootFolder") as string);
            }
            foreach(var root in new[]{Registry.LocalMachine,Registry.CurrentUser})
            {
                using var list=root.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall");
                foreach(var name in list?.GetSubKeyNames() ?? [])
                {
                    using var key=list!.OpenSubKey(name);
                    if(key?.GetValue("DisplayName") is "CC Switch" or "ChatGPT" or "Gemini" or "Codex")
                        Scan(key.GetValue("InstallLocation") as string);
                }
            }
            foreach(var dir in (Environment.GetEnvironmentVariable("PATH")??"").Split(';'))
                foreach(var f in new[]{"agy.exe","codex.exe","cc-switch.exe"})
                    Add(Path.Combine(dir.Trim('"'),f));
            foreach(var name in new[]{"ChatGPT","Codex","codex-code-mode-host","cc-switch","Gemini","agy"})
                foreach(var p in Process.GetProcessesByName(name))
                    using(p) { try { Add(p.MainModule?.FileName); } catch { partial=true; } }
        }
        catch { partial=true; }
        return (files,partial);
    }
}

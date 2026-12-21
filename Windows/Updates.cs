using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace MonoGuard;

internal record Release(Version Version, string Url, long Size, string Digest)
{
    internal const string Latest="https://api.github.com/repos/sduwcdd/MonoGuard/releases/latest";
    internal static readonly Version Current=Version.Parse(typeof(Release).Assembly.GetName().Version!.ToString(3));
#if BUNDLED_RUNTIME
    internal const string Edition="Windows-x64";
#else
    internal const string Edition="Windows-x64-Lite";
#endif
    internal static Release Parse(string json)
    {
        using var doc=JsonDocument.Parse(json);
        var root=doc.RootElement;
        var tag=root.GetProperty("tag_name").GetString()!;
        if(root.GetProperty("draft").GetBoolean() || root.GetProperty("prerelease").GetBoolean() ||
           !Regex.IsMatch(tag,@"\Av[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}\z")) throw new InvalidDataException();
        var version=Version.Parse(tag[1..]);
        string name=$"MonoGuard-{version}-{Edition}.zip";
        string url=$"https://github.com/sduwcdd/MonoGuard/releases/download/{tag}/{name}";
        var asset=root.GetProperty("assets").EnumerateArray().Single(a=>a.GetProperty("name").GetString()==name);
        long size=asset.GetProperty("size").GetInt64();
        var hash=asset.GetProperty("digest").GetString()!;
        if(asset.GetProperty("browser_download_url").GetString()!=url || size is <1 or >160_000_000 ||
           !Regex.IsMatch(hash,@"\Asha256:[0-9a-f]{64}\z")) throw new InvalidDataException();
        return new(version,url,size,hash[7..]);
    }

    internal static async Task<Release> Check(CancellationToken token) => Parse(await Local.Fetch(Latest,token));

    internal async Task Download(string path,CancellationToken token)
    {
        using var client=new HttpClient(new HttpClientHandler {
            Proxy=new WebProxy("http://127.0.0.1:7078"),UseCookies=false,AllowAutoRedirect=false
        }) {Timeout=TimeSpan.FromSeconds(120)};
        client.DefaultRequestHeaders.UserAgent.ParseAdd("MonoGuard/"+Current);
        using var initial=await client.GetAsync(Url,HttpCompletionOption.ResponseHeadersRead,token);
        var next=initial.Headers.Location;
        if(next!=null && (next.Scheme!="https" || next.Host!="release-assets.githubusercontent.com" || !next.IsDefaultPort))
            throw new InvalidDataException();
        using var redirected=next==null?null:await client.GetAsync(next,HttpCompletionOption.ResponseHeadersRead,token);
        var response=redirected??initial;
        if(response.StatusCode!=HttpStatusCode.OK || response.Content.Headers.ContentLength!=Size) throw new IOException();
        await using var file=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None,81920,true);
        await response.Content.CopyToAsync(file,token);
    }

    internal void Install(string zip,string current)
    {
        using var file=File.OpenRead(zip);
        Verify(file);
        file.Position=0;
        using var archive=new ZipArchive(file,ZipArchiveMode.Read);
        var entry=archive.Entries.Single(e=>e.FullName=="MonoGuard.exe");
        if(entry.Length is <1 or >200_000_000 || File.GetAttributes(current).HasFlag(FileAttributes.ReparsePoint))
            throw new InvalidDataException();
        string stage=Path.Combine(Path.GetDirectoryName(zip)!,"MonoGuard.exe");
        using(var input=entry.Open())
        using(var output=File.Open(stage,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            input.CopyTo(output);
        var info=FileVersionInfo.GetVersionInfo(stage);
        if(info.ProductName!="MonoGuard" || info.FileVersion!=Version+".0") throw new InvalidDataException();
        string backup=current+"."+Current+"."+Guid.NewGuid().ToString("N")[..8]+".bak";
        File.Move(current,backup);
        try { File.Move(stage,current); }
        catch { File.Move(backup,current);throw; }
    }

    internal void Verify(Stream file)
    {
        if(file.Length!=Size || !Convert.ToHexString(SHA256.HashData(file)).Equals(Digest,StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException();
    }
}

internal sealed partial class Dashboard
{
    static bool installed;
    static async Task Update(Form owner,ActionButton button,CancellationToken cancel)
    {
        if(installed) { MessageBox.Show(owner,"已更新，请完整退出后从原位置重新打开。","检查更新");return; }
        button.Enabled=false;
        button.Text="正在检查…";
        DirectoryInfo? stage=null;
        try
        {
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(cancel);
            timeout.CancelAfter(TimeSpan.FromMinutes(3));
            var result=await Release.Check(timeout.Token);
            if(cancel.IsCancellationRequested) return;
            if(result.Version<=Release.Current) { MessageBox.Show(owner,$"已是最新版本 {Release.Current}。","检查更新");return; }
            if(MessageBox.Show(owner,$"发现 MonoGuard {result.Version}。下载并校验后会保留旧版备份，替换当前程序。退出并重新打开后生效。继续？",
                "检查更新",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes) return;
            string current=Environment.ProcessPath!;
            stage=Directory.CreateDirectory(Path.Combine(Path.GetDirectoryName(current)!,".MonoGuard-"+Guid.NewGuid().ToString("N")));
            var zip=Path.Combine(stage.FullName,"update.zip");
            button.Text="正在下载…";
            await result.Download(zip,timeout.Token);
            timeout.Token.ThrowIfCancellationRequested();
            result.Install(zip,current);
            installed=true;
            MessageBox.Show(owner,"更新已就绪。请完整退出 MonoGuard，再从原位置打开。","检查更新");
        }
        catch
        {
            if(!cancel.IsCancellationRequested) MessageBox.Show(owner,stage==null?
                "无法检查更新。请检查本机代理、GitHub 连接及程序目录的写入权限。":
                "下载、校验或替换失败。请检查网络和目录权限，必要时从 GitHub 手动更新。","检查更新");
        }
        finally
        {
            if(stage!=null) try {File.Delete(Path.Combine(stage.FullName,"update.zip"));File.Delete(Path.Combine(stage.FullName,"MonoGuard.exe"));stage.Delete();}catch{}
            if(!button.IsDisposed) {button.Enabled=true;button.Text="检查更新";}
        }
    }
}

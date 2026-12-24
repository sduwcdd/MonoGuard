using MonoGuard;
using System.Net;
using System.Text.Json;

if(args is ["--profile",var root,var phase])
{
    if(Path.GetDirectoryName(Path.GetFullPath(root))!=Path.GetFullPath(".tmp")) throw new InvalidDataException();
    var l=new Language(Path.Combine(root,"Profile 1","Preferences"),Path.Combine(root,"backup.json"),"test","test");
    File.WriteAllText(Path.Combine(root,"language-check.html"),Language.CheckPage);
    if(l.Update(phase=="us",()=>false,phase=="us"?l.AccountChange():null)!=(phase=="us"?Language.Result.Applied:Language.Result.Restored)) throw new Exception("language");
    return;
}

if(args is ["--badge-example"])
{
    var sample=await Probe.Badge(IPAddress.Parse("1.1.1.1"),url=>Local.Fetch(url,CancellationToken.None));
    if(!sample.HasValue) throw new InvalidDataException();
    Console.WriteLine($"IPRisk official example {sample}/100");
    return;
}

if(args is ["--live-purity"])
{
    using var watch=new ProxyWatch();
    async Task<string> Fetch(string url)
    {
        if(Local.Read().State!=Link.Online || watch.Changed()) throw new IOException();
        return await Local.Fetch(url,CancellationToken.None);
    }
    try {
        var result=await Probe.Detect(Fetch);
        var session=new Guard {Auto=true};
        session.Observe(Link.Online,0);
        session.Finish(session.Begin(1),result,2);
        var exit=session.CurrentAddress(3)!;
        var ip=await Probe.ScoreAddress(exit,Fetch);
        var rating=await Probe.Badge(ip,Fetch);
        if(Local.Read().State!=Link.Online || watch.Changed()) throw new IOException();
        Console.WriteLine($"ChatGPT {exit.AddressFamily}, alternate IPv4={!exit.Equals(ip)}, score={rating?.ToString()??"no public score"}");
    } catch { Console.WriteLine("Proxy-only live check failed");Environment.ExitCode=1; }
    return;
}

if(args is ["--update-package",var folder])
{
    var dir=Path.GetFullPath(folder);
    if(Path.GetDirectoryName(dir)!=Path.GetFullPath(".tmp")) throw new InvalidDataException();
    var zip=Path.Combine(dir,"update.zip");
    var current=Path.Combine(dir,"test.exe");
    var info=new FileInfo(zip);
    var hash=Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(zip)));
    var candidate=new Release(Release.Current,"",info.Length,hash);
    File.WriteAllText(current,"old");
    try { (candidate with {Digest="wrong"}).Install(zip,current);throw new Exception("accepted mismatch"); }
    catch(InvalidDataException) {if(File.ReadAllText(current)!="old") throw;}
    candidate.Install(zip,current);
    if(File.ReadAllText(Directory.GetFiles(dir,"*.bak").Single())!="old") throw new IOException();
    Console.WriteLine("Package verification, rejection, install and backup passed");
    return;
}

int passed=0;
void Check(bool value)
{
    if (!value) throw new Exception($"check {passed+1} failed");
    passed++;
}
string Metadata(string v)
{
    var name=$"MonoGuard-{v}-{Release.Edition}.zip";
    return JsonSerializer.Serialize(new { tag_name="v"+v,draft=false,prerelease=false,assets=new[]{new{
        name,size=14,digest="sha256:"+new string('b',64),
        browser_download_url=$"https://github.com/sduwcdd/MonoGuard/releases/download/v{v}/{name}"}}});
}
var metadata=Metadata("0.10.0");
Check(Release.Parse(metadata).Version>new Version("0.9.0"));
Check(Release.Parse(Metadata(Release.Current.ToString())).Version==Release.Current);
foreach(var bad in new[]{Metadata("0.7.0-rc"),metadata.Replace("false","true"),metadata.Replace("sha256:","sha1:"),
        metadata.Replace("github.com","invalid.test"),metadata.Replace(":14,",":0,")})
    try {Release.Parse(bad);Check(false);}catch(InvalidDataException){Check(true);}
const string ny="Eastern Standard Time";
var winter=new DateTimeOffset(2026,12,20,7,9,32,TimeSpan.Zero);
string Clock(DateTimeOffset utc,string zone,bool noDst=false) =>
    Local.Stamp(utc,zone,noDst).ToString("yyyy-MM-dd HH:mm:ss zzz",System.Globalization.CultureInfo.InvariantCulture);
var before=Local.Stamp(winter,Guard.Home);
Check(Clock(winter,Guard.Home)=="2026-12-20 15:09:32 +08:00");
Check(Clock(winter,ny)=="2026-12-20 02:09:32 -05:00");
Check(before.Hour==15 && before.Offset.TotalHours==8 && before.UtcDateTime==winter.UtcDateTime);
Check(Clock(winter,Guard.Home)=="2026-12-20 15:09:32 +08:00");
Check(Clock(winter.AddHours(-4),ny)=="2026-12-19 22:09:32 -05:00");
var spring=new DateTimeOffset(2026,3,8,7,0,0,TimeSpan.Zero);
Check(Clock(spring.AddSeconds(-1),ny)=="2026-03-08 01:59:59 -05:00");
Check(Clock(spring,ny)=="2026-03-08 03:00:00 -04:00");
Check(Clock(spring,ny,true)=="2026-03-08 02:00:00 -05:00");
var fall=new DateTimeOffset(2026,11,1,6,0,0,TimeSpan.Zero);
Check(Clock(fall.AddHours(-1),ny)=="2026-11-01 01:00:00 -04:00");
Check(Clock(fall,ny)=="2026-11-01 01:00:00 -05:00");
Check(Local.Stamp(before,"未知").Offset==TimeSpan.Zero);
Console.WriteLine($"UTC {winter:HH:mm:ss} -> {before:HH:mm:ss zzz} -> {Clock(winter,ny)} -> {Clock(winter,Guard.Home)}");
Check(Local.Classify(1,"http=a;https=localhost:7078",false,true)==Link.Online);
Check(Local.Classify(1,"127.0.0.1:7078",false,false)==Link.Lost);
Check(Local.Classify(0,"127.0.0.1:7078",false,true)==Link.Off);
Check(Local.Classify(null,null,false,false)==Link.Unknown);
Check(Local.Classify(0,null,true,false)==Link.Other);
Check(Local.Classify(1,"https=evil:7078",false,true)==Link.Other);
Check(Local.Classify(1,"http=localhost:7078",false,true)==Link.Other);
foreach (var address in new[]{"0.0.0.0","127.0.0.1","100.65.0.1","198.51.100.1","fc00::1","::1","2001:db8::123","::ffff:8.8.8.8","224.0.0.1"})
    Check(!Probe.Public(IPAddress.Parse(address)));
Check(Local.Curl().StandardOutputEncoding == System.Text.Encoding.UTF8);
var argsList=Local.Curl().ArgumentList;
Check(argsList.Contains("7") && Local.Curl(18).ArgumentList.Contains("18"));
Check(argsList[0]=="-q" && argsList[argsList.IndexOf("--proxy")+1]=="http://127.0.0.1:7078" &&
    argsList[argsList.IndexOf("--noproxy")+1]=="" && !argsList.Contains("-L"));
async Task<Exit> Detect(string echo="8.8.8.8",string country="US",string zone="America/Los_Angeles")
{
    var urls=new List<string>();
    var value=await Probe.Detect(url=>{
        urls.Add(url);
        return Task.FromResult(urls.Count==1?"ip=8.8.8.8\nloc=US\n":JsonSerializer.Serialize(new{ip=echo,country,timezone=zone}));
    });
    Check(urls.SequenceEqual(new[]{"https://chatgpt.com/cdn-cgi/trace","https://ipinfo.io/8.8.8.8/json"}));
    return value;
}
var sampleIp=IPAddress.Parse("1.1.1.1");
Check(sampleIp.Equals(await Probe.ScoreAddress(sampleIp,_=>throw new Exception("unexpected lookup"))));
var alternate=IPAddress.Parse("2606:4700::1111");
Check(sampleIp.Equals(await Probe.ScoreAddress(alternate,url=>{
    Check(url=="https://v4.api.ipinfo.io/ip");
    return Task.FromResult("1.1.1.1\n");
})));
foreach(var invalid in new[]{"10.0.0.1","2606:4700::1111","127.0.0.1","1.1.1.1/other","1.1.1.1\n8.8.8.8"})
    try {await Probe.ScoreAddress(alternate,_=>Task.FromResult(invalid));Check(false);}
    catch(InvalidDataException) { Check(true); }
foreach(var n in new[]{0,45,100,101,-1})
{
    var score=await Probe.Badge(sampleIp,url=>{
        Check(url=="https://iprisk.top/badge/1.1.1.1");
        return Task.FromResult($"<svg role=\"img\" aria-label=\"1.1.1.1: {n}/100\"></svg>");
    });
    Check(score==(n is >=0 and <=100?n:null));
}
foreach(var invalid in new[]{"<svg aria-label=\"8.8.8.8: 33/100\">","<html>90/100</html>","<svg aria-label=\"1.1.1.1: -/100\">"})
    Check(await Probe.Badge(sampleIp,_=>Task.FromResult(invalid))==null);
foreach(var title in new[]{"1.1.1.1 IP查询：质量评分 65/100 · 测试 | IPRisk","8.8.8.8 IP查询：质量评分 65/100 · 测试 | IPRisk","1.1.1.1 IP查询：质量评分 101/100 · 测试 | IPRisk","检测中"})
{
    int reportCalls=0;
    var score=await Probe.Badge(sampleIp,url=>{
        Check(url==(++reportCalls==1?"https://iprisk.top/badge/1.1.1.1":"https://iprisk.top/ip/1.1.1.1?lang=zh"));
        return Task.FromResult(reportCalls==1?"<svg role=\"img\"><title>1.1.1.1 — 检测中…</title></svg>":$"<title>{title}</title>");
    });
    Check(reportCalls==2 && score==(title.StartsWith("1.1.1.1 IP查询：质量评分 65/")?65:null));
}
foreach(var rejected in new[]{"127.0.0.1","2606:4700::1111"})
    try { await Probe.Badge(IPAddress.Parse(rejected),_=>throw new Exception("unexpected request"));Check(false); }
    catch(InvalidDataException) {Check(true);}
var good=await Detect();
Check(good.WindowsZone=="Pacific Standard Time" && !good.ToString().Contains("8.8.8.8"));
foreach(var t in new[]{Detect(echo:"1.1.1.1"),Detect(country:"CN"),Detect(zone:"../x"),Detect(zone:"A/DoesNotExist")})
{
    try { await t; Check(false); } catch(InvalidDataException) { Check(true); }
}
var g=new Guard();
g.Observe(Link.Online,1);
Check(g.Finish(g.Begin(1),good,2) && g.Target(2)==null);
g.Auto=true;
Check(g.CurrentAddress(3)!.Equals(good.Address) && g.CurrentAddress(120002)==null);
Check(g.Target(2)==good.WindowsZone && g.Target(120002)==null);
int stale=g.Begin(3);
g.Observe(Link.Lost,4);
Check(g.Target(10000)==null);
g.Observe(Link.Online,5);
Check(!g.Finish(stale,good,6) && g.Target(6)==null);
Check(g.Finish(g.Begin(6),null,7) && g.Next==30007 && g.Target(7)==null);
Check(g.Finish(g.Begin(7),good,23008) && g.Result==null);
Check(g.Finish(g.Begin(24000),good with {Address=IPAddress.Parse("1.1.1.1")},24001) && g.Notice.Contains("变化") && !g.Notice.Contains("1.1.1.1"));
g.Observe(Link.Off,25000);
Check(g.Target(29999)==null);
g.Observe(Link.Off,30000);
Check(!g.OffConfirmed(30000) && g.Target(30000)==null);
g.Observe(Link.Off,55000);
Check(g.OffConfirmed(55000) && g.Target(55000)==Guard.Home);
Check(g.CanWrite(Guard.Home,ny,55000));
g.WriteFailed(Guard.Home,55000);
Check(g.Auto && !g.CanWrite(Guard.Home,ny,84999) && g.CanWrite(Guard.Home,ny,85000));
g.WriteFailed(Guard.Home,85000);
Check(!g.CanWrite(Guard.Home,ny,144999) && g.CanWrite(Guard.Home,ny,145000));
g.WriteFailed(Guard.Home,145000);
g.Invalidate();
Check(g.Auto && !g.CanWrite(Guard.Home,ny,990000));
Check(!g.CanWrite(Guard.Home,Guard.Home,990001) && g.CanWrite(Guard.Home,ny,990002));
g.WriteFailed(Guard.Home,990003);
Check(g.CanWrite(ny,Guard.Home,990004));
g.WriteFailed(ny,990005);
g.ResetRetry();
Check(g.CanWrite(ny,Guard.Home,990006));
g.Observe(Link.Other,30001);
Check(g.Target(39000)==null);
var profile="""{"ProxyConfigs":[{"Id":1,"Host":"127.0.0.1","Port":"7078","Type":"SOCKS5"}],"ProxyRules":[{"IsEnabled":true,"ProcessName":"codex.exe","TargetHosts":"*","TargetPorts":"*","TargetDomains":"*","Protocol":"TCP","Action":"PROXY","ProxyConfigId":1,"LocalhostViaProxy":false}]}""";
Check(Audit.Rules(JsonDocument.Parse(profile).RootElement).Contains("codex.exe    TCP 代理 7078    UDP 缺失"));
Check(Audit.Rules(JsonDocument.Parse(profile.Replace("7078","1234")).RootElement).Contains("代理目标待核对"));
Check(Audit.Rules(JsonDocument.Parse(profile.Replace("\"PROXY\"","\"BLOCK\"").Replace("\"TCP\"","\"BOTH\"")).RootElement)
    .Contains("codex.exe    TCP 阻断，需应用主动连本机代理    UDP 阻断"));
Check(Audit.Rules(JsonDocument.Parse(profile).RootElement).Contains("agy.exe    TCP 缺失    UDP 缺失"));
var both = profile.Replace("codex.exe",@"C:\\Users\\PrivateUser\\a\\agy.exe;D:\\apps\\agy.exe")
    .Replace("\"TCP\"","\"BOTH\"");
var text=Audit.Rules(JsonDocument.Parse(both).RootElement);
Check(text.Contains("agy.exe    精确路径 0/2") && !text.Contains("PrivateUser"));
var grouped=new {ProxyConfigs=new[]{new{Id=1,Host="localhost",Port=7078,Type="HTTP"}},
    ProxyRules=new[]{"TCP","UDP"}.Select(proto=>new{Protocol=proto,Action=proto=="TCP"?"PROXY":"BLOCK",
        ProcessName=proto=="TCP"?@"C:\Users\PrivateUser\bin\agy.exe;D:\apps\agy.exe":@"D:\apps\agy.exe",
        IsEnabled=true,LocalhostViaProxy=false,TargetDomains="*",TargetHosts="*",TargetPorts="*",ProxyConfigId=1})};
var resultText=Audit.Rules(JsonSerializer.SerializeToElement(grouped),[@"C:\Users\PrivateUser\new\agy.exe"]);
Check(resultText.Contains("1 条路径未同时满足") && resultText.Contains("另发现 1 条路径") && !resultText.Contains("PrivateUser"));
Check(resultText.Contains("ChatGPT.exe  TCP 缺失") && resultText.Contains("未实测"));
var partial=Audit.Rules(JsonSerializer.SerializeToElement(grouped));
Check(partial.Contains("精确路径 1/2") && !partial.Contains("PrivateUser") && !partial.Contains(@":\"));
string temp=Directory.CreateDirectory(Path.Combine(".tmp",Guid.NewGuid().ToString("N"))).FullName;
var logPath=Path.Combine(temp,"follow.log");
File.WriteAllText(logPath,new string('x',65536));
Local.LogFault(temp,Link.Off,"时区读回不一致");
Check(File.ReadAllText(logPath).Contains("Off 时区读回不一致") && new FileInfo(logPath+".1").Length==65536);
Local.LogFault(logPath,Link.Other,"不可写目录");
Check(!File.ReadAllText(logPath).Contains("不可写目录"));
File.Delete(logPath);
File.Delete(logPath+".1");
var lang=new Language(Path.Combine(temp,"Preferences"),Path.Combine(temp,"backup.json"),"test","test");
const string fixture="""{"intl":{"accept_languages":"zh-CN","selected_languages":"zh-CN","app_locale":"zh"},"unrelated":  1234567890123456789}""";
File.WriteAllText(lang.Preferences,fixture);
Check(lang.Update(true,()=>true)==Language.Result.Wait && !File.Exists(lang.Backup));
int calls=0;
Check(lang.Update(true,()=>++calls==2)==Language.Result.Wait && File.ReadAllText(lang.Preferences)==fixture);
Check(lang.Update(true,()=>false)==Language.Result.Applied && !File.ReadAllText(lang.Backup).Contains("unrelated"));
Check(lang.Update(true,()=>false)==Language.Result.Configured);
var applied=File.ReadAllBytes(lang.Preferences);
Check(lang.Update(true,()=>true)==Language.Result.Configured && File.ReadAllBytes(lang.Preferences).SequenceEqual(applied));
Check(lang.Update(false,()=>true)==Language.Result.Wait);
Check(lang.Update(false,()=>false)==Language.Result.Restored && File.ReadAllText(lang.Preferences)==fixture && !File.Exists(lang.Backup));
lang.Update(true,()=>false);
File.WriteAllText(lang.Preferences,fixture.Replace("zh-CN","fr-FR"));
Check(lang.Update(false,()=>false)==Language.Result.Manual && File.ReadAllText(lang.Preferences).Contains("fr-FR"));
File.Delete(lang.Preferences);
File.Delete(lang.Backup);
const string accountBlock="\"account_values\":{\"intl\":{\"accept_languages\":\"zh-CN\",\"selected_languages\":\"zh-CN\"},\"other\":  9007199254740993},";
var dual="{"+accountBlock+fixture[1..];
File.WriteAllText(lang.Preferences,dual);
var approved=lang.AccountChange();
Check(approved==new Language.Original("zh-CN","zh-CN"));
Check(lang.Update(true,()=>false)==Language.Result.Consent && !File.Exists(lang.Backup));
Check(lang.Update(true,()=>true,approved)==Language.Result.Wait && File.ReadAllText(lang.Preferences)==dual);
Check(lang.Update(true,()=>false,approved)==Language.Result.Applied);
Check(lang.AccountChange()==null && lang.Update(true,()=>true)==Language.Result.Configured);
var paired=File.ReadAllText(lang.Preferences);
File.WriteAllText(lang.Preferences,System.Text.Encoding.UTF8.GetString(applied));
Check(lang.Update(true,()=>false,approved)==Language.Result.Manual && File.Exists(lang.Backup));
Check(lang.Update(false,()=>false)==Language.Result.Manual && File.ReadAllBytes(lang.Preferences).SequenceEqual(applied));
File.WriteAllText(lang.Preferences,paired);
Check(File.ReadAllText(lang.Preferences).Contains("\"other\":  9007199254740993") && !File.ReadAllText(lang.Backup).Contains("other"));
Check(lang.Update(false,()=>false)==Language.Result.Restored && File.ReadAllText(lang.Preferences)==dual);
var legacy="{"+accountBlock+System.Text.Encoding.UTF8.GetString(applied)[1..];
const string oldBackup="""{"Accept":"zh-CN","Selected":"zh-CN"}""";
File.WriteAllText(lang.Preferences,legacy);
File.WriteAllText(lang.Backup,oldBackup);
Check(lang.Update(true,()=>true)==Language.Result.Consent);
Check(lang.Update(true,()=>true,approved)==Language.Result.Wait);
Check(File.ReadAllText(lang.Backup)==oldBackup && File.ReadAllText(lang.Preferences)==legacy);
Check(lang.Update(true,()=>false,approved)==Language.Result.Applied);
Check(lang.Update(false,()=>false)==Language.Result.Restored && File.ReadAllText(lang.Preferences)==dual);
var single=fixture[..^1]+""","account_values":{"intl":{"selected_languages":"fr-FR"},"nested":{"intl":{"accept_languages":"de"}}}}""";
File.WriteAllText(lang.Preferences,single);
Check(lang.Update(true,()=>false,approved)==Language.Result.Consent && !File.Exists(lang.Backup));
Check(lang.Update(true,()=>false,lang.AccountChange())==Language.Result.Applied);
Check(lang.Update(false,()=>false)==Language.Result.Restored && File.ReadAllText(lang.Preferences)==single);
Check(lang.Update(true,()=>false,lang.AccountChange())==Language.Result.Applied);
var manual=File.ReadAllText(lang.Preferences).Replace("\"selected_languages\":\"en-US,en,zh-CN,zh\"},\"nested\"","\"selected_languages\":\"fr\"},\"nested\"");
File.WriteAllText(lang.Preferences,manual);
Check(lang.Update(false,()=>false)==Language.Result.Manual && File.ReadAllText(lang.Preferences)==manual && File.Exists(lang.Backup));
File.Delete(lang.Preferences);
File.Delete(lang.Backup);
string shortcut=Path.Combine(temp,"demo.lnk"), flag=Path.Combine(temp,"mini");
Dashboard.SaveOptions(shortcut,flag,true,true);
Check(File.Exists(flag) && string.Equals(Dashboard.Startup(shortcut),Environment.ProcessPath,StringComparison.OrdinalIgnoreCase));
Dashboard.SaveOptions(shortcut,flag,false,false);
Check(!File.Exists(shortcut) && !File.Exists(flag));
File.WriteAllText(shortcut,"unrelated");
try {Dashboard.SaveOptions(shortcut,flag,true,true);Check(false);}catch(Exception){Check(File.ReadAllText(shortcut)=="unrelated" && !File.Exists(flag));}
File.Delete(shortcut);
Check(!AppAudit.Dedicated("chrome.exe") && !AppAudit.Dedicated("node.exe"));
Check(!typeof(Dashboard).Assembly.GetManifestResourceNames().Contains("MonoGuardLock.exe"));
Check(typeof(Dashboard).Assembly.GetType("MonoGuard.RunningApp")==null);
Check(!AppAudit.Summary().Contains("系统过滤"));
var others=new Language(Path.Combine(temp,"other"),Path.Combine(temp,"other.json"),"test","test2");
var selected=new Dictionary<Language,Language.Original?> { [lang]=null,[others]=null };
var paused=new HashSet<Language>();
File.WriteAllText(lang.Preferences,fixture);
File.WriteAllText(others.Preferences,"{}");
var batch=Language.UpdateAll(selected,paused,true,false,()=>false);
Check(batch[lang]==Language.Result.Applied && batch[others]==Language.Result.Failed);
File.WriteAllText(others.Preferences,fixture.Replace("zh-CN","fr-FR"));
batch=Language.UpdateAll(selected,paused,true,false,()=>false);
Check(batch[others]==Language.Result.Applied && File.Exists(lang.Backup) && File.Exists(others.Backup));
batch=Language.UpdateAll(selected,paused,false,true,()=>false);
Check(batch.Values.All(v=>v==Language.Result.Restored) && !File.Exists(lang.Backup) && !File.Exists(others.Backup));
Check(File.ReadAllText(lang.Preferences).Contains("zh-CN") && File.ReadAllText(others.Preferences).Contains("fr-FR"));
File.Delete(lang.Preferences);
File.Delete(others.Preferences);
Directory.Delete(temp);
const string policies="Chrome    WebRtcIPHandling  已设限制\nEdge    WebRtcLocalhostIpHandling  已设限制\nEdge    WebRtcIPHandlingUrl  已设限制";
const string ready=policies+"\nmsedge.exe    TCP 未要求    UDP 阻断";
const string complete="<html><body>quiet</body></html>";
Check(BrowserCheck.Observe(false,0,complete)==BrowserCheck.Result.Quiet);
Check(BrowserCheck.Observe(true,0,complete)==BrowserCheck.Result.UdpSent);
Check(BrowserCheck.Observe(false,1,complete)==BrowserCheck.Result.Unavailable);
Check(BrowserCheck.Observe(false,0,"<body>waiting<script>quiet</script></body>")==BrowserCheck.Result.Unavailable);
Check(BrowserCheck.Observe(false,0,"<body>candidate</body>")==BrowserCheck.Result.Candidate);
foreach(var state in Enum.GetValues<BrowserCheck.Result>()) {
    Check(BrowserCheck.Describe(state,false,ready,true).Ok==(state==BrowserCheck.Result.Quiet));
    Check(BrowserCheck.Describe(state,true,ready,true).Ok==(state==BrowserCheck.Result.Quiet));
}
Check(!BrowserCheck.Describe(BrowserCheck.Result.Quiet,true,policies,true).Ok);
Check(!BrowserCheck.Describe(BrowserCheck.Result.Quiet,true,ready,false).Ok);
Check(!BrowserCheck.Describe(BrowserCheck.Result.Quiet,false,"",true).Ok);
Check(!BrowserCheck.Describe(BrowserCheck.Result.Quiet,true,ready.Replace("WebRtcIPHandlingUrl","missing"),true).Ok);
Console.WriteLine($"{passed} Windows offline checks passed");

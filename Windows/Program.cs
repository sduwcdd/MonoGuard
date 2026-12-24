using System.Diagnostics;
using System.Text;

namespace MonoGuard;

internal static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        if (args.Length != 0) Console.SetOut(new StreamWriter(Console.OpenStandardOutput(),new UTF8Encoding(false)) { AutoFlush=true });
        if (args is ["--check-update"])
        {
            try {
                var latest=Release.Check(CancellationToken.None).GetAwaiter().GetResult();
                Console.WriteLine($"{Release.Edition} {latest.Version} {(latest.Version>Release.Current?"可更新":"已是最新版本")}");
                return 0;
            } catch { Console.WriteLine("无法检查更新");return 1; }
        }
        if (args is ["--check"] or ["--probe"])
        {
            var s = Local.Read();
            Console.WriteLine($"{s.Status}  {s.Health}\n{s.Zone}\n{Audit.Report()}");
            if (args[0] == "--check") return 0;
            using var watch = new ProxyWatch();
            if (s.State != Link.Online) return 2;
            try
            {
                var result = Probe.Detect(url => Local.Fetch(url,CancellationToken.None)).GetAwaiter().GetResult();
                if (Local.Read().State != Link.Online || watch.Changed()) return 3;
                Console.WriteLine(result);
                return 0;
            }
            catch { Console.WriteLine("出口核验失败，未修改系统"); return 4; }
        }
        if(args is ["--browser-check"])
        {
            var checks=BrowserCheck.Run(CancellationToken.None).GetAwaiter().GetResult();
            Console.WriteLine($"Chrome {BrowserCheck.Evidence(checks.Chrome)} / Edge {BrowserCheck.Evidence(checks.Edge)}");
            return checks.Chrome==BrowserCheck.Result.Unavailable || checks.Edge==BrowserCheck.Result.Unavailable?1:0;
        }
        if(args is ["--render"])
        {
            using var preview=new Dashboard(true);
            preview.TestUI();
            return 0;
        }
        using var mutex = new Mutex(true,@"Local\MonoGuardPreview",out bool first);
        if (!first && args is not ["--smoke"]) return 5;
        using var main = new Dashboard(args is ["--smoke"]);
        Application.Run(main);
        return 0;
    }
}

internal sealed partial class Dashboard : Form
{
    readonly ProxyWatch watch=new();
    BrowserCheck.Pair browsers=new(BrowserCheck.Result.Pending,BrowserCheck.Result.Pending);
    Task<BrowserCheck.Pair>? browserJob;
    readonly CancellationTokenSource closeChecks=new();
    long browserExpiry;
    int networkVersion,checkVersion;

    void CheckBrowsers(bool force=false)
    {
        if(browserJob!=null || (!force && Now<browserExpiry)) return;
        browsers=new(BrowserCheck.Result.Pending,BrowserCheck.Result.Pending);
        checkVersion=networkVersion;
        recheck.Enabled=false;
        browserJob=Task.Run(()=>BrowserCheck.Run(closeChecks.Token));
        if(test) FinishBrowserCheck();
        Invalidate();
    }

    void FinishBrowserCheck()
    {
        var result=browserJob!.GetAwaiter().GetResult();
        browserJob=null;
        recheck.Enabled=true;
        if(checkVersion!=networkVersion)
        {
            if(details) CheckBrowsers(true);
            return;
        }
        browsers=result;
        browserExpiry=Now+300000;
        Invalidate();
    }
    readonly Guard guard=new();
    readonly System.Windows.Forms.Timer timer=new() { Interval=1000 };
    readonly Queue<string> history=new();
    readonly bool test;
    float previewScale;
    CancellationTokenSource? pending;
    Task activeQuery=Task.CompletedTask;
    bool querying,busy,failed;
    long nextLocal,nextAudit,feedbackUntil;
    DateTimeOffset checkedAt;
    static long Now=>Environment.TickCount64;
    string? testClip;

    void Note(string result)
    {
        if(history.Count==4) history.Dequeue();
        history.Enqueue(result);
    }

    void Fault(string reason)
    {
        Note(reason);
        if(!test) Local.LogFault(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"MonoGuard"),
            guard.State,reason);
    }

    string Diagnostics()
    {
        var s=snapshot!;
        return $"""
MonoGuard {Release.Current}  ·  Windows {Environment.OSVersion.Version.Build}  {System.Runtime.InteropServices.RuntimeInformation.OSArchitecture}
本机检测  {checkedAt:yyyy-MM-dd HH:mm:ss zzz}  /  {checkedAt.UtcDateTime:yyyy-MM-dd HH:mm:ss} UTC
时区  {zoneText}
{s.Status}    {s.Health.Replace("127.0.0.1:","端口 ")}
出口检测  {(failed?"查询失败":!querying?"未开启":guard.Result==null?"等待核验":"已核验地区")}    自动跟随  {(guard.Auto?"开":"关")}
网页语言  {selectedLanguages.Count} 份配置  {languageMessage}
代理变化监视  {(watch.Enabled?"事件与轮询":"仅轮询")}
近期记录  {string.Join(" / ",history)}
隔离浏览器检查 · 只测本机 WebRTC，不代表实际公网流量
Chrome  {BrowserCheck.Evidence(browsers.Chrome)}
Edge  {BrowserCheck.Evidence(browsers.Edge)}

{report}
""".ReplaceLineEndings("\r\n");
    }

    void CopyReport()
    {
        try
        {
            string data=Diagnostics();
            if(test) testClip=data;
            else Clipboard.SetText(data,TextDataFormat.UnicodeText);
            copy.Text="已复制";
        }
        catch { copy.Text="复制失败，请重试"; }
        feedbackUntil=Now+2500;
    }

    void ShowText(string title,string body)
    {
        using var dialog=new Form { Text=title,Size=new Size(680,520),MinimumSize=new Size(360,320),
            StartPosition=FormStartPosition.CenterParent,Font=Font };
        dialog.Controls.Add(new TextBox { Dock=DockStyle.Fill,ReadOnly=true,Multiline=true,ScrollBars=ScrollBars.Vertical,
            Text=body.ReplaceLineEndings("\r\n"),AccessibleName=title,BackColor=Color.White,BorderStyle=BorderStyle.None });
        dialog.ShowDialog(this);
    }

    public Dashboard(bool smoke)
    {
        test=smoke;
        Text="MonoGuard";
        Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        Font=new Font("Microsoft YaHei UI",10);
        BackColor=Paper;
        AutoScaleMode=AutoScaleMode.None;
        DoubleBuffered=true;
        ResizeRedraw=true;
        MaximizeBox=false;
        StartPosition=FormStartPosition.CenterScreen;
        purity.Click+=async (_,_)=>await QueryPurity();
        languageButton.Click+=(_,_)=>LanguageDialog();
        trayOnClose=!test && File.Exists(TrayFile);
        settings.Click+=(_,_)=>Preferences();
        Controls.AddRange([refresh,online,home,once,auto,languageButton,purity,detail,technical,recheck,settings,copy]);
        recheck.Click+=(_,_)=>{ Tick(true);CheckBrowsers(true); };
        copy.Click+=(_,_)=>CopyReport();
        technical.Click+=(_,_)=>ShowText("完整检查 · 已脱敏",Diagnostics());
        detail.Click+=(_,_)=>Page(true);
        refresh.Click+=(_,_)=>{
            if(details) { Page(false);return; }
            guard.ResetRetry();Reset();Note("已刷新本机状态");Tick(true);
        };
        HandleCreated+=(_,_)=>{
            float d=DeviceDpi/96f;
            MinimumSize=SizeFromClientSize(new Size((int)(389*d),(int)(440*d)));
            MaximumSize=SizeFromClientSize(new Size((int)(580*d),(int)(570*d)));
            ClientSize=new Size((int)(452*d),(int)(490*d));
            Arrange();
        };
        Resize+=(_,_)=>Arrange();
        DpiChanged+=(_,_)=>Arrange();
        online.Click += (_,_) => {
            if (!querying && !Confirm("仅经本机代理访问 ChatGPT，并把出口地址交给 IPinfo 查询时区，每 2 分钟复查。是否开启？")) return;
            if(querying && (guard.Auto || followLanguage) && !Confirm("停止出口检测会暂停时区跟随并恢复原网页语言。是否继续？")) return;
            querying = !querying;
            if(!querying) followLanguage=false;
            Note(querying?"已开启出口检测":"已停止检测与跟随");
            guard.Auto = false;
            Reset();
            Tick(true);
        };
        auto.Click += (_,_) => {
            if (!guard.Auto && !Confirm("开启出口检测并允许改变整机时区？出口地址将交给 IPinfo。系统代理持续关闭将恢复上海，端口失联时保持原时区。仅本次运行有效。")) return;
            guard.Auto = !guard.Auto;
            guard.ResetRetry();
            Note(guard.Auto?"已开启自动跟随":"已停止自动跟随");
            if (guard.Auto) querying = true;
            Reset();
            Tick(true);
        };
        once.Click += (_,_) => {
            var selected = guard.Result;
            int version = guard.Version;
            if (selected == null || !Confirm($"将整机时区切换到 {selected.Zone}？")) return;
            var s = Local.Read();
            if (watch.Changed() || s.State != Link.Online || version != guard.Version || Now >= guard.Next)
            { Reset(); banner="状态变化，请重新检测。"; }
            else Write(selected.WindowsZone);
            Tick(true);
        };
        home.Click += (_,_) => {
            if (!Confirm("停止自动跟随和出口检测，将整机时区恢复上海？无需联网。")) return;
            followLanguage=guard.Auto = querying = false;
            Reset(); Write(Guard.Home); Tick(true);
        };
        timer.Tick+=(_,_)=>{
            if(browserJob?.IsCompleted==true) FinishBrowserCheck();
            if(feedbackUntil>0 && Now>=feedbackUntil) {copy.Text="复制诊断信息";feedbackUntil=0;}
            if(waitingForBrowser && language!=null && !language.Running()) nextLocal=0;
            Tick(false);
        };
        Shown+=(_,_)=>{
            Tick(true);
            if(smoke)
            {
                Console.WriteLine($"{status} / {hint} / 诊断字符 {report.Length}");
                if(guard.Auto || querying || snapshot==null) throw new InvalidOperationException();
                ShowTray();
                if(Visible || tray?.Visible!=true) throw new InvalidOperationException("tray hidden");
                tray.ContextMenuStrip!.Items[0].PerformClick();
                if(!Visible || tray!=null) throw new InvalidOperationException("tray restore");
                Console.WriteLine("Tray hide and restore passed");
                Close();
            }
            else timer.Start();
        };
        FormClosing+=(_,e)=>{
            if(!test && !exiting && trayOnClose && e.CloseReason==CloseReason.UserClosing)
            {
                e.Cancel=true;
                ShowTray();
                return;
            }
            if(language==null || test) return;
            CheckLanguage(true);
            if(language!=null && (waitingForBrowser || languageMessage.Contains("失败")) && !Confirm("暂未恢复网页语言。退出后可在下次打开“网页语言跟随”时手动恢复。确认退出？")) e.Cancel=true;
        };
        FormClosed+=(_,_)=>{
            DisposeTray();
            timer.Dispose();
            closeChecks.Cancel();
            browserJob?.GetAwaiter().GetResult();
            closeChecks.Dispose();
            guard.Auto=querying=false;
            guard.Invalidate(); scoreJob?.Cancel();pending?.Cancel(); watch.Dispose();
        };
    }

    void Page(bool show)
    {
        details=show;
        if(show) { if(!test) Tick(true);CheckBrowsers(); }
        refresh.Text=show?"返回":"刷新";
        refresh.Glyph=show?"arrow":"refresh";
        Arrange();
    }

    void RenderStatus()
    {
        var s=snapshot!;
        status=s.State switch {
            Link.Online=>"本机代理可用", Link.Off=>"代理已关闭",Link.Lost=>"代理连接中断",
            Link.Other=>"代理设置不同", _=>"无法读取代理" };
        if(tray!=null) tray.Text="MonoGuard · "+status;
        hint=guard.Auto?"跟随出口调整系统时区":"时区跟随已关闭";
        if(querying && guard.Notice.Length>0 && s.State==Link.Online) hint="出口已变化，请核对地区";
        if(language!=null && languageMessage.Contains("退出浏览器")) hint=languageMessage;
        if(banner.Length>0) hint=banner;
        if(failed) hint="查询失败，稍后重试";
        if(guard.Auto && guard.RetryHint.Length>0) hint=guard.RetryHint;
        var exit=guard.Result;
        exitText=!querying?"未检测":s.State!=Link.Online?"已暂停":pending!=null?"检测中…":failed?"暂不可用":exit==null?"等待检测":ExitRegion(exit);
        zoneText=s.Zone switch {
            Guard.Home=>"上海 · UTC+8","Tokyo Standard Time"=>"东京","Eastern Standard Time"=>"美国东部",
            "Pacific Standard Time"=>"美国太平洋",_=>s.Zone };
        online.Text=querying?"停止检测":"检测出口";
        online.Style=querying?"inline":"detect";
        auto.Text=guard.Auto?"已开启":"已关闭";
        once.Enabled=!guard.Auto && pending==null && exit!=null && Now<guard.Next;
        AccessibleName=$"{status}，ChatGPT 出口 {exitText}，当前时区 {zoneText}，时区自动跟随{auto.Text}。";
        Arrange();
    }

    static string ExitRegion(Exit result)
    {
        var city=result.Zone.Split('/').Last().Replace('_',' ');
        return result.Country switch { "US"=>"美国 · "+(city switch {"New York"=>"纽约","Los Angeles"=>"洛杉矶",_=>city}),
            "JP"=>"日本 · 东京","SG"=>"新加坡","HK"=>"中国香港","GB"=>"英国 · "+city,_=>result.Country+" · "+city };
    }

    internal void TestUI()
    {
        _=Handle;
        MinimumSize=Size.Empty;MaximumSize=Size.Empty;
        Tick(true);
        if(testClip!=null) throw new InvalidOperationException();
        foreach(var (d,width,height) in new[]{(1f,452,490),(1.25f,390,440),(1.5f,452,490)})
        {
            previewScale=d;
            ClientSize=new Size((int)Math.Round(width*d),(int)Math.Round(height*d));
            void Capture(string name)
            {
                using var bmp=new Bitmap(ClientSize.Width,ClientSize.Height);
                using(var g=Graphics.FromImage(bmp))
                {
                    g.Clear(Paper);
                    OnPaint(new PaintEventArgs(g,ClientRectangle));
                    g.ResetTransform();
                    var shown=Controls.OfType<ActionButton>().Where(b=>b.Tag is true).ToArray();
                    if(shown.Contains(purity)==details || (details && !shown.Contains(recheck)) ||
                        (!details && (!shown.Contains(home) || !shown.Contains(languageButton) || !shown.Contains(auto))))
                        throw new InvalidOperationException("missing action");
                    foreach(var b in shown)
                    {
                        if(!ClientRectangle.Contains(b.Bounds) || shown.Any(x=>x!=b && x.Bounds.IntersectsWith(b.Bounds)))
                            throw new InvalidOperationException("layout "+b.Text);
                        using var image=new Bitmap(b.Width,b.Height);
                        b.DrawToBitmap(image,b.ClientRectangle);
                        g.DrawImageUnscaled(image,b.Location);
                    }
                }
                bmp.Save($"windows-{name}-{d*100:0}.png");
            }
            settings.TestClick();
            Page(false);Capture("home");detail.TestClick();
            if(!details) throw new InvalidOperationException("navigation");
            Capture("diagnostics");
            copy.TestClick();
            if(testClip==null || !testClip.Contains("MonoGuard "+Release.Current) || !testClip.Contains("未实测")
                || testClip.Contains("127.0.0.1") || testClip.Contains(@":\") || testClip.Contains(Environment.UserName+"\\"))
                throw new InvalidOperationException("clipboard redaction");
            copy.Text="复制诊断信息";
            refresh.TestClick();
            if(details) throw new InvalidOperationException("return");
            if(d==1.25f)
            {
                var previous=snapshot!;
                snapshot=previous with {State=Link.Online};
                querying=true;
                guard.Observe(Link.Online,Now);
                guard.Finish(guard.Begin(Now),new Exit(System.Net.IPAddress.Parse("1.1.1.1"),"US","America/New_York","Eastern Standard Time"),Now);
                RenderStatus();Capture("once");
                guard.Auto=followLanguage=true;
                if(purityConsent || purityText!="未查询") throw new InvalidOperationException("automatic score");
                purity.TestClick();
                if(purityText!="45 / 100" || Diagnostics().Contains("1.1.1.1")) throw new InvalidOperationException("manual score");
                RenderStatus();Capture("active");
                ReportWrite("Eastern Standard Time","时区读回不一致");
                RenderStatus();
                if(!guard.Auto || !querying || auto.Text!="已开启" || !hint.Contains("重试"))
                    throw new InvalidOperationException("follow disabled by failed readback");
                ReportWrite("Eastern Standard Time",null);
                if(guard.RetryHint.Length!=0) throw new InvalidOperationException("retry not cleared");
                banner="";
                var v6=System.Net.IPAddress.Parse("2606:4700::1111");
                guard.Finish(guard.Begin(Now),guard.Result! with { Address=v6 },Now);
                purity.TestClick();
                if(purityText!="IPv4 45/100" || !v6.Equals(scoreIp)) throw new InvalidOperationException("IPv4 alternate");
                RenderStatus();Capture("ipv4");
                Reset();
                if(purityText!="未查询" || !purity.Enabled) throw new InvalidOperationException("stale score");
                querying=guard.Auto=followLanguage=false;
                guard.Invalidate();
                purity.TestClick();
                if(purityText!="45 / 100" || querying) throw new InvalidOperationException("standalone score");
                ClearPurity();snapshot=previous;RenderStatus();
            }
            if(d==1.5f)
            {
                querying=true;
                snapshot=snapshot! with {State=Link.Online};
                guard.Observe(Link.Online,Now);
                failed=guard.Finish(guard.Begin(Now),null,Now) && guard.Result==null;
                Note("出口查询失败");RenderStatus();
                if(!failed || !hint.Contains("重试") || guard.Auto || once.Enabled) throw new InvalidOperationException();
                Capture("failed"); CopyReport();
                if(!testClip.Contains("出口查询失败")) throw new InvalidOperationException("recent error");
            }
        }
        string rules=Audit.Routes(true);
        if(rules.Contains(@"\Users\",StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("rule privacy");
        Console.WriteLine($"WebRTC: Chrome {browsers.Chrome}, Edge {browsers.Edge}");
        Console.WriteLine(rules.Split('\n')[0]);
        ShowTray(true);
        if(tray?.ContextMenuStrip?.Items.Count!=2 || tray.Icon==null) throw new InvalidOperationException("tray");
        DisposeTray();
        languageButton.TestClick();
        Page(true);
        Console.WriteLine("Isolated copy, settings, tray, failed probe state and 100/125/150% layouts passed");
        watch.Dispose();
    }

    bool Confirm(string text)
    {
        busy = true;
        try { return MessageBox.Show(this,text,"MonoGuard",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2) == DialogResult.Yes; }
        finally { busy = false; }
    }

    void Reset()
    {
        ClearPurity();
        pending?.Cancel();
        guard.Invalidate();
        failed = false;
        banner = "";
    }

    void Write(string zoneId)
    {
        string? failure;
        try { failure=Local.Apply(zoneId); }
        catch { failure="时区命令或核验异常"; }
        ReportWrite(zoneId,failure);
    }

    void ReportWrite(string zoneId,string? failure)
    {
        if(failure==null) { guard.ResetRetry();banner="系统时区已更新";Note(banner);return; }
        if(guard.Auto) guard.WriteFailed(zoneId,Now);
        banner=guard.Auto?"":"切换失败，请检查权限";
        Fault(failure+" · "+(guard.Auto?guard.RetryHint:banner));
    }

    void Tick(bool force)
    {
        if (busy || IsDisposed) return;
        if(scoreUntil!=0 && Now>=scoreUntil) ClearPurity();
        bool changed=watch.Changed();
        if (changed) { Reset(); force = true; }
        if (!force && Now < nextLocal && !(guard.State == Link.Online && querying && Now >= guard.Next && pending == null)) return;
        var s = Local.Read();
        if (s.State != guard.State) Reset();
        if(changed || snapshot!=null && (s.State!=snapshot.State || s.Bridge!=snapshot.Bridge))
        {
            networkVersion++;
            browserExpiry=0;
            browsers=new(BrowserCheck.Result.Pending,BrowserCheck.Result.Pending);
            if(details && !test) CheckBrowsers();
        }
        guard.Observe(s.State,Now);
        nextLocal = Now + (s.State == Link.Off && guard.Auto && guard.Target(Now) == null ? 5000 : 15000);
        if (force || Now >= nextAudit)
        {
            if(history.Count==0) Note("本机检查完成");
            try { report=Audit.Report().ReplaceLineEndings("\r\n"); }
            catch { report="本机诊断失败，稍后重试";Fault(report); }
            nextAudit=Now+60000;
        }
        if (querying && s.State == Link.Online && pending == null && Now >= guard.Next) activeQuery=Query();
        if (guard.Target(Now) is string id && guard.CanWrite(id,s.Zone,Now))
        {
            if (Local.Read().State != s.State || watch.Changed() || guard.Target(Now) != id) { Reset(); nextLocal=0; return; }
            Write(id);
            s = Local.Read();
        }
        CheckLanguage();
        checkedAt=Local.Stamp(DateTimeOffset.UtcNow,s.Zone,s.NoDst);
        snapshot=s;
        RenderStatus();
    }

    bool purityConsent;
    string purityText="未查询";
    System.Net.IPAddress? scoreIp;
    CancellationTokenSource? scoreJob;
    long scoreUntil;

    void ClearPurity()
    {
        scoreJob?.Cancel();
        scoreJob=null;
        scoreUntil=0;
        scoreIp=null;
        purityText="未查询";
        purity.Enabled=true;
        Invalidate();
    }

    async Task QueryPurity()
    {
        if(scoreJob!=null) return;
        if(!test && !purityConsent && !Confirm("查询 ChatGPT 出口的 IPRisk 公开评分，徽章检测中时会再核对同一地址的公开报告，结果可能有缓存。若出口是 IPv6，将经同一代理获取 IPinfo 看到的 IPv4 并提交给 IPRisk，标注为 IPv4，可能走不同线路。仅手动查询，本次运行不再询问。继续？")) return;
        purityConsent=true;
        ClearPurity();
        if(!test && Local.Read().State!=Link.Online) { purityText="请连接代理";return; }
        using var source=scoreJob=new CancellationTokenSource();
        long start=Now;
        purity.Enabled=false;
        purityText="查询中…";
        Invalidate();
        bool Current()
        {
            if(source.IsCancellationRequested || IsDisposed) return false;
            if(!test && watch.Changed()) { Reset();nextLocal=0;return false; }
            if(busy || (!test && Local.Read().State!=Link.Online) || Now-start>32000)
            {
                ClearPurity();
                nextLocal=0;
                return false;
            }
            if(querying && scoreIp!=null && !scoreIp.Equals(guard.CurrentAddress(Now)))
            {
                purityText="请重新查询";
                return false;
            }
            return true;
        }
        Task<string> Fetch(string url)=>!test?Local.Fetch(url,source.Token):Task.FromResult(url switch {
            "https://chatgpt.com/cdn-cgi/trace" when !querying=>"ip=1.1.1.1\nloc=US",
            "https://v4.api.ipinfo.io/ip"=>"1.1.1.1",
            "https://iprisk.top/badge/1.1.1.1"=>"<svg aria-label=\"1.1.1.1: 45/100\"></svg>",
            _=>throw new InvalidOperationException()
        });
        try
        {
            if(!Current()) return;
            if(querying)
            {
                // Share the dashboard observation. A second connection may use a different exit.
                if(!test && pending==null && Now>=guard.Next) activeQuery=Query();
                await activeQuery;
                if(!Current()) return;
                scoreIp=guard.CurrentAddress(Now);
                if(scoreIp==null) {purityText="出口未核验";return;}
            }
            else
            {
                var trace=await Probe.Trace(Fetch);
                if(!Current()) return;
                scoreIp=trace.Ip;
            }
            var ip=await Probe.ScoreAddress(scoreIp,Fetch);
            if(!Current()) return;
            bool alternate=!ip.Equals(scoreIp);
            int? score=await Probe.Badge(ip,url=>Current()?Fetch(url):throw new OperationCanceledException());
            if(Current()) purityText=score.HasValue?(alternate?$"IPv4 {score}/100":$"{score} / 100"):"报告未就绪";
        }
        catch { if(Current()) purityText="查询失败"; }
        finally
        {
            if(!IsDisposed && source==scoreJob)
            {
                scoreJob=null;
                scoreUntil=Now+300000;
                purity.Enabled=true;
                Note(purityText.EndsWith("100")?"已查询 IPRisk 公开评分":"IP纯净度 · "+purityText);
                Invalidate();
            }
        }
    }

    async Task Query()
    {
        int token = guard.Begin(Now);
        using var source = pending = new CancellationTokenSource();
        Exit? value = null;
        try { value = await Probe.Detect(url => Local.Fetch(url,source.Token)); }
        catch { }
        pending = null;
        if (IsDisposed) return;
        if (busy || watch.Changed() || Local.Read().State != Link.Online) Reset();
        else if (guard.Finish(token,value,Now))
        {
            if(scoreIp!=null && !scoreIp.Equals(value?.Address)) ClearPurity();
            failed = value == null;
            if(failed) Fault("出口查询失败"); else Note("出口已核验");
        }
        nextLocal = 0;
    }
}

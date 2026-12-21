using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Security.Principal;

namespace MonoGuard;

internal static class BrowserCheck
{
    internal enum Result { Pending, Missing, Unavailable, UdpSent, Candidate, Quiet }
    internal record Pair(Result Chrome,Result Edge);
    internal record Finding(string Text,bool Ok=false);

    internal static Finding Describe(Result result,bool edge,string report,bool bridge)
    {
        if(result==Result.Missing) return new("未安装");
        if(result==Result.Pending) return new("正在检测…");
        if(result==Result.Unavailable) return new("检测未完成，请重试");
        if(edge)
        {
            if(!bridge) return new("请启动 ProxyBridge");
            if(!report.Contains("Edge    WebRtcLocalhostIpHandling  已设限制") ||
                !report.Contains("Edge    WebRtcIPHandlingUrl  已设限制")) return new("请补齐 Edge 保护策略");
            if(!report.Contains("msedge.exe    TCP 未要求    UDP 阻断")) return new("请补齐 Edge 的 UDP 阻断");
        }
        else if(!report.Contains("Chrome    WebRtcIPHandling  已设限制"))
            return new("请启用 Chrome 的 UDP 限制");
        if(result==Result.UdpSent) return new("发现 UDP，请检查限制");
        if(result==Result.Candidate) return new("有 UDP 候选，需排查");
        return new("本机检测通过",true);
    }

    internal static Result Observe(bool packet,int exitCode,string dom)
    {
        if(packet) return Result.UdpSent;
        if(exitCode!=0) return Result.Unavailable;
        if(dom.Contains("<body>candidate</body>")) return Result.Candidate;
        return dom.Contains("<body>quiet</body>")?Result.Quiet:Result.Unavailable;
    }

    internal static string Evidence(Result result)=>result switch {
        Result.Quiet=>"收集完成，无 UDP 候选，本机未收到探测包",
        Result.Candidate=>"收集到 UDP 候选，未证明直连",
        Result.UdpSent=>"本机收到浏览器 UDP 探测包，未测公网",
        Result.Missing=>"未安装",
        Result.Pending=>"尚无结果",
        _=>"隔离浏览器未能完成检测"
    };

    internal static async Task<Pair> Run(CancellationToken token)
    {
        var chrome=await Probe(@"Google\Chrome\Application\chrome.exe",token);
        var edge=await Probe(@"Microsoft\Edge\Application\msedge.exe",token);
        return new(chrome,edge);
    }

    static async Task<Result> Probe(string relative,CancellationToken stop)
    {
        DirectoryInfo? dir=null;
        try
        {
            using var user=WindowsIdentity.GetCurrent();
            if(stop.IsCancellationRequested || new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator)) return Result.Unavailable;
            string? exe=new[]{Environment.SpecialFolder.ProgramFiles,Environment.SpecialFolder.ProgramFilesX86,Environment.SpecialFolder.LocalApplicationData}
                .Select(Environment.GetFolderPath).Where(Path.IsPathFullyQualified)
                .Select(root=>Path.Combine(root,relative)).FirstOrDefault(File.Exists);
            if(exe==null) return Result.Missing;
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(stop);
            limit.CancelAfter(TimeSpan.FromSeconds(15));
            var token=limit.Token;
            using var udp=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
            var endpoint=(IPEndPoint)udp.Client.LocalEndPoint!;
            // Verify the local receiver first. Absence of data alone is not a pass.
            using(var sender=new UdpClient(AddressFamily.InterNetwork))
                await sender.SendAsync(new byte[]{42},endpoint,token);
            var sample=await udp.ReceiveAsync(token);
            if(sample.Buffer is not [42]) return Result.Unavailable;
            using var listener=new TcpListener(IPAddress.Loopback,0);
            listener.Start();
            string path="/"+Guid.NewGuid().ToString("N");
            string url=$"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}{path}";
            dir=Directory.CreateTempSubdirectory("MonoGuard-WebRTC-");
            var start=new ProcessStartInfo(exe) {UseShellExecute=false,CreateNoWindow=true,
                RedirectStandardOutput=true,RedirectStandardError=true,WindowStyle=ProcessWindowStyle.Hidden};
            foreach(string flag in new[]{"--headless=new","--no-first-run","--no-default-browser-check",
                "--disable-background-networking","--disable-component-update","--disable-sync","--disable-default-apps",
                "--disable-extensions","--disable-quic","--disable-domain-reliability","--disable-breakpad","--disable-gpu",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1","--proxy-server=http://127.0.0.1:1",
                "--proxy-bypass-list=127.0.0.1","--user-data-dir="+dir.FullName,"--dump-dom",url})
                start.ArgumentList.Add(flag);
            using var browser=Process.Start(start)!;
            try
            {
                var output=browser.StandardOutput.ReadToEndAsync(token);
                var errors=browser.StandardError.BaseStream.CopyToAsync(Stream.Null,token);
                using var client=await listener.AcceptTcpClientAsync(token);
                await using var stream=client.GetStream();
                using var request=new StreamReader(stream,Encoding.ASCII,leaveOpen:true);
                if(await request.ReadLineAsync(token)!="GET "+path+" HTTP/1.1") return Result.Unavailable;
                while(await request.ReadLineAsync(token) is {Length:>0}) { }
                // The isolated page has no external resources. Only count candidates, never capture addresses.
                string html=$$$"""
<!doctype html><body>waiting<script>
(async()=>{
 const p=new RTCPeerConnection({iceServers:[{urls:'stun:127.0.0.1:{{{endpoint.Port}}}'}]});
 let started=false,udp=false;
 p.createDataChannel('test');
 p.onicecandidate=e=>{if(e.candidate?.protocol==='udp'){udp=true;document.body.textContent='candidate'}};
 p.onicegatheringstatechange=()=>{
   if(p.iceGatheringState==='gathering') started=true;
   if(started && p.iceGatheringState==='complete' && !udp) document.body.textContent='quiet';
 };
 await p.setLocalDescription(await p.createOffer());
})();
</script>
""";
                await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"+html+new string(' ',4096)),token);
                // Keep the document loading while ICE gathers, then let --dump-dom finish normally.
                await Task.Delay(2300,token);
                client.Client.Shutdown(SocketShutdown.Send);
                await browser.WaitForExitAsync(token);
                string dom=await output;
                await errors;
                return Observe(udp.Available>0,browser.ExitCode,dom);
            }
            finally
            {
                if(!browser.HasExited) {browser.Kill(true);browser.WaitForExit(2000);}
            }
        }
        catch {return Result.Unavailable;}
        finally
        {
            if(dir!=null)
                for(int attempt=0;attempt<5;attempt++)
                    try {dir.Delete(true);break;} catch {await Task.Delay(100);}
        }
    }
}

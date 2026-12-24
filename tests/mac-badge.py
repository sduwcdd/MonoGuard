"""Opt-in integration test on Mac. Use IPRisk's published example only."""
from pathlib import Path
import os, subprocess, tempfile

app = Path("MonoGuard.app").resolve()
source = (app / "Contents/Resources/MonoGuard.js").read_text()
# Keep the real click, polling and curl code. Supply a fixed trace, never the user's IP.
source = source.replace("""            if(testing) return;
            if(id===19)""", """            if(id===19)""")
harness = r"""
        if(g.enabled || scoreJob || purityConsent || purityText!=='未查询') throw Error('startup');
        if(local().link!=='online') throw Error('proxy unavailable');
        var realFetch=fetch, urls=[];
        fetch=function(url) {
            urls.push(url);
            if(url==='https://chatgpt.com/cdn-cgi/trace')
                return launch('/usr/bin/printf',['ip=1.1.1.1\\nloc=US\\n200']);
            if(url!=='https://iprisk.top/badge/1.1.1.1') throw Error('unexpected target');
            return realFetch(url);
        };
        purityConsent=true;
        ui.purity.performClick(null);
        if(!scoreJob || ui.purity.enabled) throw Error('click');
        startPurity();
        while(scoreJob) { $.NSThread.sleepForTimeInterval(0.1);pollPurity(now()); }
        update();
        if(urls.length!==2 || !ui.purity.enabled || !/^\d+ \/ 100$/.test(purityText) ||
           g.enabled || diagnosticText().indexOf('1.1.1.1')>=0) throw Error('score: '+purityText);
        var sample=purityText;
        g.enabled=g.auto=true;
        g.value={ip:'1.1.1.1',country:'US',zone:'America/New_York'};
        g.next=now()+120;
        fetch=function(url) {
            urls.push(url);
            if(url==='https://v4.api.ipinfo.io/ip') return launch('/usr/bin/printf',['1.1.1.1\\n200']);
            if(url!=='https://iprisk.top/badge/1.1.1.1') throw Error('duplicate trace');
            return launch('/usr/bin/printf',['<svg aria-label="1.1.1.1: 45/100"></svg>\\n200']);
        };
        function complete() {
            while(scoreJob) { $.NSThread.sleepForTimeInterval(0.05);pollPurity(now()); }
            update();
        }
        urls=[];
        ui.purity.performClick(null);complete();
        if(urls.length!==1 || purityText!=='45 / 100') throw Error('dashboard score '+purityText);
        urls=[];
        g.next=now()-1;
        ui.purity.performClick(null);
        if(!scoreJob || scoreJob.p || urls.length) throw Error('wait for refresh');
        g.value.ip=address('2606:4700::1111');
        g.next=now()+120;
        complete();
        if(urls.length!==2 || purityText!=='IPv4 45/100' || scoreIp!==g.value.ip) throw Error('alternate '+purityText);
        urls=[];
        ui.purity.performClick(null);
        g.value.ip='8.8.8.8';
        complete();
        if(urls.length!==1 || purityText!=='请重新查询') throw Error('address change');
        g.value.ip='9.9.9.9';
        urls=[];
        fetch=function(url) {
            urls.push(url);
            if(url==='https://iprisk.top/badge/9.9.9.9')
                return launch('/usr/bin/printf',['<svg role="img"><title>9.9.9.9 — 检测中…</title></svg>\\n200']);
            if(url==='https://iprisk.top/ip/9.9.9.9?lang=zh') return realFetch(url);
            throw Error('unexpected request');
        };
        ui.purity.performClick(null);complete();
        if(urls.length!==2 || !/^\d+ \/ 100$/.test(purityText)) throw Error('report fallback '+purityText);
        g.enabled=g.auto=false;
        cancel();
        if(scoreJob || scoreIp || purityText!=='未查询') throw Error('stale');
        if(watcher && running(watcher)) watcher.task.terminate;
        return 'IPRisk official example '+sample+' / manual, shared exit, IPv4, stale exit OK';
"""
assert '        preferences();' in source
with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
    file = Path(tmp) / "test.js"
    file.write_text(source.replace('        preferences();', harness))
    subprocess.run(['/usr/bin/osascript','-l','JavaScript',file,'--render'],
                   env=dict(os.environ,MONOGUARD_BUNDLE=str(app)),check=True, timeout=35)

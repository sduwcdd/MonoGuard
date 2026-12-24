"""Run next to the unpacked app. Real Cocoa actions; no real authorization, network or time changes."""
import os
import subprocess
import tempfile
from pathlib import Path

app = Path("MonoGuard.app").resolve()
source = (app / "Contents/Resources/MonoGuard.js").read_text()
# Keep the real GUI and tick handlers. Never run the privileged script in this test.
gate = "launch('/usr/bin/osascript',['-e',script])"
assert source.count(gate) == 1
source = source.replace(gate, "promptFixture(script)")
source = source.replace("            if(testing) return;\n            if(id===19)", "            if(id===19)")
source = source.replace("    watch();\n    tick();", "    tick();")
harness = r"""
        var snapshotProxy='<dictionary> {\n  HTTPSEnable : 1\n  HTTPSProxy : localhost\n  HTTPSPort : 8118\n}';
        var zone='Asia/Shanghai', targetZone='America/New_York', requests=0, mistakes=0;
        alert=function(){return true;};
        local=function(){return {proxy:snapshotProxy,link:'online',zone:zone,http:true,socks:true};};
        fetch=function(){throw Error('unexpected network');};
        var promptFixture=function(script) {
            requests++;
            if(script.indexOf('with administrator privileges')<0 || script.indexOf('wait_zone '+targetZone+' || exit 47')<0 ||
               script.indexOf('/usr/sbin/systemsetup -settimezone '+targetZone)<0) mistakes++;
            return launch('/bin/cat',[],null,true);
        }
        function seed() {
            last=local();g.enabled=true;g.observe(last.link,now());
            g.value={ip:'1.1.1.1',country:'US',zone:targetZone};g.next=now()+120;
            next=0;update();
        }
        function check(pass,msg){ if(!pass) throw Error(msg+' requests='+requests+' '+feedback); }
        function start() {
            if(g.auto) { g.enabled=false;ui.auto.performClick(null); }
            seed();
            ui.auto.performClick(null);
            check(g.auto && write && !write.revoked && !ui.shortcut4.enabled,'toggle');
        }
        function complete(status) {
            send(write.p.input,status || "OK");
            write.p.input.closeFile;write.p.task.waitUntilExit;
            next=0;tick();
            check(!write && !mistakes,'finish');
        }
        try {
            check(systemZone('Asia/Kolkata')==='Asia/Calcutta' && systemZone('Etc/UTC')==='GMT' &&
                systemZone('US/Eastern')==='America/New_York','aliases');
            start();
            var held=write;
            for(var j=0;j<3;j++) {event=true;tick();ui.refresh.performClick(null);}
            check(requests===1 && held===write && !write.revoked && fm.fileExistsAtPath(held.dir),'duplicate');
            zone=targetZone;complete();
            check(g.auto && requests===1 && last.zone===targetZone,'accepted');
            zone='Asia/Shanghai';next=0;tick();
            check(g.auto && g.enabled && requests===1,'system rollback');
            start();complete();
            check(g.auto && requests===2,'failed readback');
            start();snapshotProxy+='\n';event=true;tick();
            check(write && write.revoked && g.auto && !fm.fileExistsAtPath(write.dir),'network change');
            ui.refresh.performClick(null);
            check(requests===3,'re-prompt after cancel');
            seed();complete();
            start();write.expiry=now()-1;next=0;tick();
            check(!write.revoked && g.auto,'deadline during readback');
            zone=targetZone;complete();
            check(g.auto && feedback==='系统时区已更新','late success');
            zone='Asia/Shanghai';next=0;tick();
            start();write.expiry=now()-9;tick();
            check(write && write.revoked && g.auto,'expired');
            seed();complete();
            start();ui.auto.performClick(null);
            check(write && write.revoked && !g.auto,'disable');
            seed();complete();
            start();complete('ERR:41');
            check(requests===7 && g.auto && feedback.indexOf('代理状态已变化')===0,'proxy guard');
            start();complete('ERR:-128');
            check(requests===8 && g.auto && feedback.indexOf('已取消系统授权')===0,'denied');
            start();complete('ERR:47');
            check(requests===9 && g.auto && feedback.indexOf('时区未生效，请检查自动设置')===0,'late timezone');
            for(var k=0;k<5;k++){next=0;tick();}
            check(g.auto && g.enabled && requests===9 && !write,'no repeat dialog');
            nextAudit=next=0;
            diagnostics=function(){throw Error('temporary audit');};
            tick();
            check(g.auto && g.enabled && !write && requests===9,'audit isolated');
            return 'Native toggle, refresh, duplicate notification, confirmation, drift, rejection, network change, timeout and disable passed';
        } finally {
            if(write) { optional('/bin/rmdir',[write.dir]); if(running(write.p)) write.p.task.terminate; }
        }
"""
assert '        preferences();' in source and '    watch();\n    tick();' not in source
with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
    script = Path(tmp) / "actions.js"
    script.write_text(source.replace('        preferences();', harness))
    subprocess.run(['/usr/bin/osascript','-l','JavaScript',script,'--render'],
                   env=dict(os.environ, MONOGUARD_BUNDLE=str(app)), check=True, timeout=35)

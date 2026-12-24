"""Run next to a temporary macOS bundle. No login, privilege, browser or timezone changes."""
from pathlib import Path
import os
import subprocess
import tempfile

app = Path("MonoGuard.app").resolve()
source = (app / "Contents/Resources/MonoGuard.js").read_text()
for old,new in [
    ("    watch();\n    tick();","    tick();"),
    ("            if(testing) return;\n            if(id===19)","            if(id===19)"),
    ("        app.activateIgnoringOtherApps(true);\n        window.makeKeyAndOrderFront(null);","        window.orderBack(null);"),
    ("        if(testing) {\n            if(Number(updateButton.tag)", "        if(false) {\n            if(Number(updateButton.tag)"),
    ("try { if(!accepted(a.runModal)) return; }","try { all.performClick(null); }"),
    ("        task.launchPath=path;", """        if(['/usr/bin/osascript','/bin/sh','/usr/bin/sudo','/usr/sbin/systemsetup','/usr/bin/perl','/usr/bin/curl'].includes(path)) throw Error('unexpected launch');
        task.launchPath=path;"""),
]:
    assert source.count(old)==1,old
    source=source.replace(old,new)

harness=r"""
        function check(ok,msg){if(!ok) throw Error(msg);}
        root=argv[1]+'/';defaultsFile=root+'Application Support/MonoGuard/startup.json';
        var savedArgs=argv;
        argv=[];
        try { fault('时区读回不一致');fault('出口查询失败'); }
        finally { argv=savedArgs; }
        var logText=decode(fm.contentsAtPath(root+'Application Support/MonoGuard/follow.log'));
        check(logText.indexOf('时区读回不一致')>=0 && logText.indexOf('出口查询失败')>=0,'fault log');
        beginStartup(startupOptions());
        check(!g.enabled && !g.auto && !lang,'read only');
        local=function(){return {proxy:'test',link:'online',zone:'Asia/Shanghai'};};
        ['quiet','missing','failed','delayed'].forEach(function(phase){
            last=null;next=0;state='pending';
            browser=phase==='delayed'?launch('/bin/cat',[],null,true):
                phase==='failed'?launch('/usr/bin/false',[]):launch('/usr/bin/printf',[phase]);
            if(phase!=='delayed') browser.task.waitUntilExit;
            tick();
            if(phase==='delayed') {
                check(last && state==='pending','delayed start');
                send(browser.input,'quiet');browser.input.closeFile;browser.task.waitUntilExit;tick();
            }
            check(last && !browser && state===(phase==='delayed'?'quiet':phase),'early browser '+phase);
        });
        var checks=0,original=startCheck;
        startCheck=function(){checks++;};
        beginStartup({version:1,checks:true});
        check(checks===1 && g.enabled && purityConsent && scoreAtStart && !g.auto && !job && !scoreJob,'extra checks');
        var calls=0;
        local=function(){return {proxy:'test',link:'online',zone:'Asia/Shanghai'};};
        fetch=function(url){
            check(url==='https://iprisk.top/badge/1.1.1.1','unexpected request');
            calls++;
            return launch('/usr/bin/printf',['<svg aria-label="1.1.1.1: 45/100"></svg>\\n200']);
        };
        last=local();g.observe('online',now());
        g.value={ip:'1.1.1.1',country:'US',zone:'America/New_York'};g.next=now()+120;
        next=0;tick();
        if(scoreJob) scoreJob.p.task.waitUntilExit;
        next=0;tick();next=0;tick();
        check(calls===1 && checks===1 && !scoreAtStart && !scoreJob && purityText==='45 / 100','startup runs once');
        clearPurity();purityConsent=false;startCheck=original;
        var settings={version:1,follow:true,profile:{name:'Profile 1',browser:'Chrome',others:[{name:'Profile 3'}]}};
        saveStartup(settings);
        beginStartup(startupOptions());
        check(g.enabled && !g.auto && followLang && lang.path===root+'Application Support/Google/Chrome/Profile 1/Preferences','missing permission');
        persistent=true;beginStartup(startupOptions());
        check(g.auto,'restore');
        login=root+'LaunchAgents/test.plist';flag=root+'Application Support/MonoGuard/test-flag';
        var prompts=0;
        alert=function(text,confirm){if(confirm) prompts++;return !!confirm;};
        ui.settings.performClick(null);
        var savedStartup=startupOptions();
        check(prompts===1 && savedStartup.follow && savedStartup.checks && savedStartup.profile.name==='Profile 1' && startupProfile(savedStartup.profile).others[0].name==='Profile 3' &&
            existingLogin(login)===bundle && fm.fileExistsAtPath(flag) && trayOnClose,'enable all');
        var bad=false;
        try {startupProfile({browser:'Chrome',name:'../Default'});} catch(e){bad=true;}
        check(bad,'profile boundary');
        var zones=ObjC.deepUnwrap($.NSTimeZone.knownTimeZoneNames).filter(function(z){return z.indexOf('/')>0;});
        zones.push('GMT','UTC');
        check(zones.length>200,'zone list');
        var policy=zonePolicy(uid,zones);
        [policy,policyScript(uid,zones,true),policyScript(uid,zones,false)].forEach(function(data,i){
            check($(data).writeToFileAtomicallyEncodingError(root+'input'+i,true,4,null),'write fixture');
        });
        var checked=false;
        local=function(){return {proxy:'test',link:'online',zone:'Asia/Shanghai'};};
        last=local();g.observe('online',now());g.value={zone:'America/New_York',country:'US'};g.next=now()+120;
        var orig=launch;
        launch=function(path,args,input,keep) {
            if(path==='/bin/sh'){
                check(args[1].includes('/usr/bin/sudo -n -k -- /usr/sbin/systemsetup -settimezone America/New_York') &&
                    args[1].includes('exit 41') && args[1].includes('wait_zone'),'restricted command');
                checked=true;
                return orig('/usr/bin/printf',['ERR:46']);
            }
            return orig(path,args,input,keep);
        };
        apply(g.value.zone,false);
        check(checked && write.silent,'no prompt');
        write.p.task.waitUntilExit;finishWrite();
        check(g.auto && !write && feedback.indexOf('授权')>=0,'fail closed');
        check(retry && !retry.manual && retry.count===1 && retry.at>now(),'silent retry');
        next=0;tick();check(!write,'early retry');
        retry.at=next=0;tick();check(write && write.silent,'second attempt');
        write.p.task.waitUntilExit;finishWrite();
        check(retry.count===2 && retry.at-now()>55,'backoff');
        retry.at=next=0;tick();write.p.task.waitUntilExit;finishWrite();
        check(retry.at===Infinity && g.auto && g.enabled,'retry cap');
        local=function(){return {proxy:'test',link:'online',zone:'America/New_York'};};
        next=0;tick();check(!retry && !write && g.auto,'late recovery');
        launch=orig;g.auto=true;
        window.alphaValue=0;
        window.orderBack(null);
        trayOnClose=true;
        for(var i=0;i<3;i++){
            window.performClose(null);
            check(tray && !window.visible && g.auto,'hide');
            if(i===0) tray.button.performClick(null);
            else if(i===1) delegate.applicationShouldHandleReopenHasVisibleWindows(app,false);
            else app.sendActionToFrom('action:',delegate,trayMenu().itemAtIndex(0));
            check(!tray && window.visible && g.auto,'reopen '+i);
        }
        window.orderOut(null);
        return 'Mac startup, restricted timezone request and window restoration passed';
"""
assert source.count('        preferences();')==1
with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
    folder=Path(tmp).resolve()
    test=folder/'test.js'
    test.write_text(source.replace('        preferences();',harness))
    result=subprocess.run(['/usr/bin/osascript','-l','JavaScript',test,'--render',folder],
                          env=dict(os.environ,MONOGUARD_BUNDLE=str(app)),check=True,text=True,stdout=subprocess.PIPE,timeout=25)
    assert 'window restoration passed' in result.stdout
    print(result.stdout.strip())
    subprocess.run(['/usr/sbin/visudo','-cf',folder/'input0'],check=True)
    for name in ('input1','input2'):
        subprocess.run(['/bin/sh','-n',folder/name],check=True)
    # Exercise the scripts against a private include directory. No sudo or privileged operations.
    import json
    rules=folder/'sudoers.d'
    rules.mkdir(mode=0o755)
    rules.chmod(0o755)
    master=folder/'master'
    master.write_text('@includedir '+str(rules)+'\n')
    uid=os.getuid()
    policy=rules/f'monoguard_timezone_{uid}'
    assert uid>=501 and str(folder).startswith('/private/') and ' ' not in str(folder)
    def run_policy(n):
        src=(folder/f'input{n}').read_text()
        quoted=subprocess.check_output(['/usr/bin/osascript','-e','return '+json.dumps(src)],text=True)
        assert quoted.rstrip('\n')==src.rstrip('\n')
        src=src.replace('d=/private/etc/sudoers.d','d='+str(rules)).replace(' = 0:',f' = {uid}:')
        src=src.replace('/usr/sbin/chown root:wheel "$t"',':')
        src=src.replace('visudo -cq\n','visudo -cqf '+str(master)+'\n').replace('visudo -c 2>', 'visudo -cf '+str(master)+' 2>')
        assert '/private/etc' not in src and '/usr/sbin/chown' not in src and '/usr/bin/sudo ' not in src
        return subprocess.run(['/bin/sh','-c',src],stdin=subprocess.DEVNULL,capture_output=True,timeout=12).returncode
    assert run_policy(1)==0 and policy.read_bytes()==(folder/'input0').read_bytes()
    assert run_policy(1)==52
    assert run_policy(2)==0 and not policy.exists()
    master.write_text('# no includes\n')
    assert run_policy(1)==53 and not policy.exists()
    policy.write_text('unrelated\n')
    policy.chmod(0o440)
    assert run_policy(2)!=0 and policy.read_text()=='unrelated\n'
    print('Policy syntax, quoting, isolated add, conflict, rollback and removal passed')

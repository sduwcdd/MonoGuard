"""Run inside a temporary unpacked macOS release. No system writes or live browser data."""
import os
import subprocess
import tempfile
from pathlib import Path

app = Path('MonoGuard.app').resolve()
source = (app / 'Contents/Resources/MonoGuard.js').read_text()
for original, replacement in [
    ("launch('/usr/bin/osascript',['-e',script])", "forbidden()"),
    ("    watch();\n    tick();", "    tick();"),
    ("            if(testing) return;\n            if(id===19)", "            if(id===19)"),
    ("if(!lang || testing) return;", "if(!lang) return;"),
    ("var base=ObjC.unwrap($.NSHomeDirectory())+'/Library/Application Support/';", "var base=argv[1]+'/';"),
    ("var answer=Number(a.runModal);", "all.state=useAll?1:0;var answer=choose(select);"),
    ("return Number(panel.runModal)===1?ObjC.unwrap(panel.URL.path):null;", "return selectFolder(panel);"),
]:
    assert source.count(original) == 1, original
    source = source.replace(original, replacement)

harness = r"""
        var useAll=false,busy=true, approve=false, reply=1001, index=1, count, failures=0, network=0, prompts=0;
        var folder=argv[1]+'/Google/Chrome';
        var selectFolder=function(panel){
            check(panel.canChooseDirectories && !panel.canChooseFiles,'folder settings');
            prompts++;
            if(prompts===1) return null;
            if(prompts===2) return argv[1]+'/unrelated';
            cmd('/bin/chmod',['700',folder]);
            return folder;
        }
        alert=function(text,confirm){ if(!confirm) failures++; return text.indexOf('文件夹')>=0 || approve; };
        browserOpen=function(){return busy;};
        fetch=function(){network++;throw Error('unexpected network');};
        local=function(){return {link:'online',proxy:'test',http:true,socks:true,zone:'America/New_York'};};
        last=local();g.observe('online',now());
        function check(value,msg){ if(!value) throw Error(msg+' '+langMessage+' '+feedback); }
        var choose=function(select){
            if(reply===-1) throw Error('modal failure');
            count=Number(select.numberOfItems);
            select.selectItemAtIndex(index);
            return reply;
        }
        function click(code,i){
            reply=code;index=i;
            ui.shortcut14.performClick(null);
        }
        g.enabled=g.auto=true;g.value={ip:'1.1.1.1',country:'US',zone:last.zone};g.next=now()+120;
        var initial=g.value;
        click(1001,1);
        check(prompts===1 && g.auto && g.value===initial && !lang && !network,'cancel denied folder');
        click(1001,1);
        check(prompts===2 && failures===1 && g.auto && g.value===initial && !lang && !network,'reject wrong folder');
        failures=0;click(1000,1);
        check(prompts===3 && count===2 && g.auto && g.value===initial && !lang && !network,'recover denied folder');
        g.auto=g.enabled=false;g.reset();
        click(1001,1);
        check(!lang && !g.enabled,'decline');
        approve=true;click(1001,1);
        check(g.enabled && !g.auto && followLang && lang.name==='Profile 1' && langMessage==='等待核验出口','activate');
        click(1001,0);
        check(count===2 && lang.name==='Default','change before write');
        g.value={ip:'1.1.1.1',country:'US',zone:last.zone};g.next=now()+120;
        var result=g.value,version=g.version;
        ui.auto.performClick(null);
        check(g.auto && !write && Number(ui.auto.state)===1 && Number(ui.track.fillColor.blueComponent)>0.99,'switch');
        click(-1,0);
        check(failures===1 && lang && g.auto && g.version===version && g.value===result && !job,'isolate error');
        click(1000,1);
        check(lang.name==='Default' && g.auto,'cancel');
        click(1001,1);
        check(lang.name==='Profile 1' && !fm.fileExistsAtPath(lang.backup) && langMessage.indexOf('⌘Q')>=0,'pending quit');
        var path=lang.path,backup=lang.backup;
        var realLanguage=setLanguages;
        setLanguages=function(){throw Error('temporary read failure');};
        busy=false;tick();
        check(lang && followLang && g.auto && g.enabled && !langPaused && !fm.fileExistsAtPath(backup),'transient failure');
        setLanguages=realLanguage;next=0;tick();
        check(fm.fileExistsAtPath(backup) && decode(fm.contentsAtPath(path)).indexOf('en-US')>=0,'apply');
        busy=true;click(1002,0);
        check(count===1 && lang && !followLang && fm.fileExistsAtPath(backup),'pending restore');
        busy=false;tick();
        check(!lang && !fm.fileExistsAtPath(backup) && g.auto && g.version===version && g.value===result && !network,'restore');
        click(1001,0);
        check(count===2 && followLang && g.auto,'reselect');
        click(1002,0);
        check(g.auto && !lang && !network && failures===1 && g.value===result,'off');
        useAll=true;click(1001,0);
        check(members(lang).length===2 && members(lang).every(function(p) {
            return fm.fileExistsAtPath(p.backup) && decode(fm.contentsAtPath(p.path)).indexOf('en-US')>=0;
        }),'apply both');
        var saved=members(lang);
        click(1002,0);
        check(!lang && saved.every(function(p) {
            return !fm.fileExistsAtPath(p.backup) && decode(fm.contentsAtPath(p.path)).indexOf('en-US')<0;
        }),'restore both');
        return 'Mac language UI passed';
"""
assert source.count('        preferences();') == 1
with tempfile.TemporaryDirectory(dir=Path.cwd()) as d:
    fixture = '{"intl":{"selected_languages":"zh-CN"}}'
    for name in ('Default','Profile 1'):
        profile = Path(d)/'Google/Chrome'/name
        profile.mkdir(parents=True)
        (profile/'Preferences').write_text(fixture)
    test = Path(d)/'ui.js'
    test.write_text(source.replace('        preferences();', harness))
    chrome = Path(d)/'Google/Chrome'
    chrome.chmod(0)
    try:
        result = subprocess.run(['/usr/bin/osascript','-l','JavaScript',test,'--render',d],
                                env=dict(os.environ,MONOGUARD_BUNDLE=str(app)),text=True,
                                stdout=subprocess.PIPE,check=True,timeout=30)
    finally:
        chrome.chmod(0o700)
    assert result.stdout.strip() == 'Mac language UI passed'
    assert all(p.read_text() == fixture for p in Path(d).glob('Google/Chrome/*/Preferences'))
    print(result.stdout.strip())

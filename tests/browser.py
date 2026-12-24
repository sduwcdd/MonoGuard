"""Real Chromium, disposable profiles. All browser traffic is pointed at a closed loopback port."""
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from tempfile import TemporaryDirectory
from threading import Thread
import json, os, subprocess, socket, sys

mac=sys.platform=="darwin"

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        if self.path=="/":
            self.server.language=self.headers.get('Accept-Language')
        self.send_response(200)
        self.send_header('Content-Type','text/html')
        self.end_headers()
        self.wfile.write(b'<body><script>document.body.textContent=navigator.language</script></body>')

def observe(exe,root,expected,port):
    server.language=None
    cmd=[str(exe),"--headless=new","--no-first-run","--no-default-browser-check","--disable-background-networking",
         "--disable-component-update","--disable-sync","--disable-default-apps","--disable-extensions",
         "--disable-quic","--disable-domain-reliability","--disable-breakpad","--disable-gpu",
         "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1","--proxy-server=http://127.0.0.1:"+str(port),
         "--profile-directory=Profile 1","--proxy-bypass-list=127.0.0.1","--user-data-dir="+str(root),"--dump-dom",
         "http://127.0.0.1:"+str(server.server_port)+"/"]
    if mac:
        cmd.insert(1,"--use-mock-keychain")
    r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=35,check=True,
                     creationflags=0 if mac else subprocess.CREATE_NO_WINDOW)
    if (root/'language-check.html').exists():
        offline=subprocess.run(cmd[:-1]+[(root/'language-check.html').as_uri()],stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,timeout=35,check=True,creationflags=0 if mac else subprocess.CREATE_NO_WINDOW)
        assert ('id="primary">'+expected+'</strong>').encode() in offline.stdout
    pair=json.loads((root/'Profile 1/Preferences').read_bytes()).get('intl',{})
    print(exe.name,expected,server.language,r.stdout[:100],pair.get("accept_languages"),pair.get("selected_languages"),flush=True)
    assert server.language and server.language.split(',')[0]==expected and ('<body>'+expected+'</body>').encode() in r.stdout

with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server,socket.socket() as closed:
    closed.bind(('127.0.0.1',0))
    Thread(target=server.serve_forever,daemon=True).start()
    browsers=[Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")] if mac else [Path(os.environ["ProgramFiles"])/"Google/Chrome/Application/chrome.exe",
                Path(os.environ["ProgramFiles(x86)"])/"Microsoft/Edge/Application/msedge.exe"]
    cases=[(b,s) for b in browsers for s in (['selected','selected-account','legacy'] if mac or b.name=='chrome.exe' else ['legacy'])]
    for exe,case in cases:
        if not exe.exists():
            if mac: raise FileNotFoundError(exe)
            continue
        with TemporaryDirectory(dir=Path.cwd() if mac else Path(".tmp").absolute(),ignore_cleanup_errors=True) as name:
            root=Path(name)
            (root/"Profile 1").mkdir()
            (root/"Local State").write_text(json.dumps({"intl":{"app_locale":"zh-CN"}}),encoding="utf8")
            pref=root/'Profile 1/Preferences'
            zh={"accept_languages":"zh-CN","selected_languages":"zh-CN"}
            us={"accept_languages":"en-US,en,zh-CN,zh","selected_languages":"en-US,en,zh-CN,zh"}
            # Chrome 159 reads the account copy even when the local copy is already English.
            data={"intl":zh}
            if case.startswith("selected"):
                data={"intl":{"selected_languages":"zh-CN"}}
                if case=="selected-account": data["account_values"]={"intl":zh}
            elif mac or exe.name=="chrome.exe":
                data={"intl":us,"account_values":{"intl":zh}}
                (root/"backup.json").write_text(json.dumps(["zh-CN","zh-CN"] if mac else {"Accept":"zh-CN","Selected":"zh-CN"}),encoding="utf8")
            if mac:
                resources=Path("MonoGuard.app/Contents/Resources")
                (root/"language-check.html").write_bytes((resources/"language-check.html").read_bytes())
                test=root/"mac.js"
                test.write_text((resources/"MonoGuard.js").read_text().replace("    function tick() {", """
    return setLanguages(argv[0],argv[1],argv[2]==='us',function(){return false;},['zh-CN','zh-CN']);
    function tick() {"""))
            pref.write_text(json.dumps(data),encoding="utf8")
            for phase,expected in [('before','zh-CN'),('us','en-US'),('restore','zh-CN')]:
                if phase=='us' and case.startswith("selected"):
                    # The baseline browser run may create a field missing from the user's profile.
                    pref.write_text(json.dumps(data),encoding="utf8")
                if phase!='before':
                    command=['/usr/bin/osascript','-l','JavaScript',test,pref,root/'backup.json',phase] if mac else ['dotnet','tests/bin/Release/net8.0-windows/Tests.dll','--profile',name,phase]
                    subprocess.run(command,check=True)
                observe(exe,root,expected,closed.getsockname()[1])
                actual=json.loads(pref.read_bytes())
                if "account_values" in data:
                    assert actual["account_values"]["intl"]["accept_languages"].split(",")[0]==expected
            assert not (root/"backup.json").exists()
    server.shutdown()

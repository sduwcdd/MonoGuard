"""Run beside the unpacked app and its ZIP on macOS. Only replace a disposable copy."""
import hashlib
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

app = Path("MonoGuard.app").resolve()
archive = Path(sys.argv[1]).resolve()
source = (app / "Contents/Resources/MonoGuard.js").read_text()
version = plistlib.loads((app / "Contents/Info.plist").read_bytes())["CFBundleShortVersionString"]
key = "    function installRelease(release) {"
assert source.count(key) == 1
# Replace only the HTTPS transport in this test. Exercise the actual JXA bundle checks and swap.
test = r"""
    if (argv[0]==='--package-test') {
        var invoke=launch, candidate={url:'https://example.invalid/',size:Number(argv[2]),version:argv[3],hash:'bad'};
        launch=function(path,args,input,keep) {
            if(path!=='/usr/bin/curl') return invoke(path,args,input,keep);
            if(!fm.copyItemAtPathToPathError(argv[1],args[args.indexOf('--output')+1],null)) throw Error('copy');
            return invoke('/usr/bin/printf',['200']);
        };
        try {installRelease(candidate);throw Error('accepted mismatch');}
        catch(e) {if(e.message!=='digest') throw e;}
        if(!fm.fileExistsAtPath(bundle+'/old')) throw Error('lost old app');
        candidate.hash=argv[4];
        installRelease(candidate);
        return 'macOS package verification, rejection, install and backup passed';
    }
"""
with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
    root = Path(tmp)
    copied = root / "MonoGuard.app"
    shutil.copytree(app, copied)
    (copied / "old").touch()
    script = root / "test.js"
    script.write_text(source.replace(key, test + key))
    subprocess.run(["/usr/bin/osascript", "-l", "JavaScript", script, "--package-test", archive,
                    str(archive.stat().st_size), version, hashlib.sha256(archive.read_bytes()).hexdigest()],
                   env=dict(os.environ, MONOGUARD_BUNDLE=str(copied)), check=True, timeout=20)
    assert not (copied / "old").exists() and (copied / "Contents/MacOS/MonoGuard").is_file()
    assert len(list(root.glob("MonoGuard-backup.*/previous.app/old"))) == 1

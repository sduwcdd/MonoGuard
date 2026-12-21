"""Run only in a temporary workspace on macOS against the unpacked app."""
import subprocess, tempfile
from pathlib import Path

src=Path("MonoGuard.app/Contents/Resources/MonoGuard.js").read_text()
with tempfile.TemporaryDirectory(dir=Path.cwd()) as d:
    p=Path(d)
    pref=p/'Preferences'
    backup=p/'language.json'
    fixture='{"intl":{"accept_languages":"zh-CN","selected_languages":"zh-CN","app_locale":"zh"},"number":12345678901234567890}'
    test=p/'LanguageTest.js'
    pref.write_text(fixture)
    test.write_text(src.replace('    function tick() {',"""
    return setLanguages(argv[0],argv[1],argv[2]==='us',function(){return argv[3]==='busy';},argv[3]==='approved'?[null,'zh-CN']:null);
    function tick() {"""))
    def run(mode,busy='idle'):
        subprocess.run(['/usr/bin/osascript','-l','JavaScript',test,pref,backup,mode,busy],check=True)
    run('us','busy')
    assert not backup.exists() and pref.read_text()==fixture
    run('us')
    assert backup.exists() and 'en-US,en,zh-CN,zh' in pref.read_text()
    run('off')
    assert not backup.exists() and pref.read_text()==fixture
    run('us')
    pref.write_text(fixture.replace('zh-CN','fr-FR'))
    run('off')
    assert 'fr-FR' in pref.read_text()
    backup.unlink()
    dual='{"account_values":{"intl":{"selected_languages":"zh-CN"}},'+fixture[1:]
    pref.write_text(dual)
    run('us')
    assert not backup.exists() and pref.read_text()==dual
    run('us','approved')
    assert backup.exists() and pref.read_text().count('en-US,en,zh-CN,zh')==3
    run('off')
    assert not backup.exists() and pref.read_text()==dual
    for raw in ('{"intl":{"selected_languages":"zh-CN"}}', dual.replace('"accept_languages":"zh-CN",','')):
        pref.write_text(raw)
        run('us','approved')
        assert backup.exists() and 'en-US,en,zh-CN,zh' in pref.read_text()
        run('off')
        assert not backup.exists() and pref.read_text()==raw
    print('Mac isolated preference checks passed')

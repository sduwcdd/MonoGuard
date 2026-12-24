"""Reproducible archive layouts. Never include local profiles, logs, or build caches."""
import hashlib
import plistlib
import zipfile
from xml.etree import ElementTree
from pathlib import Path

dist = Path("dist/0.6.6")
readme = Path("README.md")
checksums = []


def pack(name, files):
    dest = dist / ("MonoGuard-0.6.6-" + name + ".zip")
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        z.write(readme, "README.md")
        for path, member in files:
            if name == "macOS":
                info = zipfile.ZipInfo(member)
                info.create_system = 3
                info.external_attr = (0o100755 if "/MacOS/" in member else 0o100644) << 16
                z.writestr(info, path.read_bytes() if path.suffix==".icns" else path.read_bytes().replace(b"\r\n", b"\n"), compress_type=zipfile.ZIP_DEFLATED)
            else:
                z.write(path, member)
    with zipfile.ZipFile(dest) as z:
        assert z.testzip() is None
        assert z.read("README.md") == readme.read_bytes()
        if name == "macOS":
            root = "MonoGuard.app/Contents/"
            plist = plistlib.loads(z.read(root + "Info.plist"))
            exe = root + "MacOS/" + plist["CFBundleExecutable"]
            assert z.getinfo(exe).external_attr >> 16 == 0o100755
            assert z.read(root+"Resources/"+plist["CFBundleIconFile"]) == Path("Assets/MonoGuard.icns").read_bytes()
            assert z.read(exe).startswith(b"#!/bin/sh\n")
            assert z.read(root + "Resources/MonoGuard.js") == Path("Mac/MonoGuard.js").read_bytes().replace(b"\r\n",b"\n")
        else:
            assert z.read("MonoGuard.exe")[:2] == b"MZ"
            assert [x for x in z.namelist() if x.endswith(".exe")]==["MonoGuard.exe"]
    checksums.append(hashlib.sha256(dest.read_bytes()).hexdigest() + "  " + dest.name)
    print(dest, dest.stat().st_size, "bytes, verified")


assert ElementTree.parse("Windows/MonoGuard.csproj").findtext(".//Version")==dist.name
assert plistlib.loads(Path("Mac/Info.plist").read_bytes())["CFBundleShortVersionString"]==dist.name
assert "var currentVersion='"+dist.name+"';" in Path("Mac/MonoGuard.js").read_text(encoding="utf8")
pack("macOS", [(Path("Mac")/path, "MonoGuard.app/Contents/"+member)
               for path,member in [("Info.plist","Info.plist"),("MonoGuard","MacOS/MonoGuard"),
                                   ("MonoGuard.js","Resources/MonoGuard.js"), ("BrowserCheck.pl","Resources/BrowserCheck.pl"),
                                   ("../Assets/language-check.html","Resources/language-check.html"),
                                   ("../Assets/MonoGuard.icns","Resources/MonoGuard.icns")]])
pack("Windows-x64-Lite", [(dist/"WindowsLite/MonoGuard.exe","MonoGuard.exe")])
pack("Windows-x64", [(dist/"Windows/MonoGuard.exe","MonoGuard.exe")])
(dist/"SHA256SUMS.txt").write_text("\n".join(checksums)+"\n", encoding="ascii")

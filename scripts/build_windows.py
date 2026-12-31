"""Build and smoke-test the official Windows x64 ONEDIR portable distribution.

Run with a clean Windows CPython 3.12 x64 venv and requirements-build.txt.
No onefile temporary extraction or runtime pip installation is used.
"""
from __future__ import annotations

import argparse
import importlib.metadata as metadata
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

from build_release import ROOT, app_version, build, build_portable
from make_icon import make_icon, verify_embedded
from packaging.requirements import Requirement

PINS={"pywebview":"6.2.1","PyYAML":"6.0.5","PyInstaller":"6.22.3","pythonnet":"3.2.1","h2":"4.4.1","hpack":"4.2.0","hyperframe":"6.2.1"}


def validate_environment():
    if os.name!="nt" or sys.version_info[:2]!=(3,12) or platform.machine().lower() not in ("amd64","x86_64") or sys.maxsize<2**32:
        raise SystemExit("Windows x64 and stable CPython 3.12 are required for native builds.")
    if sys.version_info.releaselevel!="final":raise SystemExit("Use stable CPython 3.12, not a prerelease.")
    for name,pin in PINS.items():
        try:actual=metadata.version(name)
        except metadata.PackageNotFoundError:raise SystemExit(f"Install build dependency {name}=={pin}")
        if actual!=pin:raise SystemExit(f"Expected {name}=={pin}; found {actual}")


def distributions():
    """Only build/runtime dependency closure, metadata markers evaluated locally."""
    queue=list(PINS);seen=set()
    while queue:
        name=queue.pop(0)
        key=name.lower().replace("_","-")
        if key in seen:continue
        seen.add(key)
        try:dist=metadata.distribution(name)
        except metadata.PackageNotFoundError:continue
        yield dist
        for line in dist.requires or ():
            try:
                req=Requirement(line)
                if req.marker is None or req.marker.evaluate({"extra":""}):
                    queue.append(req.name)
            except Exception:
                continue


def make_notices(folder):
    """Bundle actual installed package license/notice texts and CPython license."""
    folder.mkdir()
    blocks=["SmartRoute Windows portable distribution — third-party notices",
            "The following licenses/notices and declarations are taken from the official installed package distributions.",
            "Microsoft WebView2 Runtime is NOT bundled. The WebView2 SDK/loader supplied by pywebview is used with the separately installed Evergreen Runtime.",
            "Microsoft SDK/runtime information: https://learn.microsoft.com/microsoft-edge/webview2/concepts/distribution",
            "Microsoft WebView2 SDK packages: https://www.nuget.org/packages/Microsoft.Web.WebView2/",
            "Mihomo and Xray are NOT bundled; they remain separate, verified official downloads in the application."]
    python_license=None
    for base in (Path(sys.base_prefix),Path(sys.prefix)):
        for name in ("LICENSE.txt","LICENSE","LICENSE.md"):
            path=base/name
            if path.is_file():python_license=path;break
        if python_license:break
    if not python_license:raise RuntimeError("The official CPython LICENSE.txt is missing from this build environment.")
    blocks.append(f"\n=== CPython {platform.python_version()} ===\n{python_license.read_text(encoding='utf-8',errors='replace')}")
    for dist in sorted(distributions(),key=lambda d:(d.metadata.get("Name") or "").lower()):
        name=dist.metadata.get("Name") or "Unknown distribution"
        declaration=dist.metadata.get("License-Expression") or dist.metadata.get("License") or "See package metadata/license files"
        info=[f"\n=== {name} {dist.version} ===", "License declaration: "+str(declaration)]
        for url in dist.metadata.get_all("Project-URL") or ():
            info.append(str(url))
        captured=set()
        for rel in dist.files or ():
            basename=rel.name.lower()
            if not (basename.startswith(("license","licence","copying","notice","copyright")) or "licenses" in [x.lower() for x in rel.parts]):continue
            if basename.endswith((".dll",".exe",".py",".pyc",".pyd")):continue
            actual=Path(dist.locate_file(rel))
            try:
                if not actual.is_file() or actual.stat().st_size>2*1024*1024:continue
                raw=actual.read_bytes()
                if b"\0" in raw:continue
                from hashlib import sha256
                digest=sha256(raw).digest()
                if digest in captured:continue
                captured.add(digest)
                info.append(f"--- {rel.as_posix()} ---\n"+raw.decode("utf-8",errors="replace"))
            except OSError:continue
        blocks.append("\n".join(info))
    (folder/"THIRD_PARTY_NOTICES.txt").write_text("\n\n".join(blocks)+"\n",encoding="utf-8")
    return folder


def build_windows(out):
    validate_environment()
    version=app_version()
    out=Path(out).resolve()
    out.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sr-native-") as work:
        work=Path(work);dist=work/"dist";notices=make_notices(work/"notices")
        icon=make_icon(work/"SmartRoute.ico")
        manifest=work/"SmartRoute-release.json"
        manifest.write_text(json.dumps({"schema":1,"layout":"portable","version":version,"python":"3.12","arch":"x64"}),encoding="utf-8")
        # Separate sidecar preserves the exact v1 release manifest accepted by
        # already-installed portable updaters. Both are covered by the ZIP SHA.
        live_manifest=work/"SmartRoute-live-ui.json"
        live_manifest.write_text(json.dumps({"schema":1,"layout":"session-owner","ui_version":version,
            "session_protocol":1,"owner_api":1,"ui_only_compatible":True}),encoding="utf-8")
        webview_spec=importlib.util.find_spec("webview")
        if webview_spec is None or not webview_spec.submodule_search_locations:raise RuntimeError("pywebview package missing")
        webview_dir=Path(next(iter(webview_spec.submodule_search_locations)))
        command=[sys.executable,"-m","PyInstaller","--noconfirm","--clean","--onedir","--windowed","--noupx",
            "--name","SmartRoute","--icon",str(icon),"--contents-directory","_internal","--distpath",str(dist),
            "--workpath",str(work/"build"),"--specpath",str(work),
            "--add-data",f"{ROOT/'web'}:web",
            "--add-data",f"{manifest}:.",
            "--add-data",f"{live_manifest}:.",
            "--add-data",f"{notices}:third_party_notices",
            "--collect-data","webview",
            # Managed interop DLLs and all WebView2Loader architecture directories
            # are package data, not the WebView2 Runtime itself.
            "--add-data",f"{webview_dir/'lib'}:webview/lib",
            "--hidden-import","webview.platforms.winforms",
            "--hidden-import","webview.platforms.edgechromium",
            "--hidden-import","clr",
            "--collect-all","pythonnet","--collect-all","clr_loader",
            "--copy-metadata","pywebview","--copy-metadata","PyYAML",
            "--copy-metadata","pythonnet","--copy-metadata","clr-loader",
            "--copy-metadata","h2","--copy-metadata","hpack","--copy-metadata","hyperframe",
        ]
        for module in ("PyQt5","PyQt6","PySide2","PySide6","gi","cefpython3","objc","tkinter"):
            command.extend(("--exclude-module",module))
        command.append(str(ROOT/"desktop.py"))
        subprocess.run(command,check=True,cwd=ROOT)
        native=dist/"SmartRoute";exe=native/"SmartRoute.exe"
        if not exe.is_file() or not (native/"_internal").is_dir():
            raise RuntimeError("PyInstaller did not produce the expected ONEDIR package")
        verify_embedded(exe,icon)
        print("Custom SmartRoute multi-size icon verified in EXE resources.")
        # Exercise the actual built executable, without a window or persistent data.
        test_env=os.environ.copy()
        local=work/"selftest-local";local.mkdir()
        test_env["LOCALAPPDATA"]=str(local)
        result=subprocess.run([str(exe),"--self-test"],cwd=native,env=test_env,timeout=120)
        if result.returncode:
            raise RuntimeError(f"Frozen SmartRoute --self-test failed with exit code {result.returncode}")
        if (native/"data").exists() or (local/"SmartRoute").exists():
            raise RuntimeError("Frozen self-test unexpectedly created persistent application data")
        print("Frozen SmartRoute --self-test passed.")
        # Test the actual windowed executable's inherited private IPC handles,
        # exact process identity and GUI lease replacement on Windows. The
        # harness uses only isolated test state, never system TUN or DNS.
        subprocess.run([sys.executable,str(ROOT/"scripts"/"windows_session_smoke.py"),"--native",str(exe)],
                       cwd=ROOT,check=True,timeout=120)
        if (native/"data").exists() or (local/"SmartRoute").exists():
            raise RuntimeError("Frozen session smoke unexpectedly created persistent application data")
        print("Frozen session-owner protocol smoke passed.")
        # The canonical package retains source compatibility for 0.1.2/0.1.3
        # updaters; the new portable updater only needs the clean archive.
        old=build(out,native)
        clean=build_portable(out,native)
        return old,clean


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out",type=Path,default=ROOT/"dist")
    args=p.parse_args()
    build_windows(args.out)

"""Build source-compatible and clean portable release ZIPs with updater limits."""
from pathlib import Path
import argparse, hashlib, re, sys, tempfile, zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from updater import MAX_ASSET,MAX_EXPANDED,MAX_FILE,MAX_ENTRIES,safe_extract,is_reparse

STATIC={"Start.cmd","Setup.cmd","Rollback.cmd","requirements-desktop.txt","requirements-build.txt","README.md","UPGRADE.md","CHANGELOG.md","PROGRESS.md","QA_REPORT.md","QA_REPORT_012.md","UPDATES.md","PORTABLE.md","SECURITY.md","LICENSE","VERSION"}

def app_version():
    m=re.search(r'^APP_VERSION\s*=\s*["\'](\d+\.\d+\.\d+)["\']', (ROOT/"app.py").read_text(encoding="utf-8"),re.M)
    if not m:raise SystemExit("APP_VERSION must be a stable semantic version")
    return m.group(1)

def files():
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or path.is_symlink():continue
        rel=path.relative_to(ROOT)
        if any(part.startswith(".") or part=="__pycache__" for part in rel.parts):continue
        if len(rel.parts)==1 and (rel.name in STATIC or rel.suffix==".py"):
            yield path,rel
        elif rel.parts[0] in ("web","tests") and rel.suffix in (".html",".css",".js",".svg",".png",".py",".cjs",".md"):
            yield path,rel

def native_files(native):
    native=Path(native)
    if not native.is_dir() or is_reparse(native):raise ValueError("Invalid native build directory")
    if set(p.name for p in native.iterdir())!={"SmartRoute.exe","_internal"}:
        raise ValueError("Native directory must contain exactly SmartRoute.exe and _internal")
    for path in sorted(native.rglob("*")):
        if is_reparse(path):raise ValueError("Native distribution must not contain links")
        if path.is_file():yield path,path.relative_to(native)

def _build_zip(out,version,entries,portable=False):
    out.mkdir(parents=True,exist_ok=True)
    name=f"SmartRoute-{version}{'-Portable' if portable else ''}-Windows.zip"
    final=out/name
    entries=list(entries)
    if not 1<=len(entries)<=MAX_ENTRIES:raise ValueError("Archive entry count exceeds updater limits")
    sizes=[p.stat().st_size for p,_ in entries]
    if max(sizes)>MAX_FILE:raise ValueError("File exceeds updater 32 MiB limit")
    if sum(sizes)>MAX_EXPANDED:raise ValueError("Expanded archive exceeds updater 160 MiB limit")
    with tempfile.TemporaryDirectory(prefix="sr-release-",dir=out) as d:
        path=Path(d)/name
        with zipfile.ZipFile(path,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            seen=set()
            for src,rel in entries:
                member="SmartRoute/"+rel.as_posix()
                if member.casefold() in seen:raise ValueError("Duplicate archive path")
                seen.add(member.casefold())
                entry=zipfile.ZipInfo(member,date_time=(2020,1,1,0,0,0))
                entry.compress_type=zipfile.ZIP_DEFLATED
                entry.external_attr=(0o100644<<16)
                z.writestr(entry,src.read_bytes(),compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
        if path.stat().st_size>MAX_ASSET:raise ValueError("Compressed archive exceeds updater 100 MiB limit")
        # Run the actual updater's strict extraction validator before publication.
        safe_extract(path,Path(d)/"verify",version,portable=portable)
        digest=hashlib.sha256(path.read_bytes()).hexdigest()
        path.replace(final)
    (out/(name+".sha256")).write_text(digest+"  "+name+"\n",encoding="ascii")
    print(final)
    return final

def build(out,native=None):
    """Canonical source-compatible ZIP; optionally embeds native/ for old updaters."""
    entries=list(files())
    if native is not None:entries.extend((p,Path("native")/rel) for p,rel in native_files(native))
    return _build_zip(out,app_version(),entries)

def build_portable(out,native):
    return _build_zip(out,app_version(),native_files(native),portable=True)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--version",action="store_true")
    p.add_argument("--out",type=Path,default=ROOT/"dist")
    p.add_argument("--native",type=Path,help="Path to actual SmartRoute onedir build")
    p.add_argument("--portable",action="store_true",help="Package only SmartRoute.exe and _internal")
    a=p.parse_args()
    if a.version:print(app_version())
    elif a.portable:
        if a.native is None:p.error("--portable requires --native")
        build_portable(a.out,a.native)
    else:build(a.out,a.native)

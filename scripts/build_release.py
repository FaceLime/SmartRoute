"""Reproducibly package only public application code/docs, never runtime data."""
from pathlib import Path
import argparse, hashlib, re, zipfile

ROOT=Path(__file__).resolve().parents[1]
STATIC={"Start.cmd","Setup.cmd","Rollback.cmd","requirements-desktop.txt","README.md","UPGRADE.md","CHANGELOG.md","PROGRESS.md","QA_REPORT.md","QA_REPORT_012.md","UPDATES.md","SECURITY.md","LICENSE","VERSION"}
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
def build(out):
    version=app_version();out.mkdir(parents=True,exist_ok=True)
    path=out/f"SmartRoute-{version}-Windows.zip"
    with zipfile.ZipFile(path,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for src,rel in files():
            entry=zipfile.ZipInfo("SmartRoute/"+rel.as_posix(),date_time=(2020,1,1,0,0,0))
            entry.compress_type=zipfile.ZIP_DEFLATED
            entry.external_attr=(0o100644<<16)
            z.writestr(entry,src.read_bytes(),compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    with zipfile.ZipFile(path) as z:
        assert z.testzip() is None
        required={"SmartRoute/Start.cmd","SmartRoute/app.py","SmartRoute/desktop.py","SmartRoute/web/index.html"}
        if tuple(map(int,version.split("."))) >= (0,1,2):required.update({"SmartRoute/updater.py","SmartRoute/Rollback.cmd"})
        if tuple(map(int,version.split("."))) >= (0,1,3):required.add("SmartRoute/setup_deps.py")
        assert required.issubset(z.namelist())
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    (out/(path.name+".sha256")).write_text(digest+"  "+path.name+"\n",encoding="ascii")
    print(path)
    return path
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--version",action="store_true")
    p.add_argument("--out",type=Path,default=ROOT/"dist")
    a=p.parse_args()
    if a.version:print(app_version())
    else:build(a.out)

"""Generate the public, versioned release manifest from validated ZIP assets."""
from __future__ import annotations
import argparse, datetime, hashlib, json
from pathlib import Path
from build_release import app_version, ROOT

REPO="FaceLime/SmartRoute"
def make_manifest(out, version=None):
    out=Path(out)
    version=version or app_version()
    tag="v"+version
    assets=[]
    for name in (f"SmartRoute-{version}-Windows.zip",f"SmartRoute-{version}-Portable-Windows.zip"):
        path=out/name
        if not path.is_file() or path.is_symlink():raise RuntimeError("Missing or unsafe release ZIP: "+name)
        sha=hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda:f.read(1024*1024),b""):sha.update(chunk)
        digest=sha.hexdigest()
        expected=(out/(name+".sha256")).read_text(encoding="ascii").strip().split()
        if expected!=[digest,name]:raise RuntimeError("Release digest mismatch: "+name)
        assets.append({"name":name,"state":"uploaded","size":path.stat().st_size,"digest":"sha256:"+digest,
                       "browser_download_url":f"https://github.com/{REPO}/releases/download/{tag}/{name}"})
    body="SmartRoute "+version+" — Windows x64 portable. Отдельная диагностика HTTP-ответа, ограничения сервиса и транспортной ошибки; проверка выбранных маршрутов без переключения. Claude Web и API измеряются отдельно; региональный отказ требует точного подтверждённого признака, защищённое восстановление не переходит на DIRECT. Живое обновление интерфейса сохраняет соединение; для новой сетевой функциональности один раз запустите сетевой модуль новой версии. См. CHANGELOG.md."
    published=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc={"schema":1,"repo":REPO,"tag_name":tag,"draft":False,"prerelease":False,
         "published_at":published,"body":body,"assets":assets}
    path=out/"SmartRoute-update.json"
    path.write_text(json.dumps(doc,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(path)
    return path

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--out",type=Path,default=ROOT/"dist")
    a=p.parse_args()
    make_manifest(a.out)

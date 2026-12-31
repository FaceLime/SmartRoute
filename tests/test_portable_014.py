"""Portable layouts, migration, archive compatibility and offline updater tests."""
from __future__ import annotations
import copy
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
import zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"scripts"))
from app import APP_VERSION
from desktop import instance_lock
from portable import PortableError, resolve_data_root, prepare_data_root
from routing import initial
from updater import Updater, UpdateError, GITHUB, safe_extract, current_launcher
from build_release import build, build_portable

NEXT=APP_VERSION.rsplit(".",1)[0]+"."+str(int(APP_VERSION.rsplit(".",1)[1])+1)


def mock_native(folder,version):
    folder.mkdir();internal=folder/"_internal";internal.mkdir()
    (folder/"SmartRoute.exe").write_bytes(b"MZsynthetic-executable")
    (internal/"python312.dll").write_bytes(b"MZsynthetic-python")
    (internal/"SmartRoute-release.json").write_text(json.dumps({"schema":1,"layout":"portable","version":version,"python":"3.12","arch":"x64"}))
    web=internal/"web";web.mkdir()
    for name in ("index.html","app.js","style.css"):(web/name).write_text("fixture")
    notices=internal/"third_party_notices";notices.mkdir();(notices/"THIRD_PARTY_NOTICES.txt").write_text("fixture")


def portable_blob(version=NEXT):
    with tempfile.TemporaryDirectory() as d:
        native=Path(d)/"native";mock_native(native,version)
        out=io.BytesIO()
        with zipfile.ZipFile(out,"w") as z:
            for p in native.rglob("*"):
                if p.is_file():z.write(p,"SmartRoute/"+p.relative_to(native).as_posix())
        return out.getvalue()


class FakeTransport:
    def __init__(self,blob):
        self.blob=blob
        name=f"SmartRoute-{NEXT}-Portable-Windows.zip"
        self.doc={"draft":False,"prerelease":False,"tag_name":"v"+NEXT,"body":"fixture","published_at":None,
                  "assets":[{"name":name,"state":"uploaded","size":len(blob),"digest":"sha256:"+hashlib.sha256(blob).hexdigest(),
                  "browser_download_url":f"{GITHUB}v{NEXT}/{name}"}]}
    def metadata(self):return copy.deepcopy(self.doc)
    def download(self,url,path,max_bytes,cancel_event):Path(path).write_bytes(self.blob)


class LayoutTests(unittest.TestCase):
    def test_selected_folder_nested_update_and_legacy_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)/"chosen";mock_native(base,APP_VERSION)
            data=resolve_data_root(base/"SmartRoute.exe",True)
            self.assertEqual(data,base/"data")
            with instance_lock(data):prepare_data_root(data,dev=True)
            version=data/"versions"/f"v{NEXT}-123456789abc-abcdef12"
            version.parent.mkdir();mock_native(version,NEXT)
            self.assertEqual(resolve_data_root(version/"SmartRoute.exe",True),data)
            legacy=Path(d)/"legacy";legacy.mkdir()
            install=legacy/"versions"/"test";install.parent.mkdir();mock_native(install,NEXT)
            with self.assertRaises(PortableError):resolve_data_root(install/"SmartRoute.exe",True,legacy)
    def test_blank_data_never_restores_legacy_and_existing_preserved(self):
        import shutil
        from portable import legacy_available
        with tempfile.TemporaryDirectory() as d:
            legacy=Path(d)/"legacy";legacy.mkdir()
            (legacy/"instance.lock").write_bytes(b"0")
            (legacy/"settings.dpapi").write_text(json.dumps(initial()),encoding="utf-8")
            with sqlite3.connect(legacy/"history.sqlite3") as db:
                db.execute("CREATE TABLE sample(value TEXT)");db.execute("INSERT INTO sample VALUES('fixture')")
            previous={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in legacy.iterdir()}
            base=Path(d)/"chosen";base.mkdir();data=base/"data"
            for _ in range(2):
                with instance_lock(data):report=prepare_data_root(data,legacy,dev=True)
                self.assertEqual(report["status"],"new");self.assertFalse(report["copied"])
                self.assertTrue(legacy_available(legacy,data))
                self.assertFalse((data/"settings.dpapi").exists())
                self.assertFalse((data/"history.sqlite3").exists())
                shutil.rmtree(data)
            data.mkdir();(data/"settings.dpapi").write_text("existing new data")
            with instance_lock(data):self.assertEqual(prepare_data_root(data,legacy,dev=True)["status"],"existing")
            self.assertEqual((data/"settings.dpapi").read_text(),"existing new data")
            self.assertEqual(previous,{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in legacy.iterdir()})
    @unittest.skipIf(sys.platform=="win32","symlink test does not require developer-mode privileges")
    def test_reparse_rejected_before_lock(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);data=root/"data";data.mkdir();outside=root/"outside";outside.write_bytes(b"untouched")
            (data/"instance.lock").symlink_to(outside)
            with self.assertRaises(PortableError):
                with instance_lock(data):pass
            self.assertEqual(outside.read_bytes(),b"untouched")


class BuildTests(unittest.TestCase):
    def test_both_release_packages_and_launcher_native_before_setup(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);native=root/"native";mock_native(native,APP_VERSION);out=root/"out"
            legacy=build(out,native);clean=build_portable(out,native)
            with zipfile.ZipFile(legacy) as z:
                self.assertIn("SmartRoute/native/SmartRoute.exe",z.namelist())
                self.assertIn("SmartRoute/app.py",z.namelist())
            with zipfile.ZipFile(clean) as z:
                self.assertIn("SmartRoute/SmartRoute.exe",z.namelist())
                self.assertFalse(any(n.startswith("SmartRoute/data") or n=="SmartRoute/app.py" for n in z.namelist()))
            self.assertTrue((out/(clean.name+".sha256")).is_file())
            text=(ROOT/"Start.cmd").read_text()
            self.assertLess(text.index('if exist "%~dp0SmartRoute.exe"'),text.index('call "%~dp0Setup.cmd"'))
            self.assertLess(text.index('if exist "%~dp0native\\SmartRoute.exe"'),text.index('call "%~dp0Setup.cmd"'))
    def test_portable_official_release_install_and_forwarding(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)/"chosen";mock_native(base,APP_VERSION);data=base/"data"
            with instance_lock(data):prepare_data_root(data,dev=True)
            u=Updater(data,APP_VERSION,FakeTransport(portable_blob()))
            self.assertTrue(u.check()["available"]["portable"])
            u.download(NEXT)
            self.assertIsNone(u.launch_path)
            launcher=u.install(NEXT)
            self.assertEqual(launcher.name,"SmartRoute.exe")
            self.assertEqual(current_launcher(data,APP_VERSION),launcher)
            self.assertEqual(resolve_data_root(launcher,True),data)
    def test_portable_archive_rejects_source_or_extra_data(self):
        blob=portable_blob()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);archive=root/"test.zip"
            archive.write_bytes(blob)
            with zipfile.ZipFile(archive,"a") as z:z.writestr("SmartRoute/data/private.txt","must reject")
            with self.assertRaises(UpdateError):safe_extract(archive,root/"extract",NEXT,portable=True)


if __name__=="__main__":unittest.main()

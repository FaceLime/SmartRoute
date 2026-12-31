"""Offline developer tests for release trust, staging, rollback pointer, HTTP API."""
from __future__ import annotations
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zipfile
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from app import Service, Server, Handler, APP_VERSION
from updater import (REQUIRED, API_URL, GITHUB, UpdateError, Updater, parse_release,
                     source_plan, safe_extract, current_launcher)

NEXT=APP_VERSION.rsplit(".",1)[0]+"."+str(int(APP_VERSION.rsplit(".",1)[1])+1)


def package(version=NEXT, inject=None):
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_DEFLATED) as z:
        for file in sorted(REQUIRED | {"setup_deps.py"}):
            data=('APP_VERSION="'+version+'"\n') if file=="app.py" else "test public release"
            z.writestr("SmartRoute/"+file,data)
        if inject:inject(z)
    return stream.getvalue()


def metadata(blob,version=NEXT):
    name=f"SmartRoute-{version}-Windows.zip"
    return {"draft":False,"prerelease":False,"tag_name":"v"+version,
            "body":"<script>release notes are plain text</script>",
            "published_at":"2026-12-31T12:00:00Z",
            "assets":[{"name":name,"state":"uploaded","size":len(blob),
                "digest":"sha256:"+hashlib.sha256(blob).hexdigest(),
                "browser_download_url":f"{GITHUB}v{version}/{name}"}]}


class FakeTransport:
    def __init__(self,blob=None,fail_github=False):
        self.blob=blob or package()
        self.document=metadata(self.blob)
        self.calls=[]
        self.fail_github=fail_github
    def metadata(self):
        self.calls.append(("metadata",API_URL))
        return copy.deepcopy(self.document)
    def download(self,url,destination,max_bytes,cancel_event):
        self.calls.append(("zip",url))
        if self.fail_github and url.startswith(GITHUB):
            raise UpdateError("download_unavailable","synthetic unavailable")
        Path(destination).write_bytes(self.blob)


class UpdaterTests(unittest.TestCase):
    def test_check_download_explicit_install_and_pointer(self):
        with tempfile.TemporaryDirectory() as d:
            data=Path(d)/"data";data.mkdir()
            (data/"settings.dpapi").write_bytes(b"private-data-must-not-change")
            source=FakeTransport(fail_github=True)
            u=Updater(data,APP_VERSION,source,portable=False)
            u.save_settings(True,"auto","gh-proxy.org")
            self.assertEqual(u.check()["available"]["version"],NEXT)
            self.assertFalse((data/"versions").exists())
            result=u.download(NEXT)
            self.assertFalse(result["busy"])
            self.assertIsNotNone(result["staged"])
            self.assertFalse((data/"versions").exists())
            self.assertIsNone(u.launch_path)
            calls=[url for kind,url in source.calls if kind=="zip"]
            self.assertEqual(calls,[metadata(source.blob)["assets"][0]["browser_download_url"],"https://gh-proxy.org/"+calls[0]])
            launcher=u.install(NEXT)
            self.assertTrue(launcher.is_file())
            self.assertEqual(launcher.parents[1],data/"versions")
            self.assertEqual(current_launcher(data,APP_VERSION),launcher)
            self.assertIsNone(current_launcher(data,NEXT))
            self.assertEqual((data/"settings.dpapi").read_bytes(),b"private-data-must-not-change")
            self.assertTrue((data/"updates"/"current.json").is_file())
            history=Updater(data,NEXT,source,portable=False).snapshot()["history"]
            self.assertEqual(history[0]["event"],"activated")
            # Pointer verifies the actual installed source files before forwarding.
            (launcher.parent/"app.py").write_text("APP_VERSION=\"0.1.4\"\n# tampered")
            with self.assertRaises(UpdateError):current_launcher(data,APP_VERSION)
    def test_digest_mismatch_and_changed_release_refuse(self):
        with tempfile.TemporaryDirectory() as d:
            t=FakeTransport();u=Updater(d,APP_VERSION,t,portable=False);u.check()
            t.blob=t.blob[:-1]+bytes([t.blob[-1]^1])
            with self.assertRaises(UpdateError) as ctx:u.download(NEXT)
            self.assertEqual(ctx.exception.code,"digest_mismatch")
            self.assertIsNone(u.snapshot()["staged"])
            self.assertFalse((Path(d)/"versions").exists())
        with tempfile.TemporaryDirectory() as d:
            t=FakeTransport();u=Updater(d,APP_VERSION,t,portable=False);u.check();u.download(NEXT)
            candidate=next((Path(d)/"updates").glob("asset-*.zip"));candidate.write_bytes(b"tampered")
            with self.assertRaises(UpdateError):u.install(NEXT)
            self.assertIsNone(u.launch_path)
            self.assertFalse((Path(d)/"updates"/"current.json").exists())
    def test_metadata_strict_url_version_digest_and_mirror(self):
        doc=metadata(package())
        for bad in (None,"sha256:abcd"):
            broken=copy.deepcopy(doc);broken["assets"][0]["digest"]=bad
            with self.assertRaises(UpdateError):parse_release(broken)
        broken=copy.deepcopy(doc);broken["assets"][0]["browser_download_url"]="https://gh-proxy.org/"+broken["assets"][0]["browser_download_url"]
        with self.assertRaises(UpdateError):parse_release(broken)
        broken=copy.deepcopy(doc);broken["prerelease"]=True
        with self.assertRaises(UpdateError):parse_release(broken)
        with self.assertRaises(UpdateError):source_plan("proxy","evil.example",parse_release(doc)["url"])
    def test_archive_rejects_traversal_links_and_conflicts(self):
        cases=[
            lambda z:z.writestr("SmartRoute/../escape.py","bad"),
            lambda z:z.writestr("SmartRoute/web/APP.JS","case clash"),
            lambda z:z.writestr("SmartRoute/CON.txt","reserved"),
            lambda z:z.writestr("SmartRoute/bad:stream","ADS"),
        ]
        def symlink(z):
            info=zipfile.ZipInfo("SmartRoute/link");info.create_system=3;info.external_attr=(0o120777<<16);z.writestr(info,"../../outside")
        cases.append(symlink)
        for inject in cases:
            with self.subTest(inject=inject),tempfile.TemporaryDirectory() as d:
                archive=Path(d)/"zip";archive.write_bytes(package(inject=inject))
                dest=Path(d)/"extract"
                with self.assertRaises(UpdateError):safe_extract(archive,dest,NEXT)
                self.assertFalse(dest.exists())
    def test_automatic_check_only_no_download(self):
        with tempfile.TemporaryDirectory() as d:
            now=[1000.0];t=FakeTransport()
            u=Updater(d,APP_VERSION,t,clock=lambda:now[0],portable=False)
            u.tick();self.assertEqual(t.calls,[])
            now[0]+=61;u.tick();u.worker.join(timeout=3)
            self.assertEqual([x[0] for x in t.calls],["metadata"])
            self.assertIsNone(u.snapshot()["staged"])
            u.tick();self.assertEqual(len(t.calls),1)
            u.save_settings(False,"github","gh-proxy.com")
            now[0]+=86401;u.tick();self.assertEqual(len(t.calls),1)


class UpdateHTTPTests(unittest.TestCase):
    def test_api_state_auth_download_and_install_ack(self):
        with tempfile.TemporaryDirectory() as d:
            s=Service(d,dev=True);s.updater.transport=FakeTransport();s.updater.portable=False
            http=Server(("127.0.0.1",0),Handler)
            http.service=s;http.token="local-test-update-token";thread=threading.Thread(target=http.serve_forever,daemon=True);thread.start()
            base=f"http://127.0.0.1:{http.server_port}"
            op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
            def act(a,**fields):
                data=json.dumps({"action":a,**fields}).encode()
                req=urllib.request.Request(base+"/api/action",data=data,headers={"X-SmartRoute-Token":http.token,"Content-Type":"application/json"})
                return json.load(op.open(req,timeout=10))
            def state():
                req=urllib.request.Request(base+"/api/state",headers={"X-SmartRoute-Token":http.token})
                return json.load(op.open(req,timeout=5))
            def wait():
                for _ in range(100):
                    st=state()
                    if not st["task"] and not st["updates"]["busy"]:return st
                    time.sleep(.025)
                self.fail("update task did not finish")
            try:
                with self.assertRaises(urllib.error.HTTPError) as ctx:op.open(base+"/api/state")
                self.assertEqual(ctx.exception.code,403)
                self.assertEqual(state()["updates"]["current"],APP_VERSION)
                self.assertTrue(act("update_settings",auto=False,source="github",mirror="gh-proxy.com")["ok"])
                self.assertTrue(act("update_check")["ok"])
                self.assertEqual(wait()["updates"]["available"]["version"],NEXT)
                with self.assertRaises(urllib.error.HTTPError):act("update_install",version=NEXT)
                self.assertFalse(s.shutdown.is_set())
                self.assertTrue(act("update_download",version=NEXT)["ok"])
                self.assertEqual(wait()["updates"]["staged"]["version"],NEXT)
                self.assertFalse(s.shutdown.is_set())
                self.assertTrue(act("update_install",version=NEXT)["ok"])
                self.assertTrue(s.shutdown.wait(3))
                self.assertTrue(s.updater.launch_path.is_file())
            finally:http.shutdown();http.server_close();s.close()


if __name__=="__main__":unittest.main()

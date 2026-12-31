"""Verified live UI candidate transaction tests; no real process/network launch."""
import copy,hashlib,io,json,os,pathlib,tempfile,threading,unittest,sys,zipfile
from unittest.mock import Mock,patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import app
from updater import Updater,UpdateError,GITHUB,LIVE_MANIFEST,parse_live_manifest,current_launcher
from test_portable_014 import portable_blob,mock_native,NEXT
from portable import prepare_data_root
def next_version(v):return v.rsplit(".",1)[0]+"."+str(int(v.rsplit(".",1)[1])+1)
def live_blob(version=NEXT,protocol=1,manifest=True):
    blob=io.BytesIO(portable_blob(version))
    if manifest:
        value={"schema":1,"layout":"session-owner","ui_version":version,"session_protocol":protocol,"owner_api":1,"ui_only_compatible":True}
        with zipfile.ZipFile(blob,"a") as z:z.writestr("SmartRoute/_internal/"+LIVE_MANIFEST,json.dumps(value))
    return blob.getvalue()
class Transport:
    def __init__(self,version=NEXT,blob=None):
        self.blob=blob or live_blob(version);name=f"SmartRoute-{version}-Portable-Windows.zip";self.version=version
        self.doc={"draft":False,"prerelease":False,"tag_name":"v"+version,"body":"synthetic","assets":[{"name":name,"state":"uploaded","size":len(self.blob),"digest":"sha256:"+hashlib.sha256(self.blob).hexdigest(),"browser_download_url":f"{GITHUB}v{version}/{name}"}]}
    def metadata(self):return copy.deepcopy(self.doc)
    def download(self,url,path,max_bytes,cancel):pathlib.Path(path).write_bytes(self.blob)
def staged(root,current=app.APP_VERSION,version=NEXT,blob=None):
    u=Updater(root,current,Transport(version,blob));u.check();u.download(version);return u

class LiveUpdaterTests(unittest.TestCase):
    def test_ready_commit_only_and_explicit_backend_restart(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);u=staged(root);pointer=root/"updates/current.json"
            self.assertTrue(u.snapshot()["live"]["compatible"])
            stage=u.stage_live(NEXT);self.assertTrue(stage["compatible"]);self.assertFalse(pointer.exists());self.assertIsNone(u.launch_path)
            self.assertEqual(u.verify_live_for_launch(stage),stage["launcher"])
            with self.assertRaises(UpdateError):u.commit_live(stage)
            with self.assertRaises(UpdateError):u.commit_live(stage,lambda:False)
            self.assertFalse(pointer.exists());self.assertEqual(u.ui_current,app.APP_VERSION)
            u.abort_live(stage)
            stage=u.stage_live(NEXT);launcher=u.commit_live(stage,lambda:True)
            self.assertEqual(launcher,current_launcher(root,app.APP_VERSION));self.assertIsNone(u.launch_path)
            self.assertEqual(u.current,app.APP_VERSION);self.assertEqual(u.ui_current,NEXT);self.assertIsNone(u.available)
            u.finalize_live(stage)
            self.assertEqual(u.prepare_backend_restart(NEXT),launcher);self.assertEqual(u.launch_path,launcher)
    def test_incompatible_stays_downloaded_without_pointer(self):
        for blob in (live_blob(manifest=False),live_blob(protocol=2)):
            with tempfile.TemporaryDirectory() as d:
                root=pathlib.Path(d);u=staged(root,blob=blob);pointer=root/"updates/current.json"
                self.assertFalse(u.snapshot()["live"]["compatible"])
                stage=u.stage_live(NEXT);self.assertFalse(stage["compatible"]);self.assertIsNone(stage["launcher"])
                self.assertEqual(u.live_status,"deferred");self.assertFalse(pointer.exists());self.assertIsNotNone(u.staged)
                self.assertEqual(u.install(NEXT).name,"SmartRoute.exe")
    def test_tampering_links_extra_dirs_and_release_changes_denied(self):
        for kind in ("file","extra","hardlink","metadata","fake_stage"):
            with tempfile.TemporaryDirectory() as d:
                root=pathlib.Path(d);u=staged(root);stage=u.stage_live(NEXT)
                folder=stage["launcher"].parent
                if kind=="file":(folder/"_internal/web/app.js").write_text("tamper!")
                elif kind=="extra":(folder/"_internal/__pycache__").mkdir()
                elif kind=="hardlink":
                    try:os.link(stage["launcher"],root/"other.exe")
                    except OSError:continue
                elif kind=="metadata":u.transport.doc["assets"][0]["digest"]="sha256:"+"f"*64
                elif kind=="fake_stage":stage=copy.deepcopy(stage)
                with self.assertRaises(UpdateError):u.commit_live(stage,lambda:True)
                self.assertFalse((root/"updates/current.json").exists());self.assertIsNone(u.launch_path);self.assertEqual(u.ui_current,app.APP_VERSION)
    def test_rollback_restores_previous_verified_pointer(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);old=staged(root);old_launcher=old.install(NEXT);pointer=root/"updates/current.json";old_bytes=pointer.read_bytes()
            newer=next_version(NEXT);u=staged(root,NEXT,newer,live_blob(newer))
            stage=u.stage_live(newer);self.assertEqual(pointer.read_bytes(),old_bytes)
            u.commit_live(stage,lambda:True);self.assertNotEqual(pointer.read_bytes(),old_bytes)
            u.rollback_live(stage);self.assertEqual(pointer.read_bytes(),old_bytes);self.assertEqual(u.ui_current,NEXT);self.assertIsNone(u.launch_path)
            self.assertEqual(current_launcher(root,app.APP_VERSION),old_launcher)
    def test_manifest_strict_bool_and_protocol(self):
        value={"schema":True,"layout":"session-owner","ui_version":NEXT,"session_protocol":1,"owner_api":1,"ui_only_compatible":True}
        self.assertEqual(parse_live_manifest(json.dumps(value).encode(),NEXT)[1],"manifest_invalid")

class LiveServiceTests(unittest.TestCase):
    def test_active_session_unchanged_pending_mutations_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);s=app.Service(root,dev=True);c=Mock();c.running=True;c.bridge.running=False;s.core=c
            s.tun.update(active=True,status="active");s._tun_before={"boot":100};original=copy.deepcopy(s.st)
            s.updater=staged(root);entered=threading.Event();release=threading.Event();errors=[]
            def callback(version):
                stage=s.updater.stage_live(version);entered.set();release.wait(3)
                s.updater.commit_live(stage,lambda:True);s.ui_version=version;s.updater.finalize_live(stage);return "fixture UI ready"
            s.live_update_request=callback
            def install():
                try:s.action("update_install",{"confirm":True,"version":NEXT,"restart":False})
                except Exception as e:errors.append(str(e))
            worker=threading.Thread(target=install);worker.start()
            try:
                self.assertTrue(entered.wait(3));self.assertTrue(s.live_update_pending)
                for action,data in (("stop",{}),("tun_stop",{}),("exit",{}),("start",{}),("update_settings",{"auto":False,"source":"github","mirror":"gh-proxy.com"})):
                    with self.assertRaises(Exception):s.action(action,data)
                c.stop.assert_not_called();c.start.assert_not_called();release.set();worker.join(5)
                self.assertFalse(errors);self.assertTrue(s.tun["active"]);self.assertFalse(s.shutdown.is_set())
                self.assertEqual(s.ui_version,NEXT);self.assertEqual(s.st,original);self.assertIsNone(s.updater.launch_path)
                c.stop.assert_not_called();c.start.assert_not_called()
            finally:
                release.set();worker.join(5)
                s._tun_before=None;s.tun["active"]=False;s.close()
    def test_incompatible_active_keeps_old_ui_and_explicit_full_restart_denied(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);s=app.Service(root,dev=True);c=Mock();c.running=True;c.bridge.running=False;s.core=c
            s.tun.update(active=True,status="active");s._tun_before={"boot":100};s.updater=staged(root,blob=live_blob(protocol=2))
            s.live_update_request=lambda version:("deferred" if not s.updater.stage_live(version)["compatible"] else "unexpected")
            try:
                s.action("update_install",{"confirm":True,"version":NEXT,"restart":False})
                self.assertEqual(s.result_status,"warning");self.assertTrue(s.tun["active"]);self.assertEqual(s.ui_version,app.APP_VERSION)
                self.assertFalse((root/"updates/current.json").exists())
                with self.assertRaises(Exception):s.action("update_install",{"confirm":True,"version":NEXT,"restart":True})
                c.stop.assert_not_called()
            finally:s._tun_before=None;s.tun["active"]=False;s.close()
if __name__=="__main__":unittest.main()

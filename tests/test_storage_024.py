"""Portable cache ACL and explicit legacy subscription import: synthetic files only."""
from pathlib import Path
import copy,errno,json,os,shutil,tempfile,time,unittest,sys
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import portable
from portable import PortableError,validate_data_root,create_webview_session,cleanup_webview_session,check_data_access
from app import Service
from desktop import LocalRuntime
from routing import initial,parse
from engine import Vault
URI="ss://YWVzLTEyOC1nY206Zml4dHVyZQ@example.invalid:443"

class CacheTests(unittest.TestCase):
    def simulate_walk_error(self,root,blocked):
        real=os.scandir
        def scan(path):
            if not isinstance(path,int) and Path(path)==blocked:raise PermissionError(errno.EACCES,"private fixture",str(path))
            return real(path)
        return patch("os.scandir",side_effect=scan)
    def test_old_cache_opaque_sensitive_tree_not(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"data";root.mkdir();old=root/"webview";old.mkdir();hidden=old/"restricted";hidden.mkdir()
            (hidden/"fixture").write_text("preserved")
            with self.simulate_walk_error(root,hidden):
                validate_data_root(root)
                with LocalRuntime(root,dev=True,portable=True) as runtime:
                    self.assertFalse(runtime.service.core.running)
                    fresh=create_webview_session(root)
                    self.assertNotEqual(fresh,old)
                    info=fresh.lstat();self.assertTrue(cleanup_webview_session(root,fresh,(info.st_dev,info.st_ino)))
            self.assertEqual((hidden/"fixture").read_text(),"preserved")
            core=root/"core"/"runtime"
            with self.simulate_walk_error(root,core):
                with self.assertRaises(PortableError) as ctx:validate_data_root(root)
                self.assertIn("ядра",str(ctx.exception));self.assertNotIn(str(core),str(ctx.exception))
    @unittest.skipIf(os.name=="nt","symlink test does not require developer-mode privileges")
    def test_cache_root_reparse_blocked_interior_never_followed(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);root=base/"data";root.mkdir();outside=base/"outside";outside.mkdir();sentinel=outside/"x";sentinel.write_text("unchanged")
            old=root/"webview";old.symlink_to(outside,target_is_directory=True)
            with self.assertRaises(PortableError):validate_data_root(root)
            old.unlink();old.mkdir();(old/"nested").symlink_to(outside,target_is_directory=True)
            validate_data_root(root)
            fresh=create_webview_session(root);info=fresh.lstat();(fresh/"nested").symlink_to(outside,target_is_directory=True)
            self.assertFalse(cleanup_webview_session(root,fresh,(info.st_dev,info.st_ino)))
            self.assertEqual(sentinel.read_text(),"unchanged")
    def test_mutable_file_access_failure_sanitized(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);vault=root/"settings.dpapi";vault.write_bytes(b"fixture")
            real=Path.open
            def deny(path,*a,**kw):
                if path==vault:raise PermissionError("fixture secret path:"+str(vault))
                return real(path,*a,**kw)
            with patch.object(Path,"open",deny):
                with self.assertRaises(PortableError) as ctx:check_data_access(root)
                self.assertIn("настройки и подписки",str(ctx.exception));self.assertNotIn(str(vault),str(ctx.exception))

class LegacyTests(unittest.TestCase):
    def fixture(self,base):
        legacy=base/"legacy";legacy.mkdir();(legacy/"instance.lock").write_bytes(b"0")
        nodes,report=parse(URI);state=initial();state["subs"]=[{"id":"old","name":"Fixture","nodes":nodes,"url":"","report":report,"auto":True,"expiry":None,"updated":time.time()}]
        Vault(legacy/"settings.dpapi",True).save(state)
        return legacy
    def test_legacy_read_only_lock_refuses_live_instance(self):
        from desktop import instance_lock
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);legacy=self.fixture(base);root=base/"data";root.mkdir()
            before=(legacy/"instance.lock").read_bytes()
            with portable._legacy_lock(legacy):
                # The read-only legacy lock uses the same byte as the old app.
                with self.assertRaises(PortableError):
                    with portable._legacy_lock(legacy):pass
            self.assertEqual((legacy/"instance.lock").read_bytes(),before)
            with instance_lock(legacy):
                with self.assertRaises(PortableError):portable.load_legacy_settings(legacy,root,True)
            self.assertEqual((legacy/"instance.lock").read_bytes(),before)
    def test_explicit_import_only_empty_and_no_autostart(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);legacy=self.fixture(base);root=base/"data"
            old=(legacy/"settings.dpapi").read_bytes()
            with LocalRuntime(root,dev=True,portable=True,legacy=legacy) as runtime:
                s=runtime.service
                data=s.state()["data_location"]
                self.assertEqual(data["settings"],str(root/"settings.dpapi"));self.assertFalse(data["settings_exists"])
                self.assertTrue(data["legacy_available"]);self.assertTrue(data["can_import_legacy"])
                self.assertFalse(s.st["subs"])
                with self.assertRaises(Exception):s.action("import_legacy",{"confirm":False})
                s.action("import_legacy",{"confirm":True})
                deadline=time.monotonic()+5
                while s.task and time.monotonic()<deadline:time.sleep(.02)
                self.assertFalse(s.task);self.assertEqual(s.result_status,"ok")
                self.assertEqual(len(s.st["subs"]),1);self.assertEqual(len(s.st["subs"][0]["nodes"]),1)
                self.assertFalse(s.st["subs"][0]["auto"]);self.assertFalse(s.core.running)
                self.assertFalse(s.state()["data_location"]["can_import_legacy"])
                self.assertTrue(s.state()["data_location"]["settings_exists"])
                self.assertNotIn(str(root),json.dumps(s.diagnostics()))
                with self.assertRaises(Exception):s.action("import_legacy",{"confirm":True})
            self.assertEqual((legacy/"settings.dpapi").read_bytes(),old)
            shutil.rmtree(root)
            with LocalRuntime(root,dev=True,portable=True,legacy=legacy) as runtime:
                self.assertFalse(runtime.service.st["subs"])
                self.assertFalse(runtime.service.core.running)
            self.assertEqual((legacy/"settings.dpapi").read_bytes(),old)
    def test_custom_settings_no_legacy_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);legacy=self.fixture(base)
            with LocalRuntime(base/"data",dev=True,portable=True,legacy=legacy) as runtime:
                s=runtime.service;s.st["settings"]["timeout"]=8;s.store.save()
                self.assertFalse(s.state()["data_location"]["can_import_legacy"])
                with self.assertRaises(Exception):s.action("import_legacy",{"confirm":True})
                self.assertEqual(s.st["settings"]["timeout"],8)
    def test_open_folder_accepts_http_action_and_no_path(self):
        with tempfile.TemporaryDirectory() as d:
            s=Service(d,dev=True)
            try:
                s.dev=False
                with patch("app.os.name","nt"),patch("app.os.startfile",create=True) as run:
                    # Path semantics remain host-native in this synthetic test.
                    with patch("app.validate_data_root"),patch.object(type(s.store.path),"resolve",return_value=s.store.path):
                        s.action("open_data_folder",{"action":"open_data_folder"});run.assert_called_once_with(str(s.store.path),"open")
                        with self.assertRaises(Exception):s.action("open_data_folder",{"action":"open_data_folder","path":"not allowed"})
            finally:s.close()
if __name__=="__main__":unittest.main()

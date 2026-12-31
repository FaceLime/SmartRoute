"""Authenticated local API one-click entry and preference migration; no OS activation."""
import contextlib,json,pathlib,tempfile,threading,time,unittest,urllib.request,urllib.error,sys
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import app,tun_windows,routing
import test_tun_020 as legacy
import test_hybrid_tun_022 as hybrid

@contextlib.contextmanager
def http_api(service):
    server=app.Server(("127.0.0.1",0),app.Handler);server.service=service;server.token="fixture-token"
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def post(data,token="fixture-token"):
        request=urllib.request.Request(f"http://127.0.0.1:{server.server_port}/api/action",data=json.dumps(data).encode(),headers={"Content-Type":"application/json","X-SmartRoute-Token":token})
        try:
            with opener.open(request,timeout=3) as reply:return reply.status,json.load(reply)
        except urllib.error.HTTPError as e:return e.code,json.load(e)
    try:yield post
    finally:server.shutdown();server.server_close();thread.join(2)
def wait(service):
    end=time.monotonic()+5
    while service.task and time.monotonic()<end:time.sleep(.02)
    if service.task:raise AssertionError("synthetic API task did not finish")
def fixture(d):
    s,c=legacy.LifecycleTests().make_service(d)
    c.bridge.running=False
    def launch(cfg):
        c.running=True;c.config=cfg
        s.routes.return_value={p["name"][3:]:p["default-selected"] for p in cfg["proxy-groups"] if p["name"][3:] in routing.META}
    c.start_tun.side_effect=launch
    return s,c
class OneClickHttpTests(unittest.TestCase):
    def test_authenticated_warning_cancel_and_stale_continuation(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=fixture(d)
            try:
                with http_api(s) as post,patch("tun_windows.read_snapshot",return_value=hybrid.warning()):
                    data={"action":"tun_connect","confirm":True,"dns":"quad9","hybrid":False}
                    self.assertEqual(post(data,token="bad")[0],403)
                    self.assertEqual(post(data|{"allow_conflicts":True})[0],400)
                    self.assertEqual(post(data)[0],200)
                    self.assertEqual(s.tun["connect_attempt"],1);wait(s)
                    self.assertTrue(s.tun["connect_warning"]);c.start_tun.assert_not_called()
                    cancel={"action":"tun_cancel_review","connect_attempt":0}
                    self.assertEqual(post(cancel)[0],200);self.assertTrue(s.tun["connect_warning"])
                    self.assertEqual(post(cancel|{"connect_attempt":1})[0],200);self.assertFalse(s.tun["connect_warning"])
                    self.assertEqual(s.tun["connect_phase"],"cancelled");self.assertEqual(s.tun["status"],"idle");self.assertFalse(s.tun["can_override"]);c.stop.assert_not_called()
                    self.assertEqual(post({"action":"tun_start","confirm":True,"dns":"quad9","hybrid":False,"allow_conflicts":True,"connect_attempt":1})[0],400)
                    c.start_tun.assert_not_called()
            finally:s.close()
    def test_authenticated_one_action_starts_and_saves_preferences(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=fixture(d);before=legacy.baseline()
            try:
                with http_api(s) as post,patch("tun_windows.read_snapshot",return_value=before),patch("tun_windows.wait_observation",return_value=True):
                    self.assertEqual(post({"action":"tun_connect","confirm":True,"dns":"quad9","hybrid":False})[0],200);wait(s)
                    self.assertTrue(s.tun["active"]);self.assertEqual(s.tun["connect_phase"],"active");c.start_tun.assert_called_once()
                    self.assertEqual(s.store.vault.load()["tun_preferences"],{"dns":"quad9","hybrid":False})
                    self.assertEqual(post({"action":"tun_stop"})[0],200)
                    self.assertFalse(s.tun["active"]);self.assertEqual(s.tun["connect_phase"],"idle")
            finally:s.close()
    def test_migrate_last_successful_diagnostic_without_autostart(self):
        with tempfile.TemporaryDirectory() as d:
            s=app.Service(d,dev=True)
            s.store.diagnostic("tun_start","ok",dns="quad9",hybrid=True,route_override=True)
            s.close()
            reopened=app.Service(d,dev=True)
            try:
                self.assertEqual(reopened._tun_preferences,{"dns":"quad9","hybrid":True})
                self.assertFalse(reopened.core.running);self.assertFalse(reopened.tun["active"])
                self.assertNotIn("tun_preferences",reopened.st)
                reopened.store.diagnostic("tun_start","ok",dns="invalid",hybrid=1)
            finally:reopened.close()
            newer=app.Service(d,dev=True)
            try:
                self.assertEqual(newer._tun_preferences,{"dns":"cloudflare","hybrid":False})
                self.assertFalse(newer.core.running)
            finally:newer.close()
if __name__=="__main__":unittest.main()

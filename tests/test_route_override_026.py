"""One-session route readiness override: mocks only, no OS network changes."""
import copy,json,pathlib,tempfile,unittest,sys
from unittest.mock import patch,Mock
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import test_tun_020 as legacy
import test_hybrid_tun_022 as hybrid
from routing import compile_config,tun_snapshot,META,SENSITIVE,all_nodes
from app import Service

class RouteOverrideTests(unittest.TestCase):
    def make(self,d):
        s,c=legacy.LifecycleTests().make_service(d)
        snap,safe,plain,routes=legacy.prepared();x=hybrid.xnode()
        snap["subs"][0]["nodes"].append(x)
        snap["groups"]["default"].update(mode="vpn_first",allow_direct=False)
        # One encrypted node with verified health but an unapproved fallback;
        # one encrypted node with stale health; others selected Xray (off).
        routes={g:x["id"] for g in META};routes["ru"]="DIRECT";routes["default"]=safe["id"];routes["openai"]=safe["id"]
        s.st["subs"]=copy.deepcopy(snap["subs"]);s.st["groups"]=copy.deepcopy(snap["groups"])
        s.active=copy.deepcopy(snap);s.routes=Mock(return_value=routes)
        s._healthy_tun=Mock(side_effect=lambda g,n:g=="default" and n==safe["id"])
        c.config=compile_config(legacy.prepared()[0],19000,19100,"fixture")
        return s,c,safe
    def run_start(self,s,c,soft=True):
        before=hybrid.warning() if soft else hybrid.baseline()
        def start(cfg):
            c.running=True;c.config=cfg
            s.routes.return_value={p["name"][3:]:p["default-selected"] for p in cfg["proxy-groups"] if p["name"][3:] in META}
        c.start_tun.side_effect=start
        with patch("tun_windows.read_snapshot",return_value=before),patch("tun_windows.wait_observation",return_value=True):
            s._tun_preflight_result(False,"quad9")
            self.assertEqual(s.tun["status"],"warning")
            self.assertTrue(s.tun["route_override_available"])
            self.assertEqual(s.tun["conflict_override_available"],soft)
            self.assertFalse(s.tun["checks"]["routes_ready"])
            self.assertIn("openai",s.tun["unverified_groups"]);self.assertIn("default",s.tun["policy_guarded_groups"])
            self.assertIn("chatgpt",s.tun["rejected_groups"])
            s._start_tun("quad9",False,soft,True)
        return c.start_tun.call_args[0][0]
    def test_explicit_combined_review_session_only_and_no_direct(self):
        with tempfile.TemporaryDirectory() as d:
            s,c,safe=self.make(d)
            try:
                draft=copy.deepcopy(s.st)
                cfg=self.run_start(s,c)
                self.assertTrue(s.tun["active"]);self.assertTrue(s.tun["route_override_active"])
                self.assertFalse(s.tun["checks"]["routes_ready"])
                groups={p["name"]:p for p in cfg["proxy-groups"]}
                self.assertEqual(groups["SR-default"]["default-selected"],safe["id"])
                self.assertNotIn("DIRECT",groups["SR-default"]["proxies"])
                self.assertEqual(groups["SR-openai"]["default-selected"],safe["id"])
                self.assertEqual(groups["SR-chatgpt"]["default-selected"],"REJECT")
                self.assertEqual({k:v for k,v in s.st.items() if k!="tun_preferences"},draft)
                with self.assertRaises(Exception):s.set_route("default","DIRECT")
                with self.assertRaises(Exception):s.set_route("openai",safe["id"])
                s._healthy_tun=Mock(return_value=True)
                s.set_route("openai",safe["id"])
                self.assertEqual({k:v for k,v in s.st.items() if k!="tun_preferences"},draft,"TUN selection must not persist to draft/last_good")
                with patch("tun_windows.wait_observation",return_value=True):s.action("stop",{})
                self.assertFalse(s.tun["route_override_active"]);self.assertFalse(s.tun["active"])
            finally:s.close()
    def test_both_warnings_need_separate_consent_and_review_consumed(self):
        for soft,route in ((False,True),(True,False)):
            with tempfile.TemporaryDirectory() as d:
                s,c,_=self.make(d)
                try:
                    with patch("tun_windows.read_snapshot",return_value=hybrid.warning()):
                        s._tun_preflight_result(False,"quad9")
                        with self.assertRaises(Exception):s._start_tun("quad9",False,soft,route)
                        with self.assertRaises(Exception):s._start_tun("quad9",False,True,True)
                    c.stop.assert_not_called();c.start_tun.assert_not_called()
                finally:s.close()
    def test_hard_block_not_overridable_and_exact_scope(self):
        with tempfile.TemporaryDirectory() as d:
            s,c,safe=self.make(d)
            try:
                before=hybrid.baseline()
                with patch("tun_windows.read_snapshot",return_value=before):
                    s._tun_preflight_result(False,"quad9")
                    changed=copy.deepcopy(before);changed["proxy"]=True
                    with patch("tun_windows.read_snapshot",return_value=changed):
                        with self.assertRaises(Exception):s._start_tun("quad9",False,False,True)
                    s._tun_preflight_result(False,"quad9")
                    s.routes.return_value["openai"]="REJECT"
                    with self.assertRaises(Exception):s._start_tun("quad9",False,False,True)
                c.stop.assert_not_called();c.start_tun.assert_not_called()
                with self.assertRaises(Exception):s.action("tun_start",{"confirm":True,"dns":"quad9","allow_unverified_routes":1})
            finally:s.close()
    def test_hybrid_resolves_only_pinned_routes_and_post_probe_stays_mandatory(self):
        from routing import parse
        for post_ok in (True,False):
            with tempfile.TemporaryDirectory() as d:
                s,c=legacy.LifecycleTests().make_service(d)
                try:
                    snap,safe,plain,routes=legacy.prepared();x=hybrid.xnode()
                    y=parse("vless://00000000-0000-4000-8000-000000000001@other.invalid:443?security=tls&type=ws&heartbeatPeriod=30")[0][0]
                    snap["subs"][0]["nodes"] += [x,y]
                    routes["default"]=x["id"];routes["openai"]=y["id"]
                    s.st["subs"]=copy.deepcopy(snap["subs"]);s.active=copy.deepcopy(snap);s.routes=Mock(return_value=routes)
                    s._healthy_tun=Mock(side_effect=lambda g,n:n==safe["id"])
                    c.bridge.installed=True;c.bridge.executable.return_value=pathlib.Path(d)/"fixture-xray.exe"
                    def start(cfg):
                        c.running=True;c.config=cfg;c.bridge.running=True
                        s.routes.return_value={p["name"][3:]:p["default-selected"] for p in cfg["proxy-groups"] if p["name"][3:] in META}
                    c.start_tun.side_effect=start
                    def stop():c.running=False;c.bridge.running=False;return True
                    c.stop.side_effect=stop;c.bridge.running=False
                    c.probe_detail.return_value={"status":"ok" if post_ok else "fail","delay":1,"reason":"expected_response" if post_ok else "timeout","http_code":204 if post_ok else None}
                    original=copy.deepcopy(s.st)
                    with patch("tun_windows.read_snapshot",return_value=hybrid.baseline()),patch("tun_windows.wait_observation",return_value=True),patch("hybrid_tun.resolve_nodes_report",return_value=({x["id"]:"8.8.8.8"},{"dns_no_address":1})):
                        s._tun_preflight_result(True,"quad9")
                        self.assertEqual(s.tun["status"],"warning")
                        self.assertTrue(s.tun["route_override_available"]);self.assertTrue(s.tun["checks"]["addresses_ready"])
                        self.assertIn("openai",s.tun["rejected_groups"]);self.assertIn("default",s.tun["unverified_groups"])
                        if post_ok:
                            s._start_tun("quad9",True,False,True)
                            self.assertTrue(s.tun["active"]);self.assertTrue(s.tun["route_override_active"])
                            cfg=c.start_tun.call_args[0][0]
                            self.assertEqual(set(cfg["_hybrid"]["ips"]),{x["id"]})
                            self.assertEqual(next(p for p in cfg["proxy-groups"] if p["name"]=="SR-openai")["default-selected"],"REJECT")
                            self.assertEqual({k:v for k,v in s.st.items() if k!="tun_preferences"},original)
                        else:
                            # No approval bypasses actual post-enable protected-route probes.
                            with self.assertRaises(Exception):s._start_tun("quad9",True,False,True)
                            self.assertEqual(s.tun["start_error"]["phase"],"xray_post_probe")
                            self.assertFalse(s.tun["active"])
                finally:
                    with patch("tun_windows.wait_observation",return_value=True):s.close()
    def test_normal_tun_verified_selection_keeps_existing_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            s,c,safe=self.make(d)
            try:
                s.tun.update(active=True,route_override_active=False,cleanup="not_run")
                s._healthy_tun=Mock(return_value=True)
                s.set_route("openai",safe["id"],True)
                self.assertEqual(s.st["groups"]["openai"]["selected"],safe["id"])
                self.assertEqual(s.st["groups"]["openai"]["pin"],safe["id"])
            finally:s.close()
    def test_critical_direct_never_in_compiled_tun_even_stale_policy(self):
        snap,safe,plain,_=legacy.prepared();snap["groups"]["default"].update(mode="direct",allow_direct=False,selected="DIRECT")
        cfg=compile_config(snap,19000,19100,"fixture",tun_dns="quad9",tun_device=legacy.DEVICE)
        group=next(p for p in cfg["proxy-groups"] if p["name"]=="SR-default")
        self.assertIn("REJECT",group["proxies"]);self.assertNotIn("DIRECT",group["proxies"]);self.assertEqual(group["default-selected"],"REJECT")
if __name__=="__main__":unittest.main()

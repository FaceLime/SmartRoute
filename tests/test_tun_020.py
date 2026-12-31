"""TUN preparation and lifecycle tested without touching host networking."""
import copy
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch,Mock
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from routing import initial,compile_config,tun_snapshot,normalize,META,SENSITIVE,all_nodes
from app import Service
from engine import Core,core_env
import tun_windows

def baseline():
    return {"admin":True,"network":True,"proxy":False,"vpn":False,"forwarding":False,"boot":100,
            "adapters":[{"Name":"fixture-ethernet","Status":"Up","HardwareInterface":True,"InterfaceIndex":1,"InterfaceGuid":"12345678-0000-4000-8000-000000000001"}],
            "routes":[{"InterfaceIndex":1,"DestinationPrefix":"0.0.0.0/0","NextHop":"192.0.2.1","RouteMetric":10},{"InterfaceIndex":1,"DestinationPrefix":"::/0","NextHop":"fe80::1","RouteMetric":10}],
            "dns":[{"InterfaceIndex":1,"AddressFamily":2,"ServerAddresses":["192.0.2.2"]}],
            "interfaces":[{"InterfaceIndex":1,"InterfaceAlias":"fixture-ethernet","AddressFamily":af,"WeakHostSend":"Disabled","Forwarding":"Disabled","ConnectionState":"Connected"} for af in ("IPv4","IPv6")],
            "addresses":[{"InterfaceIndex":1,"IPAddress":"192.168.1.3","PrefixLength":24,"AddressState":"Preferred"}]}
DEVICE="SmartRoute-deadbeef"
def captured(before):
    s=copy.deepcopy(before)
    s["adapters"].append({"Name":DEVICE,"Status":"Up","HardwareInterface":False,"InterfaceIndex":9,"InterfaceGuid":"12345678-0000-4000-8000-000000000009"})
    # Pinned Windows sing-tun enables its own IPv4 forwarding.
    s["interfaces"] += [{"InterfaceIndex":9,"InterfaceAlias":DEVICE,"AddressFamily":af,"WeakHostSend":"Disabled","Forwarding":"Enabled" if af=="IPv4" else "Disabled","ConnectionState":"Connected"} for af in ("IPv4","IPv6")]
    s["addresses"] += [{"InterfaceIndex":9,"IPAddress":"198.18.0.1","PrefixLength":30,"AddressState":"Preferred"},{"InterfaceIndex":9,"IPAddress":"fdfe:dcba:9876::1","PrefixLength":126,"AddressState":"Preferred"}]
    s["forwarding"]=True
    for prefix in ("0.0.0.0/1","128.0.0.0/1","::/1","8000::/1"):
        s["routes"].append({"InterfaceIndex":9,"DestinationPrefix":prefix,"NextHop":"::" if ":" in prefix else "0.0.0.0","RouteMetric":0})
    s["dns"].append({"InterfaceIndex":9,"AddressFamily":2,"ServerAddresses":["198.18.0.2","fdfe:dcba:9876::2"]})
    return s
def prepared():
    snap=initial()
    safe=normalize({"name":"TLS fixture","type":"vless","tls":True,"server":"example.invalid","port":443,"uuid":"00000000-0000-4000-8000-000000000001"})
    plain=normalize({"name":"Plain fixture","type":"http","server":"example.invalid","port":3128})
    snap["subs"]=[{"nodes":[safe,plain]}]
    routes={g:("DIRECT" if g=="ru" else safe["id"]) for g in META}
    return snap,safe,plain,routes

class PreflightTests(unittest.TestCase):
    def test_conflicts_and_observation(self):
        before=baseline();checks,reasons=tun_windows.assess(before)
        self.assertTrue(all(checks.values()));self.assertFalse(reasons)
        for key in ("admin","proxy","vpn","forwarding"):
            bad=copy.deepcopy(before);bad[key]=not bad[key]
            self.assertTrue(tun_windows.assess(bad)[1])
        bad=captured(before);self.assertFalse(tun_windows.assess(bad)[0]["conflicts_clear"])
        self.assertTrue(tun_windows.observed_active(bad,before,DEVICE))
        self.assertFalse(tun_windows.observed_restored(bad,before,DEVICE))
        bad["routes"].pop();self.assertFalse(tun_windows.observed_active(bad,before,DEVICE))
        self.assertTrue(tun_windows.observed_restored(before,before,DEVICE))
        bad=copy.deepcopy(before);bad["dns"][0]["ServerAddresses"]=["192.0.2.3"]
        self.assertFalse(tun_windows.observed_restored(bad,before,DEVICE))
    def test_profiles_only_encrypted_and_explicit_routes(self):
        snap,safe,plain,routes=prepared()
        routes["discord"]=plain["id"]
        ready,blocked,degraded=tun_snapshot(snap,routes,lambda *_:True)
        self.assertFalse(blocked);self.assertIn("discord",degraded)
        cfg=compile_config(ready,19000,19100,"fixture",tun_dns="cloudflare",tun_device=DEVICE)
        self.assertEqual([x["name"] for x in cfg["proxies"]],[safe["id"]])
        self.assertTrue(all(plain["id"] not in p["proxies"] for p in cfg["proxy-groups"]))
        self.assertEqual(next(p for p in cfg["proxy-groups"] if p["name"]=="SR-discord")["default-selected"],"REJECT")
        self.assertEqual(next(p for p in cfg["proxy-groups"] if p["name"]=="SR-ru")["default-selected"],"DIRECT")
        self.assertTrue(cfg["tun"]["enable"]);self.assertTrue(cfg["tun"]["strict-route"])
        self.assertEqual(cfg["dns"]["enhanced-mode"],"redir-host")
        self.assertTrue(cfg["ipv6"]);self.assertTrue(cfg["dns"]["ipv6"])
        self.assertEqual(cfg["dns"]["nameserver"],["https://1.1.1.1/dns-query","https://1.0.0.1/dns-query"])
        routes["default"]=plain["id"]
        self.assertIn("default",tun_snapshot(snap,routes,lambda *_:True)[1])
        self.assertFalse(compile_config(snap,19000,19100,"fixture")["tun"]["enable"])
    def test_explicit_engine_guard_and_env(self):
        with tempfile.TemporaryDirectory() as d:
            c=Core(Path(d))
            cfg=compile_config(initial(),19000,19100,"fixture",tun_dns="quad9",tun_device=DEVICE)
            with self.assertRaises(Exception):c.start(cfg)
            if os.name!="nt":
                with self.assertRaises(Exception):c.start_tun(cfg)
            with patch.dict(os.environ,{"CLASH_CONFIG_STRING":"secret","CLASH_POST_UP":"secret","MIHOMO_OVERRIDE":"secret","SKIP_SYSTEM_IPV6_CHECK":"1"}):
                self.assertFalse(any(k.startswith(("CLASH_","MIHOMO_","SKIP_SYSTEM_IPV6_CHECK")) for k in core_env()))
    def test_core_stop_patches_before_termination_and_retains_retry_on_error(self):
        with tempfile.TemporaryDirectory() as d:
            c=Core(d);proc=Mock();proc.poll.return_value=None
            c.proc=proc;c.tun_attempted=True
            calls=[]
            def api(path,method="GET",data=None,timeout=None):
                calls.append((method,data))
                return {"tun":{"enable":False}}
            c.api=api
            proc.terminate.side_effect=OSError("synthetic termination failure")
            with self.assertRaises(OSError):c.stop()
            self.assertTrue(c.tun_attempted);self.assertIs(c.proc,proc)
            self.assertEqual(calls,[("PATCH",{"tun":{"enable":False}}),("GET",None)])
            proc.terminate.side_effect=lambda:calls.append(("terminate",None))
            c.stop()
            self.assertEqual(calls[-3:],[("PATCH",{"tun":{"enable":False}}),("GET",None),("terminate",None)])
            self.assertFalse(c.tun_attempted);self.assertIsNone(c.proc)
    @unittest.skipUnless(os.environ.get("SMARTROUTE_TEST_CORE"),"official test core required")
    def test_actual_core_static_validation_only(self):
        with tempfile.TemporaryDirectory() as d:
            c=Core(d,os.environ["SMARTROUTE_TEST_CORE"])
            cfg=compile_config(initial(),19000,19100,"fixture",tun_dns="quad9",tun_device=DEVICE)
            c.validate(cfg)
            self.assertFalse(c.running)

class LifecycleTests(unittest.TestCase):
    def make_service(self,d):
        s=Service(d,dev=True);s.tun["supported"]=True
        snap,safe,plain,routes=prepared()
        s.st["subs"]=snap["subs"];s.active=copy.deepcopy(snap)
        c=Mock();c.proc=Mock(pid=123);c.running=True;c.installed=True;c.mixed=19000;c.controller=19100;c.secret="fixture";c.config=compile_config(snap,19000,19100,"fixture")
        c.stop.return_value=None
        def stop():c.running=False;return c.stop.return_value
        c.stop.side_effect=stop
        s.core=c;s.routes=Mock(return_value=routes);s._healthy_tun=Mock(return_value=True)
        return s,c
    def test_confirm_preflight_start_filter_and_graceful_stop(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=self.make_service(d)
            try:
                with self.assertRaises(Exception):s.action("tun_start",{"dns":"quad9"})
                c.start_tun.assert_not_called()
                before=baseline()
                def start(cfg):
                    c.running=True
                    s.routes.return_value={p["name"][3:]:p["default-selected"] for p in cfg["proxy-groups"] if p["name"][3:] in META}
                c.start_tun.side_effect=start
                with patch("tun_windows.read_snapshot",return_value=before),patch("tun_windows.wait_observation",return_value=True):
                    self.assertIn("TUN запущен",s._start_tun("quad9"))
                    self.assertTrue(s.tun["active"]);self.assertEqual(s.tun["status"],"active")
                    self.assertTrue((Path(d)/"tun-recovery.json").exists())
                    c.start_tun.assert_called_once()
                    for action in ("start","apply_config","rollback","download","update_install"):
                        with self.assertRaises(Exception):s.action(action,{})
                    c.stop.return_value=True
                    s.action("tun_stop",{})
                    self.assertFalse(s.tun["active"]);self.assertEqual(s.tun["cleanup"],"verified")
                    self.assertFalse((Path(d)/"tun-recovery.json").exists())
            finally:s.close()
    def test_stop_failure_keeps_owned_session_and_retry(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=self.make_service(d)
            try:
                s._tun_before=baseline();s._tun_device=DEVICE;s.tun.update(active=True,status="active")
                c.stop.side_effect=OSError("synthetic termination failure")
                with self.assertRaises(Exception):s.action("tun_stop",{})
                self.assertEqual(s.tun["status"],"uncertain");self.assertTrue(s.tun["active"])
                self.assertIsNotNone(s._tun_before)
                for action in ("start","apply_config","rollback","download","update_install","check","pin","unpin"):
                    with self.assertRaises(Exception):s.action(action,{})
                def stop():c.running=False;return True
                c.stop.side_effect=stop
                with patch("tun_windows.wait_observation",return_value=True):s.action("tun_stop",{})
                self.assertFalse(s.tun["active"]);self.assertEqual(s.tun["cleanup"],"verified")
            finally:s.close()
    def test_monitor_conflict_never_probes_after_cleanup_failure(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=self.make_service(d)
            try:
                s._tun_before=baseline();s._tun_device=DEVICE;s.tun.update(active=True,status="active")
                s._tun_last_observation=0;s.st["settings"]["auto"]=True
                c.stop.side_effect=OSError("synthetic termination failure")
                conflict=baseline();conflict["vpn"]=True
                with patch.object(s.shutdown,"wait",side_effect=[False,True]),patch("tun_windows.read_snapshot",return_value=conflict),patch.object(s,"check") as check:
                    s.loop();check.assert_not_called()
                self.assertEqual(s.tun["cleanup"],"uncertain");self.assertTrue(c.running)
                with self.assertRaises(Exception):s.set_route("default","DIRECT")
                with self.assertRaises(Exception):s.check()
                def stop():c.running=False;return True
                c.stop.side_effect=stop
                with patch("tun_windows.wait_observation",return_value=True):s.action("tun_stop",{})
            finally:s.close()
    def test_failed_activation_and_uncertain_cleanup_block_same_boot(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=self.make_service(d)
            try:
                c.start_tun.side_effect=RuntimeError("secret details")
                c.stop.return_value=False
                with patch("tun_windows.read_snapshot",return_value=baseline()),patch("tun_windows.wait_observation",return_value=False):
                    with self.assertRaises(Exception) as ctx:s._start_tun("cloudflare")
                    self.assertNotIn("secret",str(ctx.exception))
                    self.assertEqual(s.tun["cleanup"],"uncertain")
                    self.assertTrue((Path(d)/"tun-recovery.json").exists())
                    self.assertFalse(s.tun["active"])
                    c.start.assert_not_called()
                    s._tun_preflight()
                    self.assertEqual(s.tun["status"],"blocked")
            finally:s.close()
if __name__=="__main__":unittest.main()

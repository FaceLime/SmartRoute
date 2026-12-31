"""Soft conflict consent and hybrid TUN configuration; no network activation."""
import copy,json,os,pathlib,struct,tempfile,unittest,sys
from unittest.mock import patch,Mock
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import test_tun_020 as legacy
from routing import initial,compile_config,parse,tun_snapshot,META
from engine import Core,validate_bridge_config
from app import Service
import tun_windows,hybrid_tun
DEVICE="SmartRoute-deadbeef"
GUID="12345678-0000-4000-8000-000000000001"
def baseline():
    s=legacy.baseline()
    s["processes"]=[]
    s["adapters"][0]["InterfaceGuid"]=GUID
    s["interfaces"]=[{"InterfaceIndex":1,"InterfaceAlias":"fixture-ethernet","AddressFamily":af,"WeakHostSend":"Disabled","Forwarding":"Disabled","ConnectionState":"Connected"} for af in ("IPv4","IPv6")]
    s["addresses"]=[{"InterfaceIndex":1,"IPAddress":"192.168.1.3","PrefixLength":24,"AddressState":"Preferred"}]
    return s
def warning():
    s=baseline();s["vpn"]=True;s["processes"]=[{"name":"xray-fixture","pid":77,"started":"123456789012345","can_close":True}]
    return s
def xnode():
    n=parse("vless://00000000-0000-4000-8000-000000000001@example.invalid:443?security=tls&type=ws&heartbeatPeriod=30")[0][0]
    return n

class ConflictTests(unittest.TestCase):
    def test_soft_vs_hard_and_identities(self):
        snap=warning();checks,reasons,hard,soft,_,_=tun_windows.conflict_details(snap)
        self.assertFalse(checks["conflicts_clear"]);self.assertFalse(hard);self.assertEqual(len(soft),1)
        self.assertTrue(soft[0]["can_close"])
        bad=copy.deepcopy(snap);bad["processes"][0]["started"]=""
        self.assertTrue(tun_windows.conflict_details(bad)[2])
        bad=copy.deepcopy(snap);bad["proxy"]=True
        self.assertTrue(tun_windows.conflict_details(bad)[2])
        bad=copy.deepcopy(snap);bad["adapters"].append({"Name":"Fixture VM","Status":"Up","HardwareInterface":False,"InterfaceIndex":10,"InterfaceDescription":"Virtual host-only","InterfaceGuid":"12345678-0000-4000-8000-000000000002"})
        bad["routes"].append({"InterfaceIndex":10,"DestinationPrefix":"192.168.57.0/24","NextHop":"0.0.0.0","RouteMetric":10})
        self.assertEqual(len(tun_windows.conflict_details(bad)[3]),2)
        bad["routes"].append({"InterfaceIndex":10,"DestinationPrefix":"8.8.8.0/24","NextHop":"0.0.0.0","RouteMetric":10})
        self.assertTrue(tun_windows.conflict_details(bad)[2])
    def test_override_requires_exact_preflight_and_no_hard(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=legacy.LifecycleTests().make_service(d) if hasattr(legacy.LifecycleTests,"make_service") else (None,None)
            if s is None:self.fail("fixture missing")
            try:
                before=warning()
                with patch("tun_windows.read_snapshot",return_value=before):
                    s._tun_preflight()
                    self.assertEqual(s.tun["status"],"warning")
                    s._tun_preflight(allow_conflicts=True,review=None)
                    self.assertEqual(s.tun["status"],"blocked")
                    s._tun_preflight_result()
                    review=s._tun_review
                    s._tun_preflight(allow_conflicts=True,review=review)
                    self.assertEqual(s.tun["status"],"ready")
                changed=copy.deepcopy(before);changed["processes"][0]["started"]="999999"
                with patch("tun_windows.read_snapshot",return_value=changed):
                    s._tun_preflight(allow_conflicts=True,review=review)
                    self.assertEqual(s.tun["status"],"blocked")
                before["proxy"]=True
                with patch("tun_windows.read_snapshot",return_value=before):
                    s._tun_preflight(allow_conflicts=True,review=review)
                    self.assertEqual(s.tun["status"],"blocked")
                # Local UI evidence not included in shareable diagnostics.
                data=json.dumps(s.diagnostics())
                self.assertNotIn("xray-fixture",data)
                self.assertNotIn("123456789012345",data)
            finally:s.close()
    def test_strong_host(self):
        snap=baseline();binding=tun_windows.physical_binding(snap)
        self.assertEqual(binding["alias"],"fixture-ethernet")
        snap["interfaces"][1]["WeakHostSend"]="Enabled"
        self.assertIsNone(tun_windows.physical_binding(snap))
    def test_observed_soft_warning_same_identity_only(self):
        before=warning();after=legacy.captured(before)
        self.assertTrue(tun_windows.observed_active(after,before,DEVICE))
        after["processes"][0]["started"]="99999"
        self.assertFalse(tun_windows.observed_active(after,before,DEVICE))

class HybridTests(unittest.TestCase):
    def test_public_ip_and_dns_response(self):
        for addr in ("127.0.0.1","10.0.0.1","192.0.2.1","::1","fc00::1","fec0::1","224.0.0.1","64:ff9b::0808:0808","2001:4860::1%foo","2002:0808:0808::1"):
            self.assertIsNone(hybrid_tun.public_ip(addr),addr)
        self.assertEqual(hybrid_tun.public_ip("8.8.8.8"),"8.8.8.8")
        name,wire=hybrid_tun._qname("example.invalid");ident=214
        question=wire+struct.pack("!HH",1,1)
        def response(ip):
            import socket
            return struct.pack("!6H",ident,0x8180,1,1,0,0)+question+b"\xc0\x0c"+struct.pack("!HHIH",1,1,60,4)+socket.inet_aton(ip)
        self.assertEqual(hybrid_tun.parse_dns_response(response("8.8.8.8"),ident,name,1),["8.8.8.8"])
        self.assertEqual(hybrid_tun.parse_dns_response(response("127.0.0.1"),ident,name,1),[])
        with self.assertRaises(ValueError):hybrid_tun.parse_dns_response(response("8.8.8.8"),ident+1,name,1)
    def test_compiler_binding_only_runtime_and_early_guards(self):
        snap=initial();n=xnode();snap["subs"]=[{"nodes":[n]}]
        routes={g:n["id"] for g in META};routes["ru"]="DIRECT"
        candidate,blocked,_=tun_snapshot(snap,routes,lambda *_:True,{n["id"]})
        self.assertFalse(blocked)
        plan={"alias":"fixture-ethernet","path":r"C:\\SmartRoute\\data\\core\\xray\\xray.exe","ips":{n["id"]:"8.8.8.8"},"ipv6":False}
        cfg=compile_config(candidate,19000,19100,"fixture-private-secret-01234",tun_dns="quad9",tun_device=DEVICE,bridge_ports={n["id"]:22200},hybrid_plan=plan)
        self.assertEqual(cfg["rules"][:2],["PROCESS-PATH,"+plan["path"]+",REJECT","IP-CIDR,8.8.8.8/32,REJECT,no-resolve"])
        self.assertEqual(cfg["_xray"]["outbounds"][1],n["outbound"])
        actual=hybrid_tun.bound_bridge(cfg["_xray"],plan)["outbounds"][1]
        self.assertEqual(actual["settings"]["address"],"8.8.8.8")
        self.assertEqual(actual["streamSettings"]["tlsSettings"]["serverName"],"example.invalid")
        self.assertEqual(actual["streamSettings"]["sockopt"],{"interface":"fixture-ethernet"})
        self.assertNotIn("sockopt",n["outbound"]["streamSettings"])
        validate_bridge_config(cfg["_xray"])
        if os.environ.get("SMARTROUTE_TEST_CORE") and os.environ.get("SMARTROUTE_TEST_XRAY"):
            with tempfile.TemporaryDirectory() as d:
                c=Core(d,os.environ["SMARTROUTE_TEST_CORE"],os.environ["SMARTROUTE_TEST_XRAY"])
                c.validate(cfg)
                self.assertFalse(c.running);self.assertFalse(c.bridge.running)
    def test_resolver_no_network_in_mock(self):
        n=xnode()
        with patch("hybrid_tun.doh_resolve",return_value="8.8.8.8") as doh:
            result=hybrid_tun.resolve_nodes({n["id"]:n},{"ipv6":False},"quad9",Mock(is_set=lambda:False))
            self.assertEqual(result,{n["id"]:"8.8.8.8"})
            doh.assert_called_once_with("example.invalid","quad9",1)

if __name__=="__main__":unittest.main()

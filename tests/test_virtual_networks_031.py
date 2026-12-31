"""WSL/Hyper-V adapter classification and local DNS review; synthetic snapshots."""
import copy,json,pathlib,sys,tempfile,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import tun_windows as tw
import test_hybrid_tun_022 as hybrid
import test_tun_020 as legacy
import test_ipv4_only_024 as v4
from app import Service

INDEX=45
ALIAS="vEthernet (WSL (Hyper-V firewall))"
GUID="12345678-0000-4000-8000-000000000045"
LEGACY=["fec0:0:0:ffff::1","fec0:0:0:ffff::2","fec0:0:0:ffff::3"]
def wsl(base=None,dns=None):
    s=copy.deepcopy(hybrid.baseline() if base is None else base)
    s["adapters"].append({"Name":ALIAS,"InterfaceIndex":INDEX,"Status":"Up","HardwareInterface":False,"InterfaceDescription":"Hyper-V Virtual Ethernet Adapter","InterfaceGuid":GUID})
    for family in ("IPv4","IPv6"):
        s["interfaces"].append({"InterfaceIndex":INDEX,"InterfaceAlias":ALIAS,"AddressFamily":family,"Forwarding":"Disabled","WeakHostSend":"Disabled","ConnectionState":"Connected"})
    s["addresses"].append({"InterfaceIndex":INDEX,"IPAddress":"172.23.192.1","PrefixLength":20,"AddressState":"Preferred"})
    for prefix in ("172.23.192.0/20","172.23.192.1/32","172.23.207.255/32","224.0.0.0/4","255.255.255.255/32"):
        s["routes"].append({"InterfaceIndex":INDEX,"DestinationPrefix":prefix,"NextHop":"0.0.0.0","RouteMetric":256})
    if dns:s["dns"].append({"InterfaceIndex":INDEX,"AddressFamily":2,"ServerAddresses":dns})
    return s

class LocalVirtualNetworkTests(unittest.TestCase):
    def test_exact_wsl_shape_with_legacy_dns_not_blocked(self):
        snap=wsl();snap["dns"].append({"InterfaceIndex":INDEX,"AddressFamily":23,"ServerAddresses":LEGACY})
        checks,_,hard,soft,*_=tw.conflict_details(snap)
        self.assertTrue(checks["conflicts_clear"]);self.assertFalse(hard);self.assertFalse(soft)
        self.assertEqual(tw.ignored_adapters(snap)[0]["index"],INDEX)
        self.assertIsNotNone(tw.physical_binding(snap))
        self.assertTrue(tw.observation_report(legacy.captured(snap),snap,legacy.DEVICE,tw.physical_binding(snap))["ok"])

    def test_working_local_dns_becomes_reviewable_not_blocked(self):
        snap=wsl(dns=["172.23.192.2"]);checks,_,hard,soft,*_=tw.conflict_details(snap)
        self.assertFalse(checks["conflicts_clear"]);self.assertFalse(hard)
        self.assertEqual([(r["index"],r["reason"]) for r in soft],[(INDEX,"local_dns")])
        self.assertEqual(tw.ignored_adapters(snap),[])
        self.assertIsNotNone(tw.physical_binding(snap))
        self.assertTrue(tw.observation_report(legacy.captured(snap),snap,legacy.DEVICE,tw.physical_binding(snap))["ok"])
        self.assertFalse(tw.observation_report(legacy.captured(snap),wsl(),legacy.DEVICE)["ok"])

    def test_no_default_public_split_remote_dns_or_forwarding_bypass(self):
        for mutation in (
            lambda s:s["routes"].append({"InterfaceIndex":INDEX,"DestinationPrefix":"0.0.0.0/0","NextHop":"172.23.192.2","RouteMetric":1}),
            lambda s:s["routes"].append({"InterfaceIndex":INDEX,"DestinationPrefix":"0.0.0.0/1","NextHop":"0.0.0.0","RouteMetric":1}),
            lambda s:s["routes"].append({"InterfaceIndex":INDEX,"DestinationPrefix":"8.8.8.0/24","NextHop":"0.0.0.0","RouteMetric":1}),
            lambda s:s["routes"].append({"InterfaceIndex":INDEX,"DestinationPrefix":"10.0.0.0/8","NextHop":"0.0.0.0","RouteMetric":1}),
            lambda s:s["routes"][-1].update(NextHop="172.23.192.2"),
            lambda s:s["dns"][-1].update(ServerAddresses=["8.8.8.8"]),
            lambda s:s["dns"][-1].update(ServerAddresses=["10.1.2.3"]),
            lambda s:s["dns"][-1].update(ServerAddresses=["172.23.192.2","8.8.8.8"]),
            lambda s:s["interfaces"][-1].update(Forwarding="Enabled"),
            lambda s:s["interfaces"][-2].update(WeakHostSend="Enabled"),
            lambda s:s["interfaces"][-2].update(ConnectionState="Disconnected"),
            lambda s:s["adapters"][-1].update(InterfaceDescription="Unknown Tunnel Adapter"),
            lambda s:s["adapters"][-1].update(InterfaceGuid=""),
            lambda s:s["adapters"][-1].update(HardwareInterface=True),
            lambda s:s["addresses"][-1].update(IPAddress="8.8.8.8"),
        ):
            snap=wsl(dns=["172.23.192.2"]);mutation(snap)
            with self.subTest(mutation=mutation):
                self.assertTrue(tw.conflict_details(snap)[2])
                self.assertFalse(tw.ignored_adapters(snap))
                self.assertIsNone(tw.physical_binding(snap))

    def test_ipv4_only_and_local_ipv6(self):
        snap=wsl(v4.ipv4_only(),dns=["172.23.192.2"])
        snap["addresses"].append({"InterfaceIndex":INDEX,"IPAddress":"fd99:1234::1","PrefixLength":64,"AddressState":"Preferred"})
        snap["routes"].append({"InterfaceIndex":INDEX,"DestinationPrefix":"fd99:1234::/64","NextHop":"::","RouteMetric":256})
        self.assertTrue(tw._ipv6_local_only(snap))
        binding=tw.physical_binding(snap);self.assertFalse(binding["ipv6"])
        self.assertTrue(tw.observation_report(v4.captured_v4_only(snap),snap,legacy.DEVICE,binding)["ok"])
        snap["routes"].append({"InterfaceIndex":INDEX,"DestinationPrefix":"::/0","NextHop":"fe80::2","RouteMetric":1})
        self.assertIsNone(tw.physical_binding(snap))

    def test_new_adapter_during_capture_and_actual_conflict(self):
        before=hybrid.baseline();after=legacy.captured(wsl(before))
        self.assertTrue(tw.observation_report(after,before,legacy.DEVICE)["ok"])
        after["dns"].append({"InterfaceIndex":INDEX,"AddressFamily":2,"ServerAddresses":["172.23.192.2"]})
        self.assertFalse(tw.observation_report(after,before,legacy.DEVICE)["ok"])
        after["dns"][-1]["ServerAddresses"]=["8.8.8.8"]
        self.assertFalse(tw.observation_report(after,before,legacy.DEVICE)["ok"])

    def test_app_preflight_allows_exact_review_but_not_remote_dns_and_sanitizes(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=legacy.LifecycleTests().make_service(d)
            try:
                snap=wsl(dns=["172.23.192.2"])
                with patch("tun_windows.read_snapshot",return_value=snap):
                    s._tun_preflight();self.assertEqual(s.tun["status"],"warning")
                    s._tun_preflight_result();review=s._tun_review
                    s._tun_preflight(allow_conflicts=True,review=review)
                    self.assertEqual(s.tun["status"],"ready")
                bad=copy.deepcopy(snap);bad["dns"][-1]["ServerAddresses"]=["8.8.8.8"]
                with patch("tun_windows.read_snapshot",return_value=bad):
                    s._tun_preflight(allow_conflicts=True,review=review)
                    self.assertEqual(s.tun["status"],"blocked")
                report=json.dumps(s.diagnostics())
                for secret in (ALIAS,GUID,"172.23.192.2","8.8.8.8"):self.assertNotIn(secret,report)
            finally:
                s.close();s.store.db.close()
if __name__=="__main__":unittest.main()

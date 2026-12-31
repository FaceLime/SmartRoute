"""IPv4-only hybrid TUN preflight and monitoring: no OS network changes."""
import copy,os,pathlib,tempfile,unittest,sys
from unittest.mock import patch,Mock
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import tun_windows,hybrid_tun
from routing import parse
from app import Service
import test_hybrid_tun_022 as hybrid
import test_tun_020 as legacy

def ipv4_only():
    snap=hybrid.baseline()
    snap["routes"]=[r for r in snap["routes"] if r["DestinationPrefix"]!="::/0"]
    snap["interfaces"]=[r for r in snap["interfaces"] if r["AddressFamily"]=="IPv4"]
    # Windows commonly includes these IPv6 local-only system routes even
    # when the physical IPv6 interface is not present.
    for prefix in ("::1/128","fe80::/64","ff00::/8"):
        snap["routes"].append({"InterfaceIndex":1,"DestinationPrefix":prefix,"NextHop":"::","RouteMetric":256})
    return snap
def captured_v4_only(before):
    snap=legacy.captured(before)
    snap["routes"]=[r for r in snap["routes"] if r["InterfaceIndex"]!=9 or ":" not in r["DestinationPrefix"]]
    snap["dns"][-1]["ServerAddresses"]=["198.18.0.2"]
    return snap

class IPv4OnlyTests(unittest.TestCase):
    def test_missing_ipv6_row_local_only_is_ready(self):
        snap=ipv4_only()
        binding,reason=tun_windows.physical_binding_details(snap)
        self.assertEqual(reason,"ready_ipv4_only");self.assertFalse(binding["ipv6"])
        self.assertEqual(binding["alias"],"fixture-ethernet")
        # A present IPv6 row still requires explicit strong-host semantics.
        snap["interfaces"].append({"InterfaceIndex":1,"InterfaceAlias":"fixture-ethernet","AddressFamily":"IPv6","WeakHostSend":"Enabled","Forwarding":"Disabled","ConnectionState":"Connected"})
        self.assertEqual(tun_windows.physical_binding_details(snap),(None,"ipv6_weak_host_send"))
        snap["interfaces"][-1]["WeakHostSend"]="Disabled"
        self.assertEqual(tun_windows.physical_binding_details(snap)[1],"ready_ipv4_only")
        del snap["interfaces"][-1]["Forwarding"]
        self.assertEqual(tun_windows.physical_binding_details(snap),(None,"ipv6_forwarding"))
    def test_public_ipv6_route_address_default_or_unknown_still_blocks(self):
        attacks=(
            lambda s:s["routes"].append({"InterfaceIndex":1,"DestinationPrefix":"::/0","NextHop":"fe80::1","RouteMetric":1}),
            lambda s:s["routes"].append({"InterfaceIndex":1,"DestinationPrefix":"2001:4860::/32","NextHop":"::","RouteMetric":1}),
            lambda s:s["routes"].append({"InterfaceIndex":1,"DestinationPrefix":"fc00::/7","NextHop":"fe80::1","RouteMetric":1}),
            lambda s:s["addresses"].append({"InterfaceIndex":1,"IPAddress":"2001:4860::1","PrefixLength":64,"AddressState":"Preferred"}),
            lambda s:s["addresses"].append({"InterfaceIndex":2,"IPAddress":"2001:4860::2","PrefixLength":64,"AddressState":"Tentative"}),
            lambda s:s.pop("addresses"),
        )
        for mutate in attacks:
            snap=ipv4_only();mutate(snap)
            self.assertIsNone(tun_windows.physical_binding(snap))
    def test_dual_stack_regression_and_v4_capture_observation(self):
        both=hybrid.baseline();dual,reason=tun_windows.physical_binding_details(both)
        self.assertTrue(dual["ipv6"]);self.assertEqual(reason,"ready")
        self.assertTrue(tun_windows.observed_hybrid(legacy.captured(both),both,legacy.DEVICE,dual))
        self.assertFalse(tun_windows.observed_hybrid(captured_v4_only(both),both,legacy.DEVICE,dual))
        before=ipv4_only();v4=tun_windows.physical_binding(before)
        after=captured_v4_only(before)
        self.assertFalse(tun_windows.observed_ipv6_capture(after,legacy.DEVICE))
        self.assertTrue(tun_windows.observed_hybrid(after,before,legacy.DEVICE,v4))
        # Owned TUN ULA must not be mistaken for an external address.
        after["addresses"].append({"InterfaceIndex":9,"IPAddress":"fdfe:dcba:9876::1","PrefixLength":126,"AddressState":"Preferred"})
        self.assertTrue(tun_windows.observed_hybrid(after,before,legacy.DEVICE,v4))
        after["addresses"].append({"InterfaceIndex":1,"IPAddress":"2001:4860::1","PrefixLength":64,"AddressState":"Preferred"})
        self.assertFalse(tun_windows.observed_hybrid(after,before,legacy.DEVICE,v4))
        # Even with full v6 capture, newly available external v6 must
        # require a fresh preflight rather than silently changing pin mode.
        after=legacy.captured(before)
        after["routes"].append({"InterfaceIndex":1,"DestinationPrefix":"::/0","NextHop":"fe80::1","RouteMetric":10})
        self.assertFalse(tun_windows.observed_hybrid(after,before,legacy.DEVICE,v4))
    def test_v4_resolver_no_aaaa_or_literal_v6_or_forged_plan(self):
        hostname=hybrid.xnode()
        literal=parse("vless://00000000-0000-4000-8000-000000000001@[2001:4860::1]:443?security=tls&sni=example.invalid&type=ws&heartbeatPeriod=30")[0][0]
        self.assertFalse(hybrid_tun.eligible_for_binding(literal,{"ipv6":False}))
        with patch("hybrid_tun.doh_resolve",return_value=None) as dns:
            self.assertEqual(hybrid_tun.resolve_nodes({hostname["id"]:hostname,literal["id"]:literal},{"ipv6":False},"quad9",Mock(is_set=lambda:False)),{})
            dns.assert_called_once_with("example.invalid","quad9",1)
        plan={"alias":"fixture-ethernet","path":"C:\\SmartRoute\\xray.exe","ips":{hostname["id"]:"2001:4860::1"},"ipv6":False}
        with self.assertRaises(Exception):hybrid_tun.guard_rules(plan)
    def test_monitor_stops_on_new_global_v6_and_does_not_probe(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=legacy.LifecycleTests().make_service(d)
            try:
                before=ipv4_only();s._tun_before=before;s._tun_device=legacy.DEVICE;s._tun_binding=tun_windows.physical_binding(before)
                s.tun.update(active=True,hybrid_active=True,status="active");s._tun_last_observation=0
                observed=captured_v4_only(before)
                observed["addresses"].append({"InterfaceIndex":1,"IPAddress":"2001:4860::1","PrefixLength":64,"AddressState":"Preferred"})
                with patch("tun_windows.read_snapshot",return_value=observed),patch("tun_windows.wait_observation",return_value=True):
                    self.assertFalse(s._observe_tun_once())
                self.assertFalse(c.running);self.assertFalse(s.tun["active"]);self.assertTrue(s.cancel_check.is_set())
            finally:s.close()
if __name__=="__main__":unittest.main()

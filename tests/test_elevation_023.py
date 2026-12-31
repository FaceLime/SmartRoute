"""No actual UAC/OS networking operation: identity, events and topology mocks."""
import copy,json,os,pathlib,tempfile,unittest,sys
from unittest.mock import patch,Mock
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import elevation,desktop,tun_windows
import test_hybrid_tun_022 as hybrid
from app import Service

class ElevationTests(unittest.TestCase):
    @unittest.skipUnless(os.name=="nt","Windows read-only token/event smoke")
    def test_native_token_and_named_event_no_elevation(self):
        import secrets
        self.assertRegex(elevation.user_sid(),r"^S-1-")
        self.assertIsInstance(elevation.admin(),bool)
        nonce=secrets.token_hex(24)
        first=second=None
        try:
            first=elevation._event(nonce,"ready",True)
            second=elevation._event(nonce,"ready",False)
            elevation._signal(second)
            self.assertEqual(elevation._wait([first],1),0)
        finally:
            elevation._close(second);elevation._close(first)
    def test_parent_uac_cancel_never_waits_or_signals_go(self):
        with patch("elevation.verified_executable",return_value=pathlib.Path("SmartRoute.exe")),patch("elevation.admin",return_value=False),patch("elevation.user_sid",return_value="S-1-5-21-1"),patch("elevation.root_digest",return_value="f"*64),patch("elevation._event",side_effect=[1,2,3]),patch("elevation._runas",side_effect=elevation._fail("cancelled")),patch("elevation._signal") as signal,patch("elevation._close"),patch("elevation._wait") as wait:
            with self.assertRaises(elevation.ElevationError) as ctx:elevation.ParentHandoff("unused")
            self.assertEqual(ctx.exception.reason,"cancelled");wait.assert_not_called();signal.assert_called_once_with(3)
    def test_child_rejects_different_user_before_event_or_data(self):
        with patch("elevation.verified_executable"),patch("elevation.admin",return_value=True),patch("elevation.user_sid",return_value="S-1-5-21-2"),patch("elevation.root_digest",return_value="f"*64),patch("elevation._event") as event:
            with self.assertRaises(elevation.ElevationError):elevation.await_parent("unused",["a"*48,"S-1-5-21-1","f"*64])
            event.assert_not_called()
    def test_child_awaits_go_after_confirming_same_user_root(self):
        with patch("elevation.verified_executable"),patch("elevation.admin",return_value=True),patch("elevation.user_sid",return_value="S-1-5-21-1"),patch("elevation.root_digest",return_value="f"*64),patch("elevation._event",side_effect=[1,2,3]),patch("elevation._signal") as signal,patch("elevation._wait",return_value=0) as wait,patch("elevation._close"):
            elevation.await_parent("unused",["a"*48,"S-1-5-21-1","f"*64]);signal.assert_called_once_with(1);wait.assert_called_once_with([2,3],150)
    def test_runtime_cancellation_does_not_stop_and_success_defers_go(self):
        with tempfile.TemporaryDirectory() as d:
            runtime=desktop.LocalRuntime(pathlib.Path(d),dev=True)
            with runtime:
                service=runtime.service
                with patch("desktop.ParentHandoff",side_effect=elevation._fail("cancelled")),patch.object(service,"_stop_owned") as stop:
                    runtime.request_elevation();self.assertEqual(service.elevation["status"],"cancelled");stop.assert_not_called();self.assertFalse(service.shutdown.is_set())
                ticket=Mock()
                with patch("desktop.ParentHandoff",return_value=ticket),patch.object(service,"_stop_owned",return_value=True):
                    runtime.request_elevation()
                    self.assertTrue(service.shutdown.is_set())
                    self.assertEqual(service.elevation["status"],"restarting")
                    ticket.finish.assert_not_called()
            self.assertIsNone(runtime.lock)
            self.assertIs(runtime.elevation_handoff,ticket)
            ticket.finish.assert_not_called()
    def test_cleanup_failure_cancels_child_and_does_not_close(self):
        with tempfile.TemporaryDirectory() as d:
            with desktop.LocalRuntime(pathlib.Path(d),dev=True) as runtime:
                ticket=Mock()
                with patch("desktop.ParentHandoff",return_value=ticket),patch.object(runtime.service,"_stop_owned",return_value=False):
                    runtime.request_elevation();ticket.finish.assert_called_once_with(False)
                    self.assertFalse(runtime.service.shutdown.is_set());self.assertEqual(runtime.service.elevation["status"],"failed")

def virtualbox():
    snap=hybrid.baseline();i=20
    snap["adapters"].append({"Name":"VirtualBox Host-Only Network","Status":"Up","HardwareInterface":False,"InterfaceIndex":i,"InterfaceDescription":"VirtualBox Host-Only Ethernet Adapter","InterfaceGuid":"12345678-0000-4000-8000-000000000022"})
    for family in ("IPv4","IPv6"):snap["interfaces"].append({"InterfaceIndex":i,"InterfaceAlias":"VirtualBox Host-Only Network","AddressFamily":family,"Forwarding":"Disabled","WeakHostSend":"Disabled","ConnectionState":"Connected"})
    snap["addresses"].append({"InterfaceIndex":i,"IPAddress":"192.168.56.1","PrefixLength":24,"AddressState":"Preferred"})
    snap["routes"].append({"InterfaceIndex":i,"DestinationPrefix":"192.168.56.0/24","NextHop":"0.0.0.0","RouteMetric":256})
    return snap
class VBoxTests(unittest.TestCase):
    def test_exact_host_only_ignored_no_opt_in(self):
        snap=virtualbox();checks,_,hard,soft,*_=tun_windows.conflict_details(snap)
        self.assertTrue(checks["conflicts_clear"]);self.assertFalse(hard);self.assertFalse(soft)
        self.assertEqual(len(tun_windows.ignored_adapters(snap)),1)
        self.assertIsNotNone(tun_windows.physical_binding(snap))
    def test_legacy_dns_placeholder_only(self):
        snap=virtualbox();snap["dns"].append({"InterfaceIndex":20,"AddressFamily":23,"ServerAddresses":["fec0:0:0:ffff::1","fec0:0:0:ffff::2","fec0:0:0:ffff::3"]})
        self.assertTrue(tun_windows.conflict_details(snap)[0]["conflicts_clear"])
        snap["dns"][-1]["ServerAddresses"].append("192.168.56.2")
        self.assertTrue(tun_windows.conflict_details(snap)[2])
    def test_actual_routes_forwarding_and_dns_hard(self):
        for mut in (
            lambda s:s["routes"].append({"InterfaceIndex":20,"DestinationPrefix":"8.8.8.0/24","NextHop":"0.0.0.0","RouteMetric":1}),
            lambda s:s["routes"][-1].update(NextHop="192.168.56.2"),
            lambda s:s["interfaces"][-1].update(Forwarding="Enabled"),
            lambda s:s["dns"].append({"InterfaceIndex":20,"AddressFamily":2,"ServerAddresses":["192.168.56.2"]}),
        ):
            snap=virtualbox();mut(snap)
            self.assertTrue(tun_windows.conflict_details(snap)[2]);self.assertFalse(tun_windows.ignored_adapters(snap))
    def test_binding_reason_and_ignored_evidence_not_exported(self):
        snap=virtualbox();snap["interfaces"][0]["WeakHostSend"]="Enabled"
        self.assertEqual(tun_windows.physical_binding_details(snap),(None,"ipv4_weak_host_send"))
        with tempfile.TemporaryDirectory() as d:
            s=Service(d,dev=True)
            try:
                s.tun["supported"]=True
                s.import_sub({"name":"Synthetic","text":"vless://00000000-0000-4000-8000-000000000001@example.invalid:443?security=tls&type=ws&heartbeatPeriod=30"})
                with patch("tun_windows.read_snapshot",return_value=snap):s._tun_preflight(hybrid=True)
                self.assertEqual(s.tun["binding_reason"],"ipv4_weak_host_send")
                self.assertEqual(s.tun["xray_schema_count"],1)
                self.assertEqual(s.tun["xray_eligible_count"],0)
                data=json.dumps(s.diagnostics())
                self.assertNotIn("VirtualBox Host-Only Network",data);self.assertIn('"ignored_adapter_count": 1',data)
            finally:s.close()
if __name__=="__main__":unittest.main()

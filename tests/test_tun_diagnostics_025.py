"""Failure phase/observation diagnostics, mock core only; no OS activation."""
import copy,json,pathlib,tempfile,unittest,sys
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import test_tun_020 as legacy
import test_hybrid_tun_022 as hybrid
import test_ipv4_only_024 as ipv4
import tun_windows
from routing import UserError

class TunDiagnosticsTests(unittest.TestCase):
    def test_core_failure_preserved_across_successful_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=legacy.LifecycleTests().make_service(d);before=legacy.baseline()
            def fail(cfg):
                c.last_error={"stage":"startup","reason":"tun_patch_failed","secret":"private.example"}
                c.bridge.last_error="xray_start_failed"
                raise RuntimeError("private.example token")
            def restore(cfg):c.running=True;c.config=cfg;c.last_error=None;c.bridge.last_error=None
            c.start_tun.side_effect=fail;c.start.side_effect=restore
            try:
                with patch("tun_windows.read_snapshot",return_value=before),patch("tun_windows.wait_observation",return_value=True):
                    with self.assertRaises(UserError):s._start_tun("quad9")
                err=s.tun["start_error"]
                self.assertEqual(err["phase"],"core_start");self.assertEqual(err["core_reason"],"tun_patch_failed")
                self.assertEqual(err["bridge_reason"],"xray_start_failed");self.assertTrue(err["isolated_restored"])
                self.assertEqual(s.tun["cleanup"],"verified");self.assertTrue(c.running)
                self.assertNotIn("private.example",json.dumps(s.diagnostics()))
            finally:s.close()
    def test_adapter_observation_failure_reason_and_booleans(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=legacy.LifecycleTests().make_service(d);before=legacy.baseline()
            def launch(cfg):c.running=True;c.config=cfg
            c.start_tun.side_effect=launch;c.start.side_effect=launch
            def observe(predicate,*args,**kwargs):
                if s.tun["start_phase"]=="adapter_observation":
                    after=legacy.captured(before);after["adapters"][-1]["Name"]=s._tun_device
                    for row in after["interfaces"]:
                        if row["InterfaceIndex"]==9:row["InterfaceAlias"]=s._tun_device
                    after["dns"][-1]["ServerAddresses"]=["fdfe:dcba:9876::2"]
                    return predicate(after)
                return True
            try:
                with patch("tun_windows.read_snapshot",return_value=before),patch("tun_windows.wait_observation",side_effect=observe):
                    with self.assertRaises(UserError):s._start_tun("quad9")
                error=s.tun["start_error"]
                self.assertEqual(error["phase"],"adapter_observation");self.assertEqual(error["reason"],"ipv4_dns_missing")
                self.assertTrue(error["observation"]["adapter_up"]);self.assertTrue(error["observation"]["ipv4_split_routes"])
                self.assertFalse(error["observation"]["ipv4_dns"]);self.assertTrue(error["isolated_restored"])
                data=json.dumps(s.diagnostics());self.assertNotIn("fixture-ethernet",data);self.assertNotIn("198.18.0.2",data)
            finally:s.close()
    def test_binding_diagnostic_detects_new_external_v6(self):
        before=ipv4.ipv4_only();binding=tun_windows.physical_binding(before)
        after=ipv4.captured_v4_only(before)
        self.assertTrue(tun_windows.observation_report(after,before,legacy.DEVICE,binding)["ok"])
        after["addresses"].append({"InterfaceIndex":1,"IPAddress":"2001:4860::1","PrefixLength":64,"AddressState":"Preferred"})
        report=tun_windows.observation_report(after,before,legacy.DEVICE,binding)
        # New global IPv6 with no corresponding row is incomplete evidence.
        self.assertFalse(report["ok"]);self.assertEqual(report["reason"],"forwarding_evidence_invalid")
        self.assertNotIn("2001:4860",json.dumps(report))
        after["interfaces"].append({"InterfaceIndex":1,"InterfaceAlias":"fixture-ethernet","AddressFamily":"IPv6","WeakHostSend":"Disabled","Forwarding":"Disabled","ConnectionState":"Connected"})
        report=tun_windows.observation_report(after,before,legacy.DEVICE,binding)
        self.assertFalse(report["ok"]);self.assertEqual(report["reason"],"binding_changed")
        self.assertEqual(report["binding_reason"],"ipv6_egress_unconfirmed");self.assertFalse(report["external_ipv6_absent"])
        self.assertNotIn("2001:4860",json.dumps(report))
if __name__=="__main__":unittest.main()

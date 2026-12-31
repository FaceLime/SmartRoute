"""Additional independent local-only/dormant fixture checks; no network activation."""
import copy,pathlib,unittest,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import tun_windows as tw
import test_tun_020 as legacy
import test_ipv4_only_024 as v4
class ProjectionTests(unittest.TestCase):
    def test_exact_unreachable_legacy_dns_on_ipv4_only_physical(self):
        before=v4.ipv4_only()
        before["dns"].append({"InterfaceIndex":1,"AddressFamily":23,"ServerAddresses":["fec0:0:0:ffff::1","fec0:0:0:ffff::2","fec0:0:0:ffff::3"]})
        binding=tw.physical_binding(before)
        self.assertIsNotNone(binding)
        for after in (legacy.captured(before),v4.captured_v4_only(before)):
            self.assertTrue(tw.observation_report(after,before,legacy.DEVICE,binding)["ok"])
            bad=copy.deepcopy(after);bad["dns"][1]["ServerAddresses"]=["fec0:0:0:ffff::1"]
            self.assertEqual(tw.observation_report(bad,before,legacy.DEVICE,binding)["reason"],"forwarding_evidence_invalid")
    def test_dormant_unrelated_missing_guid_not_exempted_or_blocked(self):
        before=legacy.baseline()
        before["adapters"].append({"Name":"Dormant fixture","Status":"Disconnected","HardwareInterface":False,"InterfaceIndex":88,"InterfaceGuid":""})
        after=legacy.captured(before)
        self.assertTrue(tw.observation_report(after,before,legacy.DEVICE)["ok"])
        bad=copy.deepcopy(after);bad["adapters"][1]["Status"]="Up"
        self.assertFalse(tw.observation_report(bad,before,legacy.DEVICE)["ok"])
    def test_dormant_owned_cleanup_no_forwarding_or_routes(self):
        before=v4.ipv4_only();after=legacy.captured(before)
        after["adapters"][-1]["Status"]="Disconnected"
        for row in after["interfaces"]:
            if row["InterfaceIndex"]==9:row["ConnectionState"]="Disconnected"
        after["forwarding"]=False
        after["routes"]=[r for r in after["routes"] if r["InterfaceIndex"]!=9]
        after["dns"][-1]["ServerAddresses"]=[]
        self.assertTrue(tw.observed_restored(after,before,legacy.DEVICE))
        after["interfaces"][-2]["ConnectionState"]="Connected";after["forwarding"]=True
        self.assertFalse(tw.observed_restored(after,before,legacy.DEVICE))
if __name__=="__main__":unittest.main()

"""Regression cases for actual observed HTTP targets and new local interfaces."""
import copy,pathlib,sqlite3,sys,tempfile,time,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from app import Store
from routing import META,PROBE_REVISIONS
import tun_windows as tw
import test_hybrid_tun_022 as hybrid
import test_tun_020 as legacy
from test_virtual_networks_031 import wsl,INDEX,GUID
class ProbeTargetTests(unittest.TestCase):
    def test_correct_documented_targets_and_revision_history(self):
        self.assertEqual(META["steam_chat"][2:4],("https://steamcommunity.com/chat/","200-399"))
        self.assertEqual(META["discord_media"][2:4],("https://cdn.discordapp.com/embed/avatars/0.png","200"))
        self.assertEqual(META["4pda"][3],"200-399")
        with tempfile.TemporaryDirectory() as d:
            db=sqlite3.connect(pathlib.Path(d)/"history.sqlite3")
            db.executescript("CREATE TABLE probes(t REAL,g TEXT,n TEXT,status TEXT,delay INTEGER,reason TEXT,http_code INTEGER);CREATE TABLE events(t REAL,msg TEXT);")
            for g,code,status in (("steam_chat",404,"fail"),("discord_media",403,"uncertain"),("4pda",403,"uncertain")):
                db.execute("INSERT INTO probes VALUES(?,?,?,?,?,?,?)",(time.time(),g,"fixture",status,10,"fixture",code))
            db.commit();db.close()
            store=Store(d,dev=True)
            try:
                self.assertEqual(store.hist("steam_chat","fixture"),[])
                self.assertEqual(store.hist("discord_media","fixture"),[])
                self.assertEqual(store.hist("4pda","fixture")[0]["status"],"uncertain")
                store.record("steam_chat","fixture","ok",1,"expected_http_status",302)
                self.assertEqual(store.hist("steam_chat","fixture")[0]["http_code"],302)
                self.assertEqual(store.db.execute("SELECT COUNT(*) FROM probes WHERE g='steam_chat'").fetchone()[0],2)
            finally:store.db.close()
class GenericLocalAdapterTests(unittest.TestCase):
    def test_new_unknown_driver_proven_local_and_no_ip_participation(self):
        before=hybrid.baseline();local=wsl(before)
        local["adapters"][-1]["InterfaceDescription"]="Unrecognized virtual adapter fixture"
        self.assertTrue(tw.conflict_details(local)[0]["conflicts_clear"])
        self.assertEqual(tw.ignored_adapters(local)[0]["index"],INDEX)
        self.assertTrue(tw.observation_report(legacy.captured(local),before,legacy.DEVICE)["ok"])
        self.assertTrue(tw.observed_restored(local,before,legacy.DEVICE))
        l2=copy.deepcopy(before);l2["adapters"].append({"Name":"Link-only fixture","Status":"Up","HardwareInterface":False,"InterfaceIndex":INDEX,"InterfaceDescription":"Unrecognized Ethernet","InterfaceGuid":GUID})
        self.assertTrue(tw.observation_report(legacy.captured(l2),before,legacy.DEVICE)["ok"])
        self.assertTrue(tw.observed_restored(l2,before,legacy.DEVICE))
    def test_remote_route_dns_or_lack_of_topology_never_exempt(self):
        before=hybrid.baseline();local=wsl(before)
        local["adapters"][-1]["InterfaceDescription"]="Unknown tunnel"
        for mutate in (
            lambda s:s["routes"].append({"InterfaceIndex":INDEX,"DestinationPrefix":"0.0.0.0/0","NextHop":"172.23.192.2","RouteMetric":1}),
            lambda s:s["routes"].append({"InterfaceIndex":INDEX,"DestinationPrefix":"8.8.8.0/24","NextHop":"0.0.0.0","RouteMetric":1}),
            lambda s:s["dns"].append({"InterfaceIndex":INDEX,"AddressFamily":2,"ServerAddresses":["172.23.192.2"]}),
            lambda s:s["addresses"].pop(),
            lambda s:s["adapters"][-1].update(InterfaceGuid=s["adapters"][0]["InterfaceGuid"]),
            lambda s:s["interfaces"][-2].update(Forwarding="Enabled"),
        ):
            snap=copy.deepcopy(local);mutate(snap)
            report=tw.observation_report(legacy.captured(snap),before,legacy.DEVICE,allow_local_adapter_changes=True)
            self.assertFalse(report["ok"],report)
    def test_unknown_adapter_diagnostic_uses_only_fixed_categories(self):
        before=hybrid.baseline();local=wsl(before)
        local["adapters"][-1]["InterfaceDescription"]="Private fixture name not to export"
        local["addresses"].pop()
        report=tw.observation_report(legacy.captured(local),before,legacy.DEVICE)
        self.assertFalse(report["ok"]);self.assertEqual(report["reason"],"new_virtual_adapter")
        self.assertEqual(report["new_virtual_kind_counts"],{"other":1})
        self.assertEqual(report["new_virtual_evidence_counts"],{"address":1})
        self.assertEqual(report["new_soft_kind_counts"],{"other_adapter":1})
        self.assertNotIn("Private fixture",str(report));self.assertNotIn("172.23.",str(report))
if __name__=="__main__":unittest.main()

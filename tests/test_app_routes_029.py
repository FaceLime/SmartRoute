import json,tempfile,pathlib,unittest,sys,copy
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import app,routing,installed_apps
P=r'C:\Program Files\Example\Example.exe'; Q=r'C:\Apps\Other.exe'
def row(path,name):return {"id":installed_apps._id("path",path.casefold()),"name":name,"path":path,"source":"uninstall","reason":None}
A=row(P,"Private Example");B=row(Q,"Private Other")
def scan(*rows):return {"supported":True,"status":"ok","apps":list(rows)}
class AppRouteTests(unittest.TestCase):
    def test_inventory_baseline_choice_draft_privacy(self):
        with tempfile.TemporaryDirectory() as d:
            service=app.Service(d,dev=True)
            try:
                with patch.object(installed_apps,"scan_installed_apps",return_value=scan(A)):service._scan_apps_once()
                self.assertEqual(service.state()["apps_inventory"]["new_ids"],[])
                with patch.object(installed_apps,"scan_installed_apps",return_value=scan(A,B)):service._scan_apps_once()
                self.assertEqual(service.state()["apps_inventory"]["new_ids"],[B["id"]]);self.assertFalse(service.core.running)
                with self.assertRaises(routing.UserError):service.action("app_route",{"id":B["id"],"choice":"DIRECT","confirm":1})
                with self.assertRaises(routing.UserError):service.action("app_route",{"id":B["id"],"choice":"DIRECT","confirm":True,"path":P})
                with patch.object(installed_apps,"safe_executable_path",side_effect=lambda p:p):service.action("app_route",{"id":B["id"],"choice":"DIRECT","confirm":True})
                self.assertFalse(service.core.running);self.assertEqual(service.st["apps_inventory"]["new_ids"],[])
                self.assertEqual(service.st["app_routes"][B["id"]]["choice"],"DIRECT")
                report=json.dumps(service.diagnostics());self.assertNotIn(B["id"],report);self.assertNotIn("Private Other",report);self.assertNotIn("Other.exe",report)
                with patch.object(installed_apps,"safe_executable_path",return_value=None):
                    with self.assertRaises(routing.UserError):service.action("app_route",{"id":B["id"],"choice":"discord"})
                service.action("app_route",{"id":B["id"],"choice":"inherit"});self.assertEqual(service.st["app_routes"],{})
            finally:service.close()
    def test_compile_exact_after_lan_before_domains_and_missing(self):
        st=routing.initial();st["app_routes"]={A["id"]:{"path":P,"choice":"discord"},B["id"]:{"path":Q,"choice":"DIRECT"}}
        with patch.object(installed_apps,"safe_executable_path",side_effect=lambda p:p if p==P else None):
            with self.assertRaises(routing.UserError):routing.compile_config(st,19000,19100,"secret")
        del st["app_routes"][B["id"]]
        with patch.object(installed_apps,"safe_executable_path",side_effect=lambda p:p):cfg=routing.compile_config(st,19000,19100,"secret")
        rule="PROCESS-PATH,"+P+",SR-discord";self.assertIn(rule,cfg["rules"]);self.assertEqual(cfg["rules"].index(rule),len(routing.LAN));self.assertNotIn("PROCESS-PATH,"+Q+",DIRECT",cfg["rules"])
        st["app_routes"][A["id"]]["path"]=P+",DIRECT"
        with self.assertRaises(routing.UserError):routing.compile_config(st,19000,19100,"secret")
    def test_pending_and_rollback_comparison(self):
        with tempfile.TemporaryDirectory() as d:
            service=app.Service(d,dev=True)
            try:
                st=copy.deepcopy(service.st);st["app_routes"]={A["id"]:{"path":P,"choice":"discord"}}
                self.assertTrue(service._configuration_changed(st,service.st));self.assertFalse(service._configuration_changed(st,copy.deepcopy(st)))
                service.st["last_good"]=copy.deepcopy(service.st);service.st["app_routes"]=st["app_routes"]
                with patch.object(installed_apps,"safe_executable_path",side_effect=lambda p:p):service._apply(rollback=True,start_allowed=False)
                self.assertEqual(service.st["app_routes"],{});self.assertFalse(service.core.running)
            finally:service.close()
if __name__=="__main__":unittest.main()

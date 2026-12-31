"""Integration regressions; synthetic app paths/processes, no network changes."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import app
import installed_apps as inventory
import routing
from test_app_routes_029 import A, B, P, Q, scan
import test_tun_020 as fixture


class InventoryRuntimeQA(unittest.TestCase):
    def test_running_draft_and_stale_path_never_silently_drop_protected_rule(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=fixture.LifecycleTests().make_service(d)
            try:
                def start(cfg):
                    c.config=copy.deepcopy(cfg);c.running=True
                c.start.side_effect=start
                def collect(*rows):
                    with patch.object(inventory,"scan_installed_apps",return_value=scan(*rows)):s._scan_apps_once()
                collect(A);collect(A,B)
                self.assertEqual(s._inventory_state(s.st,s.active,True)["new_ids"],[B["id"]])
                self.assertEqual(s.st.get("app_routes",{}),{})
                c.start.assert_not_called();c.stop.assert_not_called()
                with patch.object(inventory,"safe_executable_path",side_effect=lambda p:p):
                    s.action("app_route",{"id":A["id"],"choice":"discord"})
                    row=next(x for x in s._inventory_state(s.st,s.active,True)["apps"] if x["id"]==A["id"])
                    self.assertEqual((row["choice"],row["applied_choice"],row["pending"]),("discord","inherit",True))
                    c.start.assert_not_called();c.stop.assert_not_called()
                    s.apply()
                rule="PROCESS-PATH,"+P+",SR-discord"
                self.assertEqual(c.config["rules"].index(rule),len(routing.LAN))
                row=next(x for x in s._inventory_state(s.st,s.active,True)["apps"] if x["id"]==A["id"])
                self.assertEqual((row["choice"],row["applied_choice"],row["pending"]),("discord","discord",False))
                old_cfg=copy.deepcopy(c.config);old_active=copy.deepcopy(s.active)
                c.start.reset_mock();c.stop.reset_mock();c.validate.reset_mock()
                # Rescan finds a different executable; no implicit permission or
                # automatic deletion of the explicitly protected saved rule.
                collect(B)
                stale=next(x for x in s._inventory_state(s.st,s.active,True)["apps"] if x["id"]==A["id"])
                self.assertFalse(stale["routable"])
                self.assertEqual(stale["choice"],"discord")
                with patch.object(inventory,"safe_executable_path",side_effect=lambda p:p if p==Q else None):
                    with self.assertRaises(routing.UserError):s.apply()
                    c.start.assert_not_called();c.stop.assert_not_called();c.validate.assert_not_called()
                    self.assertEqual(c.config,old_cfg);self.assertEqual(s.active,old_active)
                    s.action("app_route",{"id":A["id"],"choice":"inherit"})
                    s.apply()
                self.assertNotIn(rule,c.config["rules"])
                self.assertEqual(s.active["app_routes"],{})
                report=json.dumps(s.diagnostics())
                for private in (P,Q,A["id"],B["id"],A["name"],B["name"]):self.assertNotIn(json.dumps(private)[1:-1],report)
            finally:s.close()


class BridgeRuntimeQA(unittest.TestCase):
    def test_exact_exit_snapshotted_before_cleanup_and_stale_ignored(self):
        for verified in (True,False):
            with self.subTest(verified=verified),tempfile.TemporaryDirectory() as d:
                s,c=fixture.LifecycleTests().make_service(d)
                try:
                    owned=object();c.bridge.proc=owned;c.bridge.running=False
                    c.config["_xray"]={"synthetic":True}
                    detail={"exit_code":2,"exit_category":"go_socks_domain_address_panic","stderr_present":True,"stderr_capture_complete":True}
                    order=[]
                    def capture(p):
                        self.assertIs(p,owned);self.assertIs(c.bridge.proc,owned)
                        order.append("capture");return detail
                    c.bridge.runtime_exit_detail.side_effect=capture
                    def cleanup():
                        order.append("cleanup");c.bridge.proc=None;c.running=not verified;return verified
                    with patch.object(s,"_stop_owned",side_effect=cleanup) as stop:
                        s._bridge_exited(object())
                        stop.assert_not_called();c.bridge.runtime_exit_detail.assert_not_called()
                        s._bridge_exited(owned)
                        self.assertEqual(order,["capture","cleanup"])
                        reason="xray_exited" if verified else "xray_stop_failed"
                        self.assertEqual(s.core_error,{"stage":"runtime","reason":reason,**detail})
                        report=s.diagnostics()
                        rows=[r for r in report["diagnostic_events"] if r["action"]=="xray_runtime"]
                        self.assertEqual(len(rows),1)
                        self.assertEqual({k:v for k,v in rows[0].items() if k not in ("timestamp","action","outcome")},{"reason":reason,**detail})
                        self.assertEqual(report["core"]["error"],s.core_error)
                        self.assertEqual(report["core"]["running"],not verified)
                finally:s.close()
if __name__=="__main__":unittest.main()

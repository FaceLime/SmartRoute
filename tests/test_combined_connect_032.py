"""Integration of fast one-click with the scoped local-network review.
No host TUN, private nodes or external requests.
"""
import json,pathlib,sys,tempfile,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import tun_windows as tw
import test_tun_020 as legacy
from test_one_click_qa_028 import make,soft,wait,observation
from test_virtual_networks_031 import wsl
class CombinedConnectTests(unittest.TestCase):
    def test_one_review_fast_start_and_virtual_dns_arrival(self):
        for opt_in in (False,True):
            with self.subTest(opt_in=opt_in),tempfile.TemporaryDirectory() as d:
                s,c=make(d,healthy=False)
                before=soft()
                after=wsl(before,dns=["172.23.192.2"])
                c.probe_detail.return_value={"status":"ok","delay":3,"reason":"expected_http_status","http_code":200}
                try:
                    connect={"confirm":True,"dns":"quad9","hybrid":False,"allow_local_adapter_changes":opt_in}
                    with patch.object(tw,"read_snapshot",return_value=before),patch.object(tw,"wait_observation",side_effect=observation(s,c,before)):
                        s.action("tun_connect",connect);wait(lambda:not s.task)
                        self.assertEqual(s.tun["connect_phase"],"warning",s.result)
                        self.assertTrue(s.tun["route_override_available"]);self.assertTrue(s.tun["conflict_override_available"])
                        self.assertEqual(s.tun["connect_allow_local_adapter_changes"],opt_in)
                        c.probe_detail.assert_not_called()
                        data={**connect,"allow_conflicts":True,"allow_unverified_routes":True,"connect_attempt":s.tun["connect_attempt"]}
                        with self.assertRaises(Exception):s.action("tun_start",{**data,"allow_local_adapter_changes":not opt_in})
                        s.action("tun_start",data);wait(lambda:not s.task)
                        self.assertTrue(s.tun["active"],s.result);self.assertEqual(s.tun["local_adapter_changes_allowed"],opt_in)
                        self.assertFalse(s.matrix_job)
                        if s._connect_probe_thread:wait(lambda:not s._connect_probe_thread.is_alive())
                    s._tun_last_observation=0
                    current=legacy.captured(after);current["adapters"][-1]["Name"]=s._tun_device
                    for row in current["interfaces"]:
                        if row["InterfaceIndex"]==9:row["InterfaceAlias"]=s._tun_device
                    with patch.object(tw,"read_snapshot",side_effect=[current,after]):
                        self.assertEqual(s._observe_tun_once(),opt_in)
                    if opt_in:
                        self.assertTrue(s.tun["active"]);self.assertTrue(s.tun["local_adapter_warning"])
                        self.assertEqual(s.tun["local_adapter_warning_count"],1)
                        self.assertTrue(s._tun_marker.exists())
                        with patch.object(tw,"read_snapshot",return_value=after):
                            s.action("tun_stop",{})
                    self.assertFalse(s.tun["active"]);self.assertEqual(s.tun["cleanup"],"verified");self.assertFalse(s._tun_marker.exists())
                    self.assertFalse(s.tun["local_adapter_changes_allowed"])
                    self.assertNotIn("allow_local_adapter_changes",json.dumps(s.st.get("tun_preferences",{})))
                finally:
                    with patch.object(tw,"wait_observation",return_value=True):s.close()
                    s.store.db.close()
if __name__=="__main__":unittest.main()

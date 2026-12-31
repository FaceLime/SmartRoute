"""One-click background repair changes only a proven eligible unpinned route."""
import pathlib,sys,tempfile,unittest,copy
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import routing as r,tun_windows as tw
import test_tun_020 as legacy
from test_one_click_qa_028 import make,connect,continuation,observation,wait

class BackgroundRepairTests(unittest.TestCase):
    def test_only_failed_unpinned_group_selects_verified_protected_alternative(self):
        for g,pinned in (("4pda",False),("4pda",True),("chatgpt",False),("openai",False),("default",False)):
            with self.subTest(group=g,pinned=pinned),tempfile.TemporaryDirectory() as d:
                s,c=make(d,healthy=None);before=legacy.baseline();_,safe,plain,_=legacy.prepared()
                alt=r.normalize({"name":"Other TLS fixture","type":"vless","tls":True,"server":"alt.invalid","port":443,"uuid":"00000000-0000-4000-8000-000000000033"})
                for snap in (s.st,s.active):
                    snap["subs"][0]["nodes"].append(copy.deepcopy(alt))
                    snap["groups"][g].update(mode="fixed" if pinned else "vpn",pin=safe["id"] if pinned else "",selected=safe["id"])
                c.probe_detail.side_effect=lambda node,url,expect,timeout: {"status":"uncertain","delay":None,"reason":"http_access_or_rate_limit","http_code":403} if node==safe["id"] and url==r.META[g][2] else {"status":"ok","delay":8,"reason":"expected_http_status","http_code":200}
                def select(group,node):
                    s.routes.return_value[group]=node
                c.select.side_effect=select
                try:
                    with patch.object(tw,"read_snapshot",return_value=before),patch.object(tw,"wait_observation",side_effect=observation(s,c,before)):
                        connect(s);self.assertEqual(s.tun["connect_phase"],"warning",s.result)
                        continuation(s,s.tun["connect_attempt"],routes=True);self.assertTrue(s.tun["active"],s.result)
                        wait(lambda:not s._connect_probe_thread.is_alive())
                        protected=pinned or g in {"chatgpt","openai","default"}
                        self.assertEqual(s.routes()[g],safe["id"] if protected else alt["id"])
                        self.assertEqual(s.st["groups"][g]["selected"],safe["id"])
                        if protected:c.select.assert_not_called()
                        else:
                            c.select.assert_called_once_with(g,alt["id"])
                            attempts=[e for e in s.store.diagnostic_rows() if e["action"]=="tun_connect_repair"]
                            self.assertEqual([(e["group"],e["outcome"]) for e in attempts],[(g,"ok")])
                        self.assertTrue(s.tun["active"]);self.assertFalse(s.matrix_job)
                finally:
                    with patch.object(tw,"wait_observation",return_value=True):s.close()
                    s.store.db.close()
if __name__=="__main__":unittest.main()

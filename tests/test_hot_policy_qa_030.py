"""Independent hot selector policy/lifecycle tests, synthetic TUN state only."""
import copy
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import app
import routing
import test_tun_020 as fixture

G="discord"
SESSION="synthetic-hot-session"


def make():
    tmp=tempfile.TemporaryDirectory()
    s,c=fixture.LifecycleTests().make_service(tmp.name)
    a,b,excluded=[routing.normalize({"name":name,"type":"vless","tls":True,"server":"fixture.invalid","port":port,"uuid":"00000000-0000-4000-8000-000000000001"}) for name,port in (("Alpha",443),("Beta",444),("Excluded",445))]
    excluded["excluded"]=True
    plain=routing.normalize({"name":"Plain","type":"http","server":"fixture.invalid","port":8888})
    xray,_=routing.parse("vless://00000000-0000-4000-8000-000000000033@127.0.0.1:443?security=tls&type=ws&heartbeatPeriod=1")
    original=routing.initial();original["subs"]=[{"nodes":[a,b,excluded,plain]+xray}]
    routes={g:a["id"] for g in routing.META}
    for group in original["groups"].values():group.update(mode="vpn",selected=a["id"])
    active,blocked,degraded=routing.tun_snapshot(original,routes,lambda *args:True)
    assert not blocked and not degraded
    c.config=routing.compile_config(active,19000,19100,"fixture",tun_dns="cloudflare",tun_device=fixture.DEVICE)
    s.store.state=copy.deepcopy(original);s.st["last_good"]=copy.deepcopy(original)
    s.active=active;s._tun_original=copy.deepcopy(original);s._hot_session=SESSION;s.tun.update(active=True,status="active")
    c.bridge.running=False
    s.routes=Mock(side_effect=lambda:dict(routes));s._healthy_tun=Mock(return_value=True)
    c.select.side_effect=lambda g,n:routes.__setitem__(g,n)
    c.probe_detail.return_value={"status":"ok","delay":10,"reason":"ok","http_code":200}
    return tmp,s,c,routes,a,b,excluded,plain,xray[0]


def wait(s):
    end=time.monotonic()+5
    while s.task and time.monotonic()<end:time.sleep(.01)
    assert not s.task


def action(s,node,group=G,**kw):
    d=dict(group=group,node=node,session=SESSION,confirm=True)
    d.update(kw);s.action("hot_route",d);wait(s)


def policy(s,mode,group=G,**kw):
    d=dict(group=group,mode=mode,region="",fixed="",allow_direct=False,session=SESSION,confirm=True)
    d.update(kw);s.action("hot_policy",d);wait(s)


class HotPolicyIndependentQA(unittest.TestCase):
    def setUp(self):
        self.tmp,self.s,self.c,self.routes,self.a,self.b,self.excluded,self.plain,self.xray=make()
        self.c.start.side_effect=AssertionError("no restart")
        self.c.start_tun.side_effect=AssertionError("no native TUN")
        self.addCleanup(self.tmp.cleanup)
        def cleanup():
            self.s.tun.update(active=False,status="stopped")
            self.s._tun_original=None;self.s._hot_session=None
            self.s.close()
        self.addCleanup(cleanup)
    def no_restart(self):
        self.c.start.assert_not_called();self.c.start_tun.assert_not_called();self.c.stop.assert_not_called()
    def test_exact_pools_consent_and_structural_pending(self):
        s,c=self.s,self.c
        snapshot=copy.deepcopy(c.config)
        pool=s._hot_pool(G);self.assertEqual(set(pool),{self.a["id"],self.b["id"],"REJECT","DIRECT"})
        for group in ("default","opencode"):
            self.assertNotIn("DIRECT",s._hot_pool(group))
            with self.assertRaises(routing.UserError):action(s,"DIRECT",group,confirm_direct=True)
        for node in (self.excluded,self.plain,self.xray):
            with self.assertRaises(routing.UserError):action(s,node["id"])
        with self.assertRaises(routing.UserError):action(s,"DIRECT")
        with self.assertRaises(routing.UserError):action(s,"DIRECT",confirm_direct=1)
        with self.assertRaises(routing.UserError):action(s,self.b["id"],confirm=1)
        with self.assertRaises(routing.UserError):action(s,self.b["id"],session="stale")
        # A new draft node is never hot-admitted.
        newcomer=routing.normalize({"name":"New","type":"vless","tls":True,"server":"fixture.invalid","port":446,"uuid":"00000000-0000-4000-8000-000000000001"})
        s.st["subs"][0]["nodes"].append(newcomer)
        self.assertTrue(s.state()["hot_switch"]["structural_pending"])
        with self.assertRaises(routing.UserError):action(s,newcomer["id"])
        c.select.assert_not_called()
        action(s,self.b["id"])
        self.assertEqual(s.result_status,"ok",s.result)
        for snap in (s.active,s._tun_original,s.st,s.st["last_good"]):
            self.assertEqual((snap["groups"][G]["mode"],snap["groups"][G]["pin"],snap["groups"][G]["selected"]),("fixed",self.b["id"],self.b["id"]))
        self.assertEqual(self.routes["steam"],self.a["id"])
        self.assertTrue(s.state()["hot_switch"]["structural_pending"])
        self.assertFalse(next(g for g in s.state()["groups"] if g["id"]==G)["hot_policy_pending"])
        self.assertEqual(c.config,snapshot)
        # Exact regional policy is applied without selecting another node.
        policy(s,"region",region="Beta")
        self.assertEqual(s.result_status,"ok",s.result)
        self.assertEqual(self.routes[G],self.b["id"])
        policy(s,"region",region="not-present")
        self.assertEqual(s.result_status,"ok",s.result)
        self.assertEqual(self.routes[G],"REJECT")
        action(s,self.b["id"])
        self.assertEqual(self.routes[G],self.b["id"])
        # Excluding an already loaded node changes the draft and removes it
        # from future hot choices, but still permits changing away from it.
        s.action("exclude",{"node":self.b["id"],"excluded":True})
        self.assertNotIn(self.b["id"],s._hot_pool(G))
        with self.assertRaises(routing.UserError):action(s,self.b["id"])
        action(s,self.a["id"])
        self.assertEqual(s.result_status,"ok",s.result)
        self.assertEqual(self.routes[G],self.a["id"])
        with self.assertRaises(routing.UserError):s.action("pin",{"group":G,"node":"DIRECT"})
        # Explicit direct consent applies just one noncritical group.
        action(s,"DIRECT",confirm_direct=True)
        self.assertEqual(s.result_status,"ok",s.result);self.assertEqual(self.routes[G],"DIRECT")
        self.assertEqual(self.routes["default"],self.a["id"])
        policy(s,"block")
        self.assertEqual(s.result_status,"ok",s.result);self.assertEqual(self.routes[G],"REJECT")
        self.assertEqual(s.st["groups"][G]["mode"],"block")
        with self.assertRaises(routing.UserError):s.set_route(G,"DIRECT",False)
        # Portable saved snapshot retains the intentional per-group policy.
        saved=app.Store(self.tmp.name,dev=True)
        try:
            self.assertEqual(saved.state["groups"][G]["mode"],"block")
            self.assertEqual(saved.state["last_good"]["groups"][G]["mode"],"block")
            self.assertEqual(saved.state["groups"]["steam"],s.st["groups"]["steam"])
        finally:saved.db.close()
        self.no_restart()
    def test_unverified_review_exact_one_shot_and_stop_race(self):
        s,c=self.s,self.c
        b=self.b["id"]
        s._healthy_tun.side_effect=lambda g,n:n!=b
        c.probe_detail.return_value={"status":"fail","delay":None,"reason":"timeout","http_code":None}
        with self.assertRaises(routing.UserError):action(s,b,confirm_unverified=True,review="invented")
        action(s,b)
        self.assertEqual(s.result_status,"error")
        review=s.state()["hot_switch"]["review"]
        self.assertEqual((review["group"],review["node"],review["session"]),(G,b,SESSION))
        self.assertNotIn(review["token"],json.dumps(s.diagnostics()))
        for kw in (dict(group="steam"),dict(node=self.a["id"]),dict(session="stale"),dict(review="wrong")):
            d=dict(group=G,node=b,session=SESSION,confirm=True,confirm_unverified=True,review=review["token"]);d.update(kw)
            with self.assertRaises(routing.UserError):s.action("hot_route",d)
        c.select.assert_not_called()
        # The same token cannot authorize a different draft policy, and
        # expires even without unrelated activity.
        original_group=copy.deepcopy(s.st["groups"][G])
        s.st["groups"][G]["region"]="changed after review"
        with self.assertRaises(routing.UserError):action(s,b,confirm_unverified=True,review=review["token"])
        s.st["groups"][G]=original_group
        s._hot_review["expires"]=time.monotonic()-1
        with self.assertRaises(routing.UserError):action(s,b,confirm_unverified=True,review=review["token"])
        action(s,b)
        review=s.state()["hot_switch"]["review"]
        action(s,b,confirm_unverified=True,review=review["token"])
        self.assertEqual(s.result_status,"ok",s.result);self.assertEqual(self.routes[G],b)
        self.assertIsNone(s.state()["hot_switch"]["review"])
        with self.assertRaises(routing.UserError):action(s,b,confirm_unverified=True,review=review["token"])
        self.assertIn(G,s.tun["unverified_groups"]);self.assertNotIn("confirm_unverified",json.dumps(s.st))
        # During another selected group's failed/slow probe, stop requested
        # invalidates any stale selection/consent before actual selector PUT.
        entered=threading.Event();release=threading.Event()
        def probe(*args):
            entered.set();release.wait(3)
            return {"status":"ok","delay":1,"reason":"ok","http_code":200}
        c.probe_detail.side_effect=probe;c.select.reset_mock()
        s.action("hot_route",dict(group="steam",node=b,session=SESSION,confirm=True))
        self.assertTrue(entered.wait(2));s.stop_requested.set()
        try:
            release.set();wait(s);c.select.assert_not_called();self.assertEqual(self.routes["steam"],self.a["id"])
        finally:s.stop_requested.clear();release.set()
        self.no_restart()
    def test_critical_pre_authorized_direct_still_requires_fresh_manual_consent(self):
        s,c=self.s,self.c
        # The prior startup policy reserved DIRECT only for default.
        g="default"
        for snap in (s.active,s._tun_original,s.st,s.st["last_good"]):
            snap["groups"][g].update(mode="vpn_first",allow_direct=True)
        c.config=routing.compile_config(s.active,19000,19100,"fixture",tun_dns="cloudflare",tun_device=fixture.DEVICE)
        self.assertIn("DIRECT",s._hot_pool(g))
        with self.assertRaises(routing.UserError):action(s,"DIRECT",g)
        with self.assertRaises(routing.UserError):policy(s,"direct",g,confirm_direct=True,allow_direct=False)
        c.select.assert_not_called()
        action(s,"DIRECT",g,confirm_direct=True)
        self.assertEqual(s.result_status,"ok",s.result)
        self.assertEqual(self.routes[g],"DIRECT")
        self.assertEqual(self.routes["opencode"],self.a["id"])
        # Explicitly opted-in automated fallback remains allowed by the
        # active policy; no implicit DIRECT in neighboring groups.
        for snap in (s.active,s._tun_original,s.st,s.st["last_good"]):
            snap["groups"][g].update(mode="direct_first",allow_direct=True,pin="",selected=self.a["id"])
        self.routes[g]=self.a["id"]
        s.active["settings"]["successes"]=1
        s.active["settings"]["cooldown"]=0
        s.check(only=g,force=True,activate=True,node="DIRECT")
        self.assertEqual(self.routes[g],"DIRECT")
        self.assertEqual(self.routes["opencode"],self.a["id"])
        self.no_restart()

    def test_failed_selector_rollback_only_stops_owned_core(self):
        s,c=self.s,self.c
        s._tun_before=fixture.baseline();s._tun_device=fixture.DEVICE
        c.stop.return_value=True
        c.select.side_effect=OSError("synthetic API failure")
        # No actual OS observations or TUN; mock restoration confirmation.
        with patch.object(app.tun_windows,"wait_observation",return_value=True) as restored:
            action(s,self.b["id"])
            self.assertEqual(s.result_status,"error")
            restored.assert_called_once()
        c.stop.assert_called_once()
        c.start.assert_not_called();c.start_tun.assert_not_called()
        self.assertFalse(s.tun["active"]);self.assertEqual(s.tun["cleanup"],"verified")
        self.assertIsNone(s._hot_session)

    def test_select_and_persistence_failure_preserves_previous_policy(self):
        s,c=self.s,self.c
        previous=copy.deepcopy(s.st);active=copy.deepcopy(s.active);original=copy.deepcopy(s._tun_original)
        b=self.b["id"]
        def select(g,node):
            self.routes[g]=node
            if node==b:raise OSError("synthetic confirmation failure")
        c.select.side_effect=select
        action(s,b)
        self.assertEqual(s.result_status,"error")
        self.assertEqual(self.routes[G],self.a["id"]);self.assertEqual(s.st,previous);self.assertEqual(s.active,active);self.assertEqual(s._tun_original,original)
        c.select.side_effect=lambda g,n:self.routes.__setitem__(g,n)
        with patch.object(s.store,"save",side_effect=OSError("synthetic vault failure")):action(s,b)
        self.assertEqual(s.result_status,"error")
        self.assertEqual(self.routes[G],self.a["id"]);self.assertEqual(s.st,previous);self.assertEqual(s.active,active);self.assertEqual(s._tun_original,original)
        self.no_restart()


if __name__=="__main__":unittest.main()

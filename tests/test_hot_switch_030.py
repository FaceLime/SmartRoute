"""Synthetic TUN selector transaction; never activates system capture."""
import copy,tempfile,unittest,time,pathlib,sys
from unittest.mock import Mock,patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import app,routing
from test_tun_020 import prepared,DEVICE
class HotSwitchTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.s=app.Service(self.tmp.name,dev=True)
        snap,self.safe,self.plain,routes=prepared();self.other=routing.normalize({'name':'other','type':'vless','tls':True,'server':'other.invalid','port':443,'uuid':'00000000-0000-4000-8000-000000000002'});snap['subs'][0]['nodes'].append(self.other)
        self.s.store.state=copy.deepcopy(snap);self.s.store.state['last_good']=copy.deepcopy(snap)
        active,_,_=routing.tun_snapshot(snap,routes,lambda *_:True);self.s.active=active;self.s._tun_original=copy.deepcopy(snap);self.s._hot_session='session';self.s.tun.update(active=True,status='active');self.s.core=Mock();self.s.core.running=True;self.s.core.bridge.running=False;self.s.core.config=routing.compile_config(active,19000,19100,'secret',tun_dns='cloudflare',tun_device=DEVICE);self.s.core.proc=object();self.s.core.select.side_effect=lambda g,n:routes.__setitem__(g,n);self.s.routes=lambda:dict(routes);self.routes=routes
        self.s.core.probe_detail.return_value={'status':'ok','delay':40,'reason':'fixture','http_code':204}
        self.s.core.stop.side_effect=lambda:setattr(self.s.core,'running',False)
    def tearDown(self):self.s.close();self.tmp.cleanup()
    def action(self,a,**kw):
        self.s.action(a,{'group':'discord','session':'session','confirm':True,**kw});self.s.worker.join(5);self.assertFalse(self.s.worker.is_alive())
    def test_hot_target_only_and_persistence(self):
        proc=self.s.core.proc;other=self.routes['steam'];self.action('hot_route',node=self.other['id']);self.assertEqual(self.routes['discord'],self.other['id']);self.assertEqual(self.routes['steam'],other);self.assertIs(self.s.core.proc,proc);self.s.core.select.assert_called_once_with('discord',self.other['id']);self.s.core.probe_detail.assert_called_once();self.s.core.start.assert_not_called();self.s.core.stop.assert_not_called();self.assertEqual(self.s.st['groups']['discord']['pin'],self.other['id']);self.assertEqual(self.s._tun_original['groups']['discord']['pin'],self.other['id']);self.assertFalse(self.s._configuration_changed(self.s.st,self.s._tun_original))
    def test_direct_consent_and_no_plain(self):
        with self.assertRaises(routing.UserError):self.action('hot_route',node='DIRECT')
        with self.assertRaises(routing.UserError):self.action('hot_route',group='openai',node='DIRECT',confirm_direct=True) # critical group
        with self.assertRaises(routing.UserError):self.action('hot_route',node=self.plain['id'])
        self.s.core.select.assert_not_called()
        self.action("hot_route",node="DIRECT",confirm_direct=True);self.assertEqual(self.routes["discord"],"DIRECT")
    def test_failed_probe_review_exact_and_one_use(self):
        self.s.core.probe_detail.return_value={'status':'fail','delay':None,'reason':'fixture','http_code':None}
        self.action('hot_route',node=self.other['id']);self.s.core.select.assert_not_called();review=self.s._hot_review;self.assertIsNotNone(review)
        with self.assertRaises(routing.UserError):self.action('hot_route',node=self.safe['id'],confirm_unverified=True,review=review['token'])
        self.action('hot_route',node=self.other['id'],confirm_unverified=True,review=review['token']);self.assertEqual(self.routes['discord'],self.other['id']);self.assertIn('discord',self.s.tun['unverified_groups']);self.assertIsNone(self.s._hot_review)
        with self.assertRaises(routing.UserError):self.action('hot_route',node=self.other['id'],confirm_unverified=True,review=review['token'])
    def test_review_expiry_and_draft_change(self):
        self.s.core.probe_detail.return_value={'status':'fail','delay':None,'reason':'fixture','http_code':None}
        self.action('hot_route',node=self.other['id']);review=self.s._hot_review
        self.s.st['groups']['discord']['region']='changed'
        with self.assertRaises(routing.UserError):self.action('hot_route',node=self.other['id'],confirm_unverified=True,review=review['token'])
        self.s.st['groups']['discord']=copy.deepcopy(review['draft_group']);review['expires']=0
        with self.assertRaises(routing.UserError):self.action('hot_route',node=self.other['id'],confirm_unverified=True,review=review['token'])
        self.s.core.select.assert_not_called()
    def test_policy_picks_verified_candidate_and_keeps_other_drafts(self):
        self.s.st['groups']['steam']['mode']='block';self.s.store.record('discord',self.other['id'],'ok',50)
        self.action('hot_policy',mode='region',region='other',fixed='',allow_direct=False)
        self.assertEqual(self.routes['discord'],self.other['id']);self.assertEqual(self.s.st['groups']['steam']['mode'],'block');self.assertNotEqual(self.s._tun_original['groups']['steam']['mode'],'block')
    def test_draft_excluded_target_and_select_rollback(self):
        self.s.st['subs'][0]['nodes'][-1]['excluded']=True
        with self.assertRaises(routing.UserError):self.action('hot_route',node=self.other['id'])
        self.s.st['subs'][0]['nodes'][-1]['excluded']=False;old=self.routes['discord'];prior=copy.deepcopy(self.s.st['groups']['discord'])
        with patch.object(self.s.store,'save',side_effect=OSError):self.action('hot_route',node=self.other['id'])
        self.assertEqual(self.routes['discord'],old);self.assertEqual(self.s.st['groups']['discord'],prior);self.s.core.stop.assert_not_called()
if __name__=='__main__':unittest.main()

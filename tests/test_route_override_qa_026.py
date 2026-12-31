"""Independent route-warning lifecycle regressions with synthetic local mocks."""
import sys,unittest,copy,tempfile,time,json,types
from pathlib import Path
from unittest.mock import patch,Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import app,routing as r,tun_windows as tw
import test_tun_020 as legacy

# All fixture data and process identities are synthetic. No network or TUN
# activation is performed; the owned core and Windows observations are mocks.
baseline,captured,prepared=legacy.baseline,legacy.captured,legacy.prepared
class RouteOverrideIndependentQA(unittest.TestCase):
 def make(self,d,healthy=False):
  s,c=legacy.LifecycleTests().make_service(d);s._healthy_tun=Mock(return_value=healthy);c.stop.return_value=True
  def start(cfg):
   c.running=True;c.config=cfg;s.routes.return_value={p['name'][3:]:p['default-selected'] for p in cfg['proxy-groups'] if p['name'][3:] in r.META}
  c.start_tun.side_effect=start;c.start.side_effect=start
  return s,c
 def soft(self):
  b=baseline();b['vpn']=True;b['processes']=[{'name':'clash-synthetic-fixture','pid':555,'started':'638999999999999999','can_close':False}];return b
 def test_strict_soft_route_combined_flags_and_confirmation_types(self):
  for healthy,soft in ((True,False),(True,True),(False,False),(False,True)):
   with tempfile.TemporaryDirectory() as d:
    s,c=self.make(d,healthy);b=self.soft() if soft else baseline()
    try:
     for bad in (1,'true',None,[],'false'):
      with self.assertRaises(Exception):s.action('tun_start',{'confirm':True,'dns':'quad9','allow_unverified_routes':bad})
     for bad in (1,'true',None):
      with self.assertRaises(Exception):s.action('tun_start',{'confirm':bad,'dns':'quad9','allow_unverified_routes':True})
     with patch.object(tw,'read_snapshot',return_value=b):
      s._tun_preflight_result(False,'quad9');self.assertEqual(s.tun['status'],'warning' if soft or not healthy else 'ready');self.assertEqual(s.tun['conflict_override_available'],soft);self.assertEqual(s.tun['route_override_available'],not healthy);self.assertEqual(s.tun['checks']['routes_ready'],healthy)
     c.start_tun.assert_not_called();c.stop.assert_not_called()
    finally:s.close()
 def test_no_review_or_wrong_dns_and_same_group_node_changed(self):
  for cause in ('none','dns','node','policy'):
   with tempfile.TemporaryDirectory() as d:
    s,c=self.make(d);b=baseline();other=r.normalize({'name':'other tls','type':'vless','tls':True,'server':'other.invalid','port':443,'uuid':'00000000-0000-4000-8000-000000000033'});s.st['subs'][0]['nodes'].append(other);s.active=copy.deepcopy({k:s.st[k] for k in ('subs','groups','rules','settings')})
    try:
     with patch.object(tw,'read_snapshot',return_value=b):
      if cause!='none':s._tun_preflight_result(False,'quad9');self.assertTrue(s.tun['route_override_available'])
      if cause=='node':s.routes.return_value={**s.routes.return_value,'opencode':other['id']}
      if cause=='policy':s.active['groups']['opencode']['region']='changed';s.st['groups']['opencode']['region']='changed'
      with self.assertRaises(Exception):s._start_tun('cloudflare' if cause=='dns' else 'quad9',False,False,True)
      c.start_tun.assert_not_called();c.stop.assert_not_called();self.assertFalse(s.tun['active'])
    finally:s.close()
 def test_real_observation_predicate_failure_rolls_back_even_confirmed(self):
  for missing in ('adapter','dns'):
   with tempfile.TemporaryDirectory() as d:
    s,c=self.make(d);b=baseline()
    def observe(predicate,*a,**kw):
     if not c.running:return predicate(b)
     snap=captured(b);snap['adapters'][-1]['Name']=s._tun_device
     for row in snap['interfaces']:
      if row['InterfaceIndex']==9:row['InterfaceAlias']=s._tun_device
     if missing=='adapter':snap['adapters'].pop()
     else:snap['dns'][-1]['ServerAddresses']=['fdfe:dcba:9876::2']
     return predicate(snap)
    try:
     with patch.object(tw,'read_snapshot',return_value=b),patch.object(tw,'wait_observation',side_effect=observe):
      s._tun_preflight_result(False,'quad9');self.assertTrue(s.tun['route_override_available']);
      with self.assertRaises(Exception):s._start_tun('quad9',False,False,True)
      self.assertFalse(s.tun['active']);self.assertFalse(s.tun['route_override_active']);self.assertEqual(s.tun['start_error']['reason'],'adapter_not_observed' if missing=='adapter' else 'ipv4_dns_missing');self.assertEqual(s.tun['cleanup'],'verified');self.assertTrue(s.tun['start_error']['isolated_restored']);self.assertTrue(c.running)
    finally:s.close()
 def test_default_auto_followup_and_manual_cannot_direct_or_persist_override(self):
  with tempfile.TemporaryDirectory() as d:
   s,c=self.make(d);b=baseline();snap,safe,plain,routes=prepared();other=r.normalize({'name':'other tls','type':'vless','tls':True,'server':'other.invalid','port':443,'uuid':'00000000-0000-4000-8000-000000000033'});s.st['subs'][0]['nodes'].append(other);s.active['subs'][0]['nodes'].append(other);s.st['groups']['default'].update(mode='vpn_first',allow_direct=False);s.active['groups']['default'].update(mode='vpn_first',allow_direct=False);original=copy.deepcopy(s.st)
   try:
    with patch.object(tw,'read_snapshot',return_value=b),patch.object(tw,'wait_observation',return_value=True):
     s._tun_preflight_result(False,'quad9');self.assertTrue(s.tun['route_override_available']);s._start_tun('quad9',False,False,True);self.assertEqual(s.active['groups']['default']['mode'],'vpn');self.assertFalse(s.active['groups']['default']['allow_direct']);self.assertEqual(s.active['groups']['default']['selected'],safe['id'])
     with self.assertRaises(Exception):s.set_route('default','DIRECT',manual=True)
     for _ in range(5):s.store.record('default','DIRECT','ok',1,'ok');s.store.record('default',safe['id'],'fail',None,'proxy_connect_failed')
     c.probe_detail.return_value={'status':'fail','delay':None,'reason':'proxy_connect_failed','http_code':None};s.check(only='default',force=True,activate=True);self.assertNotIn('DIRECT',[x.args[0] for x in c.probe_detail.call_args_list]);self.assertNotIn('DIRECT',[x.args[1] for x in c.select.call_args_list]);self.assertEqual(s.st,{**original,"tun_preferences":{"dns":"quad9","hybrid":False}})
     s._healthy_tun.return_value=True;s.set_route('default',other['id'],manual=True);self.assertEqual(s.active['groups']['default']['selected'],other['id']);self.assertEqual(s.st,{**original,"tun_preferences":{"dns":"quad9","hybrid":False}});self.assertEqual(s.active['groups']['default']['pin'],other['id']);s.action('tun_stop',{});self.assertEqual(s.st,{**original,"tun_preferences":{"dns":"quad9","hybrid":False}});self.assertFalse(s.tun['route_override_active'])
   finally:s.close()
if __name__=='__main__':unittest.main(verbosity=2)

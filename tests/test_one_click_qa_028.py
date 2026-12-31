"""Independent one-click TUN regressions. All core/Windows operations mocked.
No external endpoints, real DNS requests, or system network changes occur.
"""
import copy,json,sys,tempfile,threading,time,types,unittest
from pathlib import Path
from unittest.mock import patch,Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import app,routing as r,tun_windows as tw
import test_tun_020 as legacy

def make(d,healthy=True):
    s,c=legacy.LifecycleTests().make_service(d);c.stop.return_value=True
    if healthy is None:s._healthy_tun=types.MethodType(app.Service._healthy_tun,s)
    else:s._healthy_tun=Mock(return_value=healthy)
    def start(cfg):
        c.running=True;c.config=cfg;s.routes.return_value={p['name'][3:]:p['default-selected'] for p in cfg['proxy-groups'] if p['name'][3:] in r.META}
    c.start_tun.side_effect=start;c.start.side_effect=start
    return s,c

def soft():
    b=legacy.baseline();b['vpn']=True;b['processes']=[{'name':'clash-synthetic-fixture','pid':555,'started':'638999999999999999','can_close':False}];return b

def observation(s,c,b):
    def observe(predicate,*a,**kw):
        if not c.running:return predicate(b)
        snap=legacy.captured(b);snap['adapters'][-1]['Name']=s._tun_device
        for row in snap['interfaces']:
            if row['InterfaceIndex']==9:row['InterfaceAlias']=s._tun_device
        return predicate(snap)
    return observe

def wait(pred,timeout=5):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if pred():return
        time.sleep(.02)
    raise AssertionError('timeout waiting for synthetic action')

def connect(s,dns='quad9',hybrid=False):
    s.action('tun_connect',{'confirm':True,'dns':dns,'hybrid':hybrid});wait(lambda:not s.task)

def continuation(s,attempt,dns='quad9',hybrid=False,conflicts=False,routes=False):
    data={'confirm':True,'dns':dns,'hybrid':hybrid,'allow_conflicts':conflicts,'allow_unverified_routes':routes}
    if attempt is not None:data['connect_attempt']=attempt
    s.action('tun_start',data);wait(lambda:not s.task)

class OneClickIndependentQA(unittest.TestCase):
    def test_strict_ready_one_action_and_preference_only_after_success(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=make(d);before=legacy.baseline();self.assertEqual(s._tun_preferences,{'dns':'cloudflare','hybrid':False})
            try:
                for data in ({},{'confirm':1,'dns':'quad9','hybrid':False},{'confirm':True,'dns':'quad9','hybrid':1},{'confirm':True,'dns':'invalid','hybrid':False},{'confirm':True,'dns':'quad9','hybrid':False,'allow_conflicts':True},{'confirm':True,'dns':'quad9','hybrid':False,'allow_unverified_routes':True}):
                    with self.assertRaises(Exception):s.action('tun_connect',data)
                self.assertEqual(s.tun['connect_attempt'],0);c.start_tun.assert_not_called();c.stop.assert_not_called()
                with patch.object(tw,'read_snapshot',return_value=before) as read,patch.object(tw,'wait_observation',side_effect=observation(s,c,before)):
                    connect(s);self.assertEqual(s.tun['connect_attempt'],1);self.assertEqual(s.tun['connect_phase'],'active',s.result);self.assertTrue(s.tun['active']);self.assertFalse(s.tun['connect_warning']);self.assertFalse(s.tun['route_override_active']);self.assertGreaterEqual(read.call_count,3);c.start_tun.assert_called_once();c.probe_detail.assert_not_called()
                    self.assertEqual(s._tun_preferences,{'dns':'quad9','hybrid':False});self.assertEqual(s.st['tun_preferences'],s._tun_preferences);self.assertEqual(s.store.vault.load()['tun_preferences'],s._tun_preferences)
                    s.action('tun_stop',{});self.assertFalse(s.tun['active']);self.assertEqual(s.tun['cleanup'],'verified');self.assertEqual(s.tun['connect_phase'],'idle')
            finally:s.close()
            reopened=app.Service(d,dev=True)
            try:self.assertEqual(reopened._tun_preferences,{'dns':'quad9','hybrid':False});self.assertFalse(reopened.core.running);self.assertFalse(reopened.tun['active']);self.assertFalse(reopened.tun['connect_warning']);self.assertEqual(reopened.tun['connect_attempt'],0)
            finally:reopened.close()
    def test_cold_installed_prerequisites_and_hard_block_before_launch(self):
        for cause in ('ready','missing_mihomo','missing_xray','missing_xray_hybrid','proxy','admin','forwarding','pending_running','uncertain','snapshot_error'):
            with tempfile.TemporaryDirectory() as d:
                s,c=make(d);b=legacy.baseline();_,safe,plain,_=legacy.prepared()
                try:
                    if cause!='pending_running':
                        c.running=False;c.bridge.running=False;s.active=None
                        for g in r.META:s.st['groups'][g]['selected']='DIRECT' if g=='ru' else safe['id']
                    if cause=='missing_mihomo':c.installed=False
                    if cause in ('missing_xray','missing_xray_hybrid'):
                        node=r.parse('vless://00000000-0000-4000-8000-000000000033@example.invalid:443?security=tls&type=ws&heartbeatPeriod=7')[0][0];s.st['subs'][0]['nodes'].append(node);c.bridge.installed=False
                    if cause in ('proxy','admin','forwarding'):b[cause]=not b[cause]
                    if cause=='pending_running':s.st['settings']['geo']=not s.st['settings']['geo']
                    if cause=='uncertain':s.tun['cleanup']='uncertain';s._tun_marker.write_text(json.dumps({'boot':b['boot']}))
                    order=[];start_isolated=c.start.side_effect
                    def read_snapshot(*a):
                        order.append('read_only_snapshot')
                        if cause=='snapshot_error':raise r.UserError('synthetic unavailable snapshot')
                        return b
                    def start_after_check(cfg):order.append('isolated_start');return start_isolated(cfg)
                    c.start.side_effect=start_after_check
                    with patch.object(tw,'read_snapshot',side_effect=read_snapshot) as read,patch.object(tw,'wait_observation',side_effect=observation(s,c,b)),patch.object(app,'download_core') as dl,patch.object(app,'download_xray') as dx:
                        connect(s,hybrid=cause=='missing_xray_hybrid');read.assert_called();dl.assert_not_called();dx.assert_not_called()
                        if cause in ('ready','missing_xray'):
                            self.assertEqual(s.tun['connect_phase'],'active',s.result);self.assertTrue(s.tun['active']);c.start.assert_not_called();c.stop.assert_not_called();c.start_tun.assert_called_once();self.assertEqual(read.call_count,2);self.assertEqual(s._tun_preferences['dns'],'quad9')
                        else:
                            self.assertEqual(s.tun['connect_phase'],'blocked',(cause,s.result,s.tun));c.start.assert_not_called();c.start_tun.assert_not_called();c.probe_detail.assert_not_called();self.assertFalse(s.tun['connect_warning']);self.assertEqual(s._tun_preferences['dns'],'cloudflare')
                finally:
                    with patch.object(tw,'wait_observation',return_value=True):s.close()
    def test_selected_probe_batch_bounded_parallel_and_no_direct_or_alternate(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=make(d,healthy=None);before=legacy.baseline();_,safe,plain,_=legacy.prepared()
            other=r.normalize({'name':'other tls fixture','type':'vless','tls':True,'server':'other.invalid','port':443,'uuid':'00000000-0000-4000-8000-000000000044'});s.st['subs'][0]['nodes'].append(other);s.active['subs'][0]['nodes'].append(other)
            first='opencode';s.store.record(first,safe['id'],'ok',10,'ok');calls=[];lock=threading.Lock();running=0;peak=0;phases=[]
            def probe(node,url,expect,timeout):
                nonlocal running,peak
                with lock:running+=1;peak=max(peak,running);calls.append((node,url));phases.append(s.tun['connect_phase'])
                time.sleep(.015)
                with lock:running-=1
                return {'status':'ok','delay':10,'reason':'expected_http_status','http_code':200}
            c.probe_detail.side_effect=probe
            try:
                with patch.object(tw,'read_snapshot',return_value=before),patch.object(tw,'wait_observation',side_effect=observation(s,c,before)):
                    connect(s);self.assertEqual(s.tun['connect_phase'],'warning');self.assertEqual(calls,[])
                    continuation(s,s.tun['connect_attempt'],routes=True);self.assertTrue(s.tun['active'],s.result);self.assertEqual(s.tun['connect_phase'],'active');wait(lambda:not s._connect_probe_thread.is_alive());self.assertTrue(calls);self.assertLessEqual(len(calls),20);self.assertLessEqual(peak,4);self.assertEqual({x[0] for x in calls},{safe['id']});self.assertNotIn(r.META[first][2],{x[1] for x in calls});self.assertEqual(set(phases),{'active'});self.assertEqual(s.tun['connect_routes']['done'],len(calls));self.assertEqual(s.tun['connect_routes']['ok'],len(calls));c.select.assert_not_called()
            finally:
                with patch.object(tw,'wait_observation',return_value=True):s.close()
    def test_warning_review_requires_attempt_and_new_preflight_or_stop_invalidates(self):
        for invalidation in ('new_attempt','manual_preflight','stop','cancel_review','none'):
            with tempfile.TemporaryDirectory() as d:
                s,c=make(d);before=soft()
                try:
                    with patch.object(tw,'read_snapshot',return_value=before),patch.object(tw,'wait_observation',side_effect=observation(s,c,before)):
                        connect(s);attempt=s.tun['connect_attempt'];self.assertEqual(s.tun['connect_phase'],'warning');self.assertTrue(s.tun['connect_warning']);self.assertTrue(s.tun['conflict_override_available']);c.start_tun.assert_not_called();c.stop.assert_not_called();self.assertEqual(s._tun_preferences['dns'],'cloudflare')
                        for token,dns,hybrid in ((None,'quad9',False),(True,'quad9',False),(attempt+1,'quad9',False),(attempt,'cloudflare',False),(attempt,'quad9',True)):
                            with self.assertRaises(Exception):continuation(s,token,dns,hybrid,conflicts=True)
                        self.assertTrue(s.tun['connect_warning']);c.start_tun.assert_not_called()
                        if invalidation=='new_attempt':connect(s);self.assertGreater(s.tun['connect_attempt'],attempt)
                        elif invalidation=='manual_preflight':s.action('tun_preflight',{'hybrid':False,'dns':'quad9'});wait(lambda:not s.task);self.assertFalse(s.tun['connect_warning'])
                        elif invalidation=='stop':s.action('tun_stop',{});wait(lambda:not s.stop_requested.is_set());self.assertFalse(s.tun['connect_warning']);self.assertEqual(s.tun['connect_phase'],'cancelled')
                        elif invalidation=='cancel_review':
                            with self.assertRaises(Exception):s.action('tun_cancel_review',{'connect_attempt':True})
                            s.action('tun_cancel_review',{'connect_attempt':attempt+1});self.assertTrue(s.tun['connect_warning']);s.action('tun_cancel_review',{'connect_attempt':attempt});self.assertFalse(s.tun['connect_warning']);self.assertEqual(s.tun['connect_phase'],'cancelled');self.assertTrue(c.running);c.stop.assert_not_called()
                        if invalidation!='none':
                            with self.assertRaises(Exception):continuation(s,attempt,conflicts=True)
                            c.start_tun.assert_not_called();self.assertFalse(s.tun['active'])
                        else:
                            continuation(s,attempt,conflicts=True);self.assertTrue(s.tun['active'],s.result);self.assertEqual(s.tun['connect_phase'],'active');self.assertFalse(s.tun['connect_warning']);c.start_tun.assert_called_once();self.assertEqual(s._tun_preferences['dns'],'quad9')
                            with self.assertRaises(Exception):continuation(s,attempt,conflicts=True)
                finally:
                    with patch.object(tw,'wait_observation',return_value=True):s.close()
    def test_route_warning_not_accepted_by_one_click_and_actual_failure_no_preference(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=make(d,healthy=False);before=legacy.baseline();c.probe_detail.return_value={'status':'fail','delay':None,'reason':'proxy_connect_failed','http_code':None}
            try:
                with patch.object(tw,'read_snapshot',return_value=before),patch.object(tw,'wait_observation',return_value=True):
                    connect(s);self.assertEqual(s.tun['connect_phase'],'warning',s.result);self.assertTrue(s.tun['route_override_available']);self.assertFalse(s.tun['active']);c.start_tun.assert_not_called();attempt=s.tun['connect_attempt'];self.assertEqual(s._tun_preferences['dns'],'cloudflare')
                    continuation(s,attempt,routes=False);self.assertFalse(s.tun['active']);c.start_tun.assert_not_called();self.assertEqual(s._tun_preferences['dns'],'cloudflare')
                    connect(s);attempt=s.tun['connect_attempt']
                # Explicit approval still cannot bypass actual Windows adapter/DNS verification.
                def bad_observation(predicate,*a,**kw):
                    if not c.running:return predicate(before)
                    snap=legacy.captured(before);snap['adapters'][-1]['Name']=s._tun_device
                    for row in snap['interfaces']:
                        if row['InterfaceIndex']==9:row['InterfaceAlias']=s._tun_device
                    snap['dns'][-1]['ServerAddresses']=['fdfe:dcba:9876::2'];return predicate(snap)
                with patch.object(tw,'read_snapshot',return_value=before),patch.object(tw,'wait_observation',side_effect=bad_observation):
                    continuation(s,attempt,routes=True);c.start_tun.assert_called_once();self.assertFalse(s.tun['active']);self.assertEqual(s.tun['start_error']['reason'],'ipv4_dns_missing');self.assertEqual(s._tun_preferences['dns'],'cloudflare');self.assertNotIn('tun_preferences',s.st)
            finally:s.close()
    def test_stop_during_selected_checks_never_late_start(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=make(d,healthy=None);before=legacy.baseline();entered=threading.Event();release=threading.Event()
            def probe(*a):entered.set();release.wait(3);return {'status':'ok','delay':10,'reason':'expected_http_status','http_code':200}
            c.probe_detail.side_effect=probe
            try:
                with patch.object(tw,'read_snapshot',return_value=before),patch.object(tw,'wait_observation',side_effect=observation(s,c,before)):
                    connect(s);self.assertFalse(entered.is_set());self.assertEqual(s.tun['connect_phase'],'warning')
                    continuation(s,s.tun['connect_attempt'],routes=True);self.assertTrue(entered.wait(2));self.assertEqual(s.tun['connect_phase'],'active');self.assertTrue(s.tun['active']);self.assertFalse(s.matrix_job)
                    s.action('tun_stop',{});wait(lambda:not s.task and not s.stop_requested.is_set());self.assertFalse(s.tun['active']);release.set();wait(lambda:not s._connect_probe_thread.is_alive());self.assertFalse(s.tun['connect_warning']);self.assertEqual(s.tun['connect_phase'],'idle');c.start_tun.assert_called_once();self.assertFalse(c.running);self.assertEqual(s._tun_preferences['dns'],'quad9')
            finally:release.set();s.close()
    def test_hybrid_one_click_rechecks_pins_and_persists_only_successful_post_probe(self):
        import test_hybrid_tun_022 as hybrid_fixture
        for post_ok in (True,False):
            with tempfile.TemporaryDirectory() as d:
                s,c=make(d);before=hybrid_fixture.baseline();node=hybrid_fixture.xnode();s.st['subs']=[{'nodes':[node]}];s.active=copy.deepcopy({k:s.st[k] for k in ('subs','groups','rules','settings')});s.routes.return_value={g:'DIRECT' if g=='ru' else node['id'] for g in r.META};c.bridge.installed=True;c.bridge.running=True;c.bridge.executable.return_value=Path(d)/'fixture-xray.exe'
                start=c.start_tun.side_effect;stop=c.stop.side_effect
                def start_both(cfg):start(cfg);c.bridge.running=True
                def stop_both():result=stop();c.bridge.running=False;return result
                c.start_tun.side_effect=start_both;c.stop.side_effect=stop_both;c.probe_detail.return_value={'status':'ok' if post_ok else 'fail','delay':10 if post_ok else None,'reason':'expected_http_status' if post_ok else 'network_timeout','http_code':200 if post_ok else None}
                try:
                    with patch.object(tw,'read_snapshot',return_value=before),patch.object(tw,'wait_observation',side_effect=observation(s,c,before)),patch.object(app.hybrid_tun,'resolve_nodes_report',return_value=({node['id']:'8.8.8.8'},{})) as resolve:
                        connect(s,hybrid=True);self.assertEqual(resolve.call_count,1);c.start_tun.assert_called_once();self.assertEqual(c.start_tun.call_args.args[0]['_hybrid']['ips'],{node['id']:'8.8.8.8'});wait(lambda:not s._connect_probe_thread.is_alive());self.assertTrue(c.probe_detail.called)
                        if post_ok:
                            self.assertTrue(s.tun['active'],s.result);self.assertTrue(s.tun['hybrid_active']);self.assertEqual(s.tun['connect_phase'],'active');self.assertEqual(s.store.vault.load()['tun_preferences'],{'dns':'quad9','hybrid':True});s.action('tun_stop',{});self.assertEqual(s.tun['cleanup'],'verified')
                        else:
                            self.assertTrue(s.tun['active']);self.assertEqual(s.tun['connect_phase'],'active');self.assertGreater(s.tun['connect_routes']['failed'],0);self.assertEqual(s._tun_preferences,{'dns':'quad9','hybrid':True});s.action('tun_stop',{})
                    if post_ok:
                        blocked=copy.deepcopy(before);blocked['proxy']=True
                        with patch.object(tw,'read_snapshot',return_value=blocked):connect(s,dns='cloudflare',hybrid=False)
                        self.assertEqual(s.tun['connect_phase'],'blocked');self.assertEqual(s.store.vault.load()['tun_preferences'],{'dns':'quad9','hybrid':True});self.assertFalse(s.tun['active'])
                finally:
                    with patch.object(tw,'wait_observation',return_value=True):s.close()
    def test_inferred_candidate_requires_review_and_preserves_explicit_reject_pin_and_region(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=make(d,healthy=True);_,safe,plain,_=legacy.prepared();g="opencode";node=safe["id"]
            try:
                routes={g0:"REJECT" for g0 in r.META};s.active["groups"][g].update(mode="vpn",selected="",pin="")
                strict,relaxed,_,_,_,unverified,_,_=s._route_candidates(routes,fast=True)
                self.assertEqual(strict["groups"][g]["selected"],"REJECT");self.assertEqual(relaxed["groups"][g]["selected"],node);self.assertIn(g,unverified)
                s.active["groups"][g]["selected"]="REJECT";self.assertEqual(s._connect_selections(routes)[g],"REJECT")
                s.active["groups"][g].update(selected="",pin=plain["id"]);self.assertEqual(s._connect_selections(routes)[g],"REJECT")
                s.active["groups"][g].update(pin="",mode="region",region="not-present");self.assertEqual(s._connect_selections(routes)[g],"REJECT")
                s.active["groups"][g].update(pin=node,mode="fixed",region="");self.assertEqual(s._connect_selections(routes)[g],node)
            finally:s.close()
    def test_cold_unselected_policy_starts_after_one_review_without_matrix(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=make(d,healthy=False);before=legacy.baseline();_,safe,plain,_=legacy.prepared()
            c.running=False;c.bridge.running=False;s.active=None
            for g in r.META:s.st["groups"][g].update(mode="direct" if g=="ru" else "vpn",selected="",pin="")
            c.probe_detail.return_value={"status":"ok","delay":3,"reason":"expected_http_status","http_code":200}
            try:
                with patch.object(tw,"read_snapshot",return_value=before),patch.object(tw,"wait_observation",side_effect=observation(s,c,before)):
                    connect(s);self.assertEqual(s.tun["connect_phase"],"warning",s.result);c.probe_detail.assert_not_called();c.start.assert_not_called();c.stop.assert_not_called();c.start_tun.assert_not_called();self.assertTrue(s.tun["connect_cold_review"])
                    continuation(s,s.tun["connect_attempt"],routes=True);self.assertTrue(s.tun["active"],s.result);c.start_tun.assert_called_once()
                    self.assertFalse(s.matrix_job);wait(lambda:not s._connect_probe_thread.is_alive())
                    self.assertEqual(s.routes()["default"],safe["id"]);self.assertEqual(s.routes()["ru"],"DIRECT")
                    timing=next(e for e in s.store.diagnostic_rows() if e["action"]=="tun_connect_timing")
                    self.assertEqual(timing["background_probe_count"],len(r.META)-1);self.assertEqual(timing["dns_resolve_count"],0)
                    self.assertEqual(c.probe_detail.call_count,len(r.META)-1);self.assertTrue(all(call.args[0]==safe["id"] for call in c.probe_detail.call_args_list))
            finally:
                with patch.object(tw,"wait_observation",return_value=True):s.close()
if __name__=='__main__':unittest.main()

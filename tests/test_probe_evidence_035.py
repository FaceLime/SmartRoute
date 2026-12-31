"""Origin HTTP evidence vs transport outage, without public network or TUN."""
import copy,json,os,pathlib,shutil,ssl,subprocess,sys,tempfile,threading,time,unittest
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import app,routing as r,tun_windows as tw,engine
import test_tun_020 as legacy
from test_one_click_qa_028 import make,connect,continuation,observation,wait

def row(status,reason,code=None):return {'status':status,'reason':reason,'http_code':code,'delay':10 if code else None}
class EvidenceTests(unittest.TestCase):
    def test_exact_origin_vs_connect_and_auth_and_legacy(self):
        for code in (401,403,405,429):
            v=row('uncertain','http_access_or_rate_limit',code);self.assertEqual(r.probe_evidence(v),{'reachability':'responded','service_status':'restricted'});self.assertFalse(r.transport_probe_failed(v))
        self.assertEqual(r.probe_evidence(row('ok','expected_http_status',401))['service_status'],'expected_response');self.assertEqual(r.probe_evidence(row('uncertain','http_legal_restriction',451))['service_status'],'legal_restriction')
        self.assertEqual(r.probe_evidence(row('fail','unexpected_http_status',503)),{'reachability':'responded','service_status':'service_error'})
        self.assertEqual(r.probe_evidence(row('fail','unexpected_http_status',404)),{'reachability':'responded','service_status':'unexpected_response'})
        self.assertTrue(r.transport_probe_failed(row('fail','proxy_connect_failed',403)))
        self.assertTrue(r.transport_probe_failed(row('fail','tls_certificate')))
        self.assertEqual(r.probe_evidence(row('error','local_proxy_auth',407))['reachability'],'unknown')
        self.assertEqual(r.probe_evidence(row('ok','expected_http_status',403))['reachability'],'unknown')
        self.assertEqual(r.probe_evidence(row('uncertain','fixture',403))['reachability'],'unknown')
        self.assertGreaterEqual(r.probe_backoff(row('uncertain','http_access_or_rate_limit',429)),900)
    def test_origin_errors_never_failover_streak(self):
        g=r.initial()['groups']['4pda'];cfg=r.initial()['settings'];good='N-'+'1'*20;alt='N-'+'2'*20
        ok=row('ok','expected_http_status',204);actual_failure=row('fail','network_timeout')
        for restricted in (row('uncertain','http_access_or_rate_limit',403),row('uncertain','http_access_or_rate_limit',429),row('fail','unexpected_http_status',503),row('fail','unexpected_http_status',404)):
            self.assertIsNone(r.choose('4pda',g,good,[good,alt,'REJECT'],{good:[restricted]*4,alt:[ok]*4},cfg,0,1000))
        self.assertEqual(r.choose('4pda',g,good,[good,alt,'REJECT'],{good:[actual_failure]*4,alt:[ok]*4},cfg,0,1000),alt)
    def test_active_background_origin_restriction_no_automatic_alternatives(self):
        for detail in (row('uncertain','http_access_or_rate_limit',403),row('uncertain','http_access_or_rate_limit',429),row('fail','unexpected_http_status',503)):
            with self.subTest(detail=detail),tempfile.TemporaryDirectory() as d:
                s,c=make(d,healthy=None);before=legacy.baseline();_,safe,plain,_=legacy.prepared();g='4pda'
                alt=r.normalize({'name':'other verified','type':'vless','tls':True,'server':'other.invalid','port':443,'uuid':'00000000-0000-4000-8000-000000000033'})
                for snap in (s.st,s.active):snap['subs'][0]['nodes'].append(copy.deepcopy(alt));snap['groups'][g].update(mode='vpn',pin='',selected=safe['id'])
                c.probe_detail.side_effect=lambda node,url,expect,timeout:detail if node==safe['id'] and url==r.META[g][2] else row('ok','expected_http_status',200)
                prior=s.routes.return_value.copy()
                try:
                    with patch.object(tw,'read_snapshot',return_value=before),patch.object(tw,'wait_observation',side_effect=observation(s,c,before)):
                        connect(s);continuation(s,s.tun['connect_attempt'],routes=True);self.assertTrue(s.tun['active'],s.result);wait(lambda:not s._connect_probe_thread.is_alive());c.select.assert_not_called();self.assertEqual(s.routes()[g],safe['id']);self.assertEqual(s.routes()['chatgpt'],prior['chatgpt']);self.assertFalse(s._healthy_tun(g,safe['id']));self.assertEqual(s.tun['connect_routes']['limited' if detail['status']=='uncertain' else 'service_error'],1)
                        state=next(x for x in s.state()['groups'] if x['id']==g);self.assertEqual(state['route_reachability'],'responded');self.assertEqual(state['route_status'],'limited' if detail['status']=='uncertain' else 'service_error');self.assertEqual(s.diagnostics()['groups'][g]['reachability'],'responded')
                        s.routes.return_value[g]='REJECT';state=next(x for x in s.state()['groups'] if x['id']==g);self.assertEqual(state['route_status'],'no_route');self.assertEqual(state['route_reachability'],'unknown');self.assertEqual(state['cells'][safe['id']]['last']['reachability'],'responded');self.assertEqual(s.diagnostics()['groups'][g]['reachability'],'unknown')
                finally:
                    with patch.object(tw,'wait_observation',return_value=True):s.close()
                    s.store.db.close()
    def test_periodic_429_backoff_skips_whole_group(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=make(d,healthy=None);_,safe,_,_=legacy.prepared()
            try:
                current=s.routes()['4pda'];self.assertEqual(current,safe['id']);s.store.record('4pda',current,'uncertain',10,'http_access_or_rate_limit',429)
                self.assertIn('Нет новых проверок',s.check('4pda',force=False));c.probe_detail.assert_not_called();c.select.assert_not_called()
            finally:s.close();s.store.db.close()
    def test_manual_summary_disjoint_for_legacy_unexpected_restriction(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=make(d,healthy=None)
            try:
                current=s.routes()['4pda'];c.probe_detail.return_value=row('fail','unexpected_http_status',401)
                result=s.check('4pda',force=True,node=current);self.assertIn('ограничение сервиса 1',result);self.assertIn('прочие ошибки 0',result);self.assertIn('неопределённые 0',result);self.assertNotIn('-1',result)
                self.assertEqual(s.progress['done'],sum(s.progress[k] for k in ('ok','limited','service_error','transport_failed','other_errors','ambiguous')))
            finally:s.close();s.store.db.close()
    @unittest.skipUnless(os.environ.get('SMARTROUTE_TEST_CORE') and shutil.which('openssl') and os.name!='nt','local pinned Mihomo/OpenSSL fixture required')
    def test_actual_verified_https_get_over_owned_proxy(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);key=root/'fixture.key';cert=root/'fixture.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-addext','basicConstraints=critical,CA:TRUE','-keyout',str(key),'-out',str(cert)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            observed=[]
            class HTTP(BaseHTTPRequestHandler):
                def log_message(self,*a):pass
                def do_GET(self):
                    observed.append((self.path,self.headers.get('User-Agent'),self.headers.get('Proxy-Authorization')));self.send_response(int(self.path[1:]));self.end_headers()
            site=ThreadingHTTPServer(('127.0.0.1',0),HTTP);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);site.socket=ctx.wrap_socket(site.socket,server_side=True);threading.Thread(target=site.serve_forever,daemon=True).start()
            core=engine.Core(root/'core',os.environ['SMARTROUTE_TEST_CORE']);client=ssl.create_default_context(cafile=str(cert))
            try:
                core.start(r.compile_config(r.initial(),engine.free_port(19000),engine.free_port(19100),'synthetic'))
                prior=core.api('/proxies/SR-default')['now'];pid=core.proc.pid
                with patch('engine.ssl.create_default_context',return_value=client):
                    for code,expected,status,reach,service in ((200,'200-399','ok','responded','expected_response'),(401,'401','ok','responded','expected_response'),(403,'403','uncertain','responded','restricted'),(429,'200-399','uncertain','responded','restricted'),(503,'200-399','fail','responded','service_error'),(407,'200-399','error','unknown','unknown')):
                        result=core.probe_detail('DIRECT',f'https://localhost:{site.server_port}/{code}',expected,3);self.assertEqual((result['status'],result['reachability'],result['service_status']),(status,reach,service),result)
                result=core.probe_detail('DIRECT',f'https://localhost:{site.server_port}/200','200',3);self.assertEqual(result['reason'],'tls_certificate');self.assertEqual(result['reachability'],'transport_failed')
                self.assertEqual(core.proc.pid,pid);self.assertEqual(core.api('/proxies/SR-default')['now'],prior);self.assertTrue(all(u=='SmartRoute-HTTPS-Probe/1' and auth is None for _,u,auth in observed));self.assertEqual(len(observed),6)
            finally:core.stop();site.shutdown();site.server_close()
if __name__=='__main__':unittest.main()

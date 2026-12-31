"""Explicit geography evidence and current-route-only checks. No external traffic or host TUN."""
import copy,io,json,os,pathlib,tempfile,unittest,sys,urllib.parse,time,types,ssl,subprocess,shutil,threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import app,routing as r,engine,tun_windows as tw
from test_tun_020 import prepared,baseline
from test_one_click_qa_028 import make,connect,continuation,observation,wait
from test_probe_evidence_035 import row
CF=b'<html><div id="cf-error-details"><h1>Error <span class="cf-error-code">1009</span></h1><h2>Access Denied: Country or region banned</h2></div></html>'
class Resp:
    def __init__(self,body=CF,code=403,server='cloudflare',ctype='text/html',encoding='identity'):
        self.status=code;self.body=io.BytesIO(body);self.headers={'Server':server,'Content-Type':ctype,'Content-Encoding':encoding,'Content-Length':str(len(body))};self.reads=0
    def getheader(self,k,d=None):return self.headers.get(k,d)
    def read1(self,n):self.reads+=1;return self.body.read(n)
class RegionTests(unittest.TestCase):
    def test_strict_marker_only(self):
        target=urllib.parse.urlsplit('https://fixture.invalid/')
        self.assertTrue(engine._cloudflare_region_denial(Resp(),target,2))
        for response in (Resp(code=451),Resp(code=429),Resp(code=200),Resp(server='other'),Resp(encoding='gzip'),Resp(ctype='application/json'),Resp(body=b'<h1>403 region banned 1009</h1>'),Resp(body=b'<div id="cf-error-details"><script>Error 1009 Access Denied: Country or region banned</script></div>'),Resp(body=CF+b'x'*17000),Resp(body=CF.replace(b'1009',b'1010')),Resp(body=CF.replace(b'Country or region banned',b'Browser signature invalid'))):
            with self.subTest(response=response.headers):self.assertFalse(engine._cloudflare_region_denial(response,target,2))
        plain=Resp();self.assertFalse(engine._cloudflare_region_denial(plain,urllib.parse.urlsplit('http://fixture.invalid/'),2));self.assertEqual(plain.reads,0)
        self.assertEqual(r.probe_evidence(row('uncertain','http_region_denied',403))['service_status'],'regional_restriction');self.assertFalse(r.regional_probe_denied(row('uncertain','http_access_or_rate_limit',403)));self.assertFalse(r.regional_probe_denied(row('uncertain','http_legal_restriction',451)))
    def test_background_region_repair_only_unpinned_protected(self):
        for g,pinned,reason,code,should in [('anthropic',False,'http_region_denied',403,True),('anthropic',True,'http_region_denied',403,False),('chatgpt',False,'http_region_denied',403,False),('openai',False,'http_region_denied',403,False),('default',False,'http_region_denied',403,False),('anthropic',False,'http_legal_restriction',451,False),('anthropic',False,'http_access_or_rate_limit',403,False)]:
            with self.subTest(g=g,pinned=pinned,reason=reason),tempfile.TemporaryDirectory() as d:
                s,c=make(d,healthy=None);before=baseline();_,safe,plain,_=prepared();alt=r.normalize({'name':'other tls','type':'vless','tls':True,'server':'other.invalid','port':443,'uuid':'00000000-0000-4000-8000-000000000033'})
                for snap in (s.st,s.active):snap['subs'][0]['nodes'].append(copy.deepcopy(alt));snap['groups'][g].update(mode='fixed' if pinned else 'vpn',pin=safe['id'] if pinned else '',selected=safe['id'])
                c.probe_detail.side_effect=lambda node,url,expect,timeout:row('uncertain',reason,code) if node==safe['id'] and url==r.META[g][2] else row('ok','expected_http_status',200)
                c.select.side_effect=lambda group,node:s.routes.return_value.__setitem__(group,node)
                try:
                    with patch.object(tw,'read_snapshot',return_value=before),patch.object(tw,'wait_observation',side_effect=observation(s,c,before)):
                        connect(s);continuation(s,s.tun['connect_attempt'],routes=True);self.assertTrue(s.tun['active'],s.result);wait(lambda:not s._connect_probe_thread.is_alive());self.assertEqual(s.routes()[g],alt['id'] if should else safe['id'])
                        if should:
                            c.select.assert_called_once_with(g,alt['id']);events=[e for e in s.store.diagnostic_rows() if e['action']=='tun_connect_repair' and e['outcome']=='ok'];self.assertEqual(events[0]['trigger'],'regional_restriction')
                        else:c.select.assert_not_called()
                finally:
                    with patch.object(tw,'wait_observation',return_value=True):s.close()
                    s.store.db.close()
    def test_selected_only_actual_readbacks_and_separate_api(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=make(d,healthy=True);before=baseline();_,safe,_,_=prepared();c.probe_detail.return_value=row('ok','expected_http_status',200)
            try:
                with self.assertRaises(r.UserError):s.action('check_selected_routes',{})
                with patch.object(tw,'read_snapshot',return_value=before),patch.object(tw,'wait_observation',side_effect=observation(s,c,before)):
                    connect(s);self.assertTrue(s.tun['active'],s.result);c.probe_detail.reset_mock();c.select.reset_mock()
                    c.probe_detail.side_effect=lambda node,url,expect,timeout:row('ok','expected_http_status',401) if url==r.CLAUDE_API_PROBE[0] else row('uncertain','http_region_denied',403)
                    before_routes=copy.deepcopy(s.routes());s.action('check_selected_routes',{'group':'anthropic'});wait(lambda:not s.task);self.assertEqual(s.routes(),before_routes);c.select.assert_not_called();self.assertEqual(s.selected_route_check['regional'],1);self.assertEqual(s.selected_route_check['done'],1);self.assertEqual({call.args[1] for call in c.probe_detail.call_args_list},{'https://claude.ai/',r.CLAUDE_API_PROBE[0]});self.assertTrue(all(call.args[0]==safe['id'] for call in c.probe_detail.call_args_list))
                    s._healthy_tun=types.MethodType(app.Service._healthy_tun,s);state=next(x for x in s.state()['groups'] if x['id']=='anthropic');self.assertEqual(state['service_status'],'regional_restriction');self.assertEqual(state['api_probe']['http_code'],401);self.assertFalse(s._healthy_tun('anthropic',safe['id']));self.assertTrue(s.state()['selected_route_check_supported'])
                    # No candidate or implicit DIRECT probing for a VPN policy.
                    c.probe_detail.reset_mock();s.routes.return_value['anthropic']='DIRECT';s.action('check_selected_routes',{'group':'anthropic'});wait(lambda:not s.task);self.assertEqual(s.selected_route_check['skipped'],1);c.probe_detail.assert_not_called()
                    with self.assertRaises(r.UserError):s.action('check_selected_routes',{'group':'anthropic','node':safe['id']})
            finally:
                with patch.object(tw,'wait_observation',return_value=True):s.close()
                s.store.db.close()
    def test_periodic_region_only_fresh_protected_and_legal_no_repair(self):
        for reason,code,should in [('http_region_denied',403,True),('http_legal_restriction',451,False),('http_access_or_rate_limit',403,False)]:
            with self.subTest(reason=reason),tempfile.TemporaryDirectory() as d:
                s,c=make(d,healthy=True);before=baseline();_,safe,_,_=prepared();g='anthropic'
                alt=r.normalize({'name':'other tls','type':'vless','tls':True,'server':'other.invalid','port':443,'uuid':'00000000-0000-4000-8000-000000000033'})
                for snap in (s.st,s.active):snap['subs'][0]['nodes'].append(copy.deepcopy(alt));snap['groups'][g].update(mode='vpn',pin='',selected=safe['id'])
                c.select.side_effect=lambda group,node:s.routes.return_value.__setitem__(group,node)
                try:
                    with patch.object(tw,'read_snapshot',return_value=before),patch.object(tw,'wait_observation',side_effect=observation(s,c,before)):
                        connect(s);self.assertTrue(s.tun['active'],s.result);s._healthy_tun=types.MethodType(app.Service._healthy_tun,s)
                        c.probe_detail.side_effect=lambda node,url,expect,timeout:row('uncertain',reason,code) if node==safe['id'] else row('ok','expected_http_status',200)
                        result=s.check(g,force=True,activate=True);self.assertEqual(s.routes()[g],alt['id'] if should else safe['id'],result)
                        if should:c.select.assert_called_once_with(g,alt['id'])
                        else:c.select.assert_not_called()
                finally:
                    with patch.object(tw,'wait_observation',return_value=True):s.close()
                    s.store.db.close()
    def test_selected_probe_stale_selector_is_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=make(d,healthy=True);before=baseline();g='anthropic'
            try:
                with patch.object(tw,'read_snapshot',return_value=before),patch.object(tw,'wait_observation',side_effect=observation(s,c,before)):
                    connect(s);self.assertTrue(s.tun['active'],s.result)
                    old=s.routes()[g]
                    def changed(*args):s.routes.return_value[g]='REJECT';return row('uncertain','http_region_denied',403)
                    c.probe_detail.side_effect=changed;s.action('check_selected_routes',{'group':g});wait(lambda:not s.task)
                    self.assertEqual(s.selected_route_check['skipped'],1);self.assertEqual(s.selected_route_check['done'],0);self.assertEqual(c.probe_detail.call_count,1);self.assertEqual(s.store.hist(g,old),[]);c.select.assert_not_called()
            finally:
                with patch.object(tw,'wait_observation',return_value=True):s.close()
                s.store.db.close()
    @unittest.skipUnless(os.environ.get('SMARTROUTE_TEST_CORE') and shutil.which('openssl') and os.name!='nt','local pinned Mihomo/OpenSSL fixture required')
    def test_actual_tls_region_legal_and_plain_403(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);key=root/'fixture.key';cert=root/'fixture.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-addext','basicConstraints=critical,CA:TRUE','-keyout',str(key),'-out',str(cert)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            class HTTP(BaseHTTPRequestHandler):
                def log_message(self,*a):pass
                def version_string(self):return 'cloudflare'
                def do_GET(self):
                    body=CF if self.path!='/ordinary' else b'<h1>403 forbidden</h1>'
                    self.send_response(451 if self.path=='/legal' else 403);self.send_header('Content-Type','text/html');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
            site=ThreadingHTTPServer(('127.0.0.1',0),HTTP);context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key);site.socket=context.wrap_socket(site.socket,server_side=True);threading.Thread(target=site.serve_forever,daemon=True).start()
            core=engine.Core(root/'core',os.environ['SMARTROUTE_TEST_CORE']);client=ssl.create_default_context(cafile=str(cert))
            try:
                core.start(r.compile_config(r.initial(),engine.free_port(19000),engine.free_port(19100),'synthetic'))
                with patch('engine.ssl.create_default_context',return_value=client):
                    for path,reason in (('/region','http_region_denied'),('/ordinary','http_access_or_rate_limit'),('/legal','http_legal_restriction')):
                        result=core.probe_detail('DIRECT',f'https://localhost:{site.server_port}'+path,'200',3);self.assertEqual(result['reason'],reason,result);self.assertNotIn('Country',json.dumps(result));self.assertNotIn('1009',json.dumps(result))
                invalid=core.probe_detail('DIRECT',f'https://localhost:{site.server_port}/region','200',3);self.assertEqual(invalid['reason'],'tls_certificate')
            finally:core.stop();site.shutdown();site.server_close()
    def test_claude_probe_revision_preserves_api(self):
        self.assertEqual(r.META['anthropic'][2],'https://claude.ai/');self.assertEqual(r.PROBE_REVISIONS['anthropic'],1)
        with tempfile.TemporaryDirectory() as d:
            store=app.Store(d,dev=True)
            try:
                store.record('anthropic','fixture','ok',12,'expected_http_status',401,revision=0);self.assertEqual(store.hist('anthropic','fixture'),[]);self.assertEqual(store.hist('anthropic','fixture',revision=0)[0]['http_code'],401)
                store.record('anthropic','fixture','uncertain',13,'http_region_denied',403);self.assertEqual(store.hist('anthropic','fixture')[0]['service_status'],'regional_restriction');self.assertEqual(store.hist('anthropic','fixture',revision=0)[0]['http_code'],401)
            finally:store.db.close()
if __name__=='__main__':unittest.main()

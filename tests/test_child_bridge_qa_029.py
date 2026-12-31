"""Independent local HTTP capability/role tests with real loopback listeners.
No native UI, external traffic or Windows network changes are performed.
"""
import http.client,json,sys,threading,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import desktop,session_owner as so
from test_session_owner_qa_029 import Service,Spawn,OLD,NEW,OLD_EXE,hello,ready,wait

class Bridge:
    def __init__(self,lease,token):
        self.server=desktop.Server(('127.0.0.1',0),desktop.ChildHandler);self.server.service=desktop.ChildService(lease.proc.client);self.server.token=token;self.token=token;self.port=self.server.server_port;self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def request(self,path,body=None,token=True,headers=None):
        connection=http.client.HTTPConnection('127.0.0.1',self.port,timeout=3);h={}
        if token is True:h['X-SmartRoute-Token']=self.token
        elif isinstance(token,str):h['X-SmartRoute-Token']=token
        if body is not None:h['Content-Type']='application/json';body=body if isinstance(body,bytes) else json.dumps(body).encode()
        h.update(headers or {})
        try:
            connection.request('POST' if body is not None else 'GET',path,body=body,headers=h);response=connection.getresponse();return response.status,response.read(),dict(response.getheaders())
        finally:connection.close()
    def close(self):self.server.shutdown();self.server.server_close();self.thread.join(2)

class ChildBridgeIndependentQA(unittest.TestCase):
    def test_candidate_token_auth_read_only_ready_and_old_revoked(self):
        s=Service();spawn=Spawn();owner=so.SessionOwner(s,OLD,spawn=spawn);owner.START_TIMEOUT=3;old=owner.start(OLD_EXE);ready(old.proc,OLD);self.addCleanup(lambda:([p.crash() for p in spawn.procs if p.poll() is None],owner.close()))
        old_bridge=Bridge(old,'old_fixture_token_'+'a'*32);self.addCleanup(old_bridge.close);results=[]
        def update():
            try:results.append(owner.live_update(NEW))
            except Exception as exc:results.append(type(exc).__name__)
        worker=threading.Thread(target=update,daemon=True);worker.start();wait(lambda:owner.candidate is not None);candidate=owner.candidate;hello(candidate.proc,NEW);candidate.proc.client.candidate=True
        new=Bridge(candidate,'new_fixture_token_'+'b'*32);self.addCleanup(new.close)
        # Unauthenticated HTML never embeds a usable token; private API does.
        status,html,headers=new.request('/',token=False);self.assertEqual(status,200);self.assertNotIn(new.token.encode(),html);self.assertNotIn(old_bridge.token.encode(),html);self.assertEqual(headers.get('Cache-Control'),'no-store');self.assertEqual(headers.get('Referrer-Policy'),'no-referrer')
        for token in (False,'wrong',old_bridge.token):self.assertEqual(new.request('/api/state',token=token)[0],403)
        self.assertEqual(old_bridge.request('/api/state',token=new.token)[0],403)
        self.assertEqual(new.request('/api/state',headers={'Host':'external.invalid'})[0],403)
        self.assertEqual(new.request('/api/state',headers={'Origin':'https://external.invalid'})[0],403)
        self.assertEqual(new.request('/api/ui-ready',{'ready':True},token=False)[0],403)
        # Ready requires a first state round trip; a candidate cannot mutate.
        self.assertEqual(new.request('/api/ui-ready',{'ready':True})[0],400);self.assertFalse(candidate.ready.is_set())
        status,data,_=new.request('/api/state');self.assertEqual(status,200);state=json.loads(data);self.assertTrue(state['ui_candidate']);self.assertEqual(state['backend_version'],OLD);self.assertTrue(state['tun']['active'])
        for body in ({'action':'stop'},{'action':'exit'},{'action':'tun_connect','confirm':True},{'action':'update_install','version':NEW,'confirm':True},{'action':'elevate','confirm':True}):self.assertEqual(new.request('/api/action',body)[0],400)
        s.action.assert_not_called();s._stop_owned.assert_not_called();self.assertEqual(s.updater.pointer,'old')
        for body in ({'ready':1},{'ready':False},{'ready':True,'extra':'fixture'},b'{"ready":true,"ready":true}',b'{"ready":NaN}',b'[]',b'not-json'):
            self.assertEqual(new.request('/api/ui-ready',body)[0],400);self.assertFalse(candidate.ready.is_set())
        self.assertEqual(new.request('/api/ui-ready',b'',headers={'Content-Length':'4300001'})[0],400)
        self.assertEqual(new.request('/api/other',{'ready':True})[0],404)
        self.assertEqual(new.request('/api/ui-ready',{'ready':True})[0],200);worker.join(3);self.assertTrue(results and 'обновлён' in results[0],results);self.assertEqual(s.updater.pointer,'new');self.assertIs(owner.active,candidate);self.assertFalse(s.shutdown.is_set())
        # Revocation lives at the owner; an old valid HTTP token now has no RPC authority.
        self.assertEqual(old_bridge.request('/api/state')[0],400);self.assertEqual(old_bridge.request('/api/action',{'action':'stop'})[0],400);s.action.assert_not_called()
        status,data,_=new.request('/api/state');self.assertEqual(status,200);state=json.loads(data);self.assertFalse(state['ui_candidate']);self.assertTrue(state['live_ui']['backend_restart_required'])
        self.assertEqual(new.request('/api/action',{'action':'diagnose'})[0],200);s.action.assert_called_once_with('diagnose',{'action':'diagnose'})
if __name__=='__main__':unittest.main()

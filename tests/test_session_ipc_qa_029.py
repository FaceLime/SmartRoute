"""Independent private IPC framing and process-identity tests (Windows APIs mocked)."""
import sys,io,json,struct,tempfile,unittest,types
from pathlib import Path
from unittest.mock import patch,Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import session_ipc as ipc,portable,updater

def encoded(raw):return struct.pack('!I',len(raw))+raw
class FragmentRead(io.BytesIO):
 def read(self,n=-1):return super().read(min(n,3) if n>=0 else n)
class FragmentWrite(io.BytesIO):
 def write(self,data):return super().write(data[:3])
class SessionIPCIndependentQA(unittest.TestCase):
 def test_partial_frames_roundtrip_and_bounds(self):
  obj={'seq':1,'op':'state','data':{'fixture':'Синтетика'}};w=FragmentWrite();ipc.write_frame(w,obj);self.assertEqual(ipc.read_frame(FragmentRead(w.getvalue())),obj)
  for data in (b'',b'\x00\x00',struct.pack('!I',0),struct.pack('!I',ipc.MAX_REQUEST+1),struct.pack('!I',25)+b'{}',encoded(b'\xff'),encoded(b'[]'),encoded(b'null'),encoded(b'{"a":1,"a":2}'),encoded(b'{"x":{"a":1,"a":2}}'),encoded(b'{"x":NaN}'),encoded(b'{"x":Infinity}')):
   with self.subTest(data=data[:30]),self.assertRaises(ipc.IPCError):ipc.read_frame(FragmentRead(data),ipc.MAX_REQUEST)
  with self.assertRaises(ipc.IPCError):ipc.write_frame(io.BytesIO(),{'x':'oversize'},4)
 def test_peer_exact_reply_sequence_and_error(self):
  writer=io.BytesIO();reply=io.BytesIO();ipc.write_frame(reply,{'seq':1,'ok':True,'data':{'fixture':1}});ipc.write_frame(reply,{'seq':2,'ok':True,'data':{}});reply.seek(0);c=ipc.PeerClient(reply,writer);self.assertEqual(c.request('state'),{'fixture':1});self.assertEqual(c.request('control'),{});writer.seek(0);self.assertEqual(ipc.read_frame(writer),{'seq':1,'op':'state','data':{}});self.assertEqual(ipc.read_frame(writer)['seq'],2)
  for resp in ({'seq':2,'ok':True,'data':{}},{'seq':True,'ok':True,'data':{}},{'seq':'1','ok':True,'data':{}},{'seq':1,'ok':1,'data':{}},{'seq':1,'ok':False,'error':'fixture denied'}):
   f=io.BytesIO();ipc.write_frame(f,resp);f.seek(0)
   with self.assertRaises(ipc.IPCError):ipc.PeerClient(f,io.BytesIO()).request('state')
 def test_bootstrap_exact_owner_handle_identity_and_root(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);old=root/'SmartRoute.exe';old.write_bytes(b'MZfixture');new=root/'new'/'SmartRoute.exe';new.parent.mkdir();new.write_bytes(b'MZfixture')
   token=('S-1-5-21-99-88-77-1000',1,'S-1-16-8192',1,0);actual={'pid':100,'created':123,'path':str(old),'token':token};our={'pid':101,'created':124,'path':str(new),'token':token};valid={'protocol':1,'owner_api':1,'owner_version':'0.3.0','owner_handle':77,'owner_pid':100,'owner_created':123,'candidate':True}
   for reason in ('valid','protocol_bool','api_bool','wrong_pid','wrong_created','wrong_token','owner_dead','wrong_root','wrong_path','bad_candidate','bad_handle','bad_version','extra'):
    response=dict(valid);a=dict(actual);owner_ok=True;roots=[root/'data',root/'data'];c=ipc.PeerClient(io.BytesIO(),io.BytesIO());c.request=Mock(return_value=response)
    if reason=='protocol_bool':response['protocol']=True
    if reason=='api_bool':response['owner_api']=True
    if reason=='wrong_pid':response['owner_pid']=102
    if reason=='wrong_created':response['owner_created']=125
    if reason=='wrong_token':a['token']=('different',)
    if reason=='owner_dead':owner_ok=False
    if reason=='wrong_root':roots=[root/'data',root/'else']
    if reason=='wrong_path':a['path']=str(root/'not-app.exe')
    if reason=='bad_candidate':response['candidate']=1
    if reason=='bad_handle':response['owner_handle']=True
    if reason=='bad_version':response['owner_version']='invalid'
    if reason=='extra':response['extra']='bad'
    with patch.object(ipc,'process_identity',side_effect=[a,our]),patch.object(ipc,'current_handle',return_value=88),patch.object(ipc,'owner_alive',return_value=owner_ok),patch.object(ipc,'close_handle') as close,patch.object(portable,'resolve_data_root',side_effect=roots),patch.object(portable,'legacy_root',return_value=None),patch.object(updater,'is_reparse',return_value=False):
     if reason=='valid':self.assertEqual(c.bootstrap('0.3.1',new),valid);self.assertTrue(c.candidate);self.assertEqual(c.owner_handle,77);close.assert_not_called();c.close();close.assert_called_once_with(77)
     else:
      with self.subTest(reason=reason),self.assertRaises(ipc.IPCError):c.bootstrap('0.3.1',new)
      self.assertIsNone(c.owner_handle)
 def test_spawn_exact_executable_and_no_cli_secrets(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'SmartRoute.exe';p.write_bytes(b'MZfixture');proc=Mock();proc.stdin=io.BytesIO();proc.stdout=io.BytesIO();identity={'pid':101};owner={'pid':100}
   with patch.object(ipc,'os',types.SimpleNamespace(name='nt')),patch.object(ipc.subprocess,'Popen',return_value=proc) as popen,patch.object(ipc,'verify_child',return_value=(identity,owner)),patch.object(ipc,'duplicate_owner_handle',return_value=77):
    self.assertEqual(ipc.spawn_child(p),(proc,identity,owner,77));args,kw=popen.call_args;self.assertEqual(args[0],[str(p.resolve()),ipc.ROLE]);self.assertEqual(kw['cwd'],str(p.parent.resolve()));self.assertTrue(kw['close_fds']);self.assertNotIn('env',kw);self.assertEqual(kw['stdin'],ipc.subprocess.PIPE);self.assertEqual(kw['stdout'],ipc.subprocess.PIPE)
   with patch.object(ipc,'os',types.SimpleNamespace(name='nt')),patch.object(ipc.subprocess,'Popen',return_value=proc),patch.object(ipc,'verify_child',side_effect=ipc.IPCError('fixture invalid')):
    with self.assertRaises(ipc.IPCError):ipc.spawn_child(p)
    proc.terminate.assert_called_once();proc.wait.assert_called_once_with(3)
if __name__=='__main__':unittest.main(verbosity=2)

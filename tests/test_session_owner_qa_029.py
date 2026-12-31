"""Independent active/candidate/retired lease tests using anonymous mock pipes."""
import sys,os,io,threading,time,tempfile,copy,unittest,types
from pathlib import Path
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import session_owner as so,session_ipc as ipc,app

OLD='0.3.0';NEW='0.3.1';OLD_EXE=Path('synthetic-old')/'SmartRoute.exe';NEW_EXE=Path('synthetic-new')/'SmartRoute.exe'
def wait(pred,timeout=3):
 until=time.monotonic()+timeout
 while time.monotonic()<until:
  if pred():return
  time.sleep(.01)
 raise AssertionError('timeout')
class FakeProc:
 def __init__(self):
  a,b=os.pipe();c,d=os.pipe();self.stdout=os.fdopen(a,'rb',buffering=0);self.stdin=os.fdopen(d,'wb',buffering=0);self.client=ipc.PeerClient(os.fdopen(c,'rb',buffering=0),os.fdopen(b,'wb',buffering=0));self.returncode=None;self.terminated=0
 def poll(self):return self.returncode
 def terminate(self):self.terminated+=1;self.crash(-15)
 def wait(self,timeout=2):return self.returncode
 def crash(self,code=1):
  self.returncode=code;self.client.close()
class Spawn:
 def __init__(self):self.procs=[];self.paths=[]
 def __call__(self,path,**kwargs):
  proc=FakeProc();self.procs.append(proc);self.paths.append(path);return proc,{'pid':100+len(self.procs)},{'pid':10,'created':20},99
class Update:
 def __init__(self):
  self.launch_path=None;self.pointer='old';self.stage={'compatible':True,'version':NEW,'launcher':NEW_EXE};self.on_commit=None;self.events=[]
 def stage_live(self,version):self.events.append(('stage',version));return self.stage
 def verify_live_for_launch(self,stage):assert stage is self.stage;return stage['launcher']
 def commit_live(self,stage,ready):
  assert stage is self.stage;self.events.append(('commit',ready()));assert ready();self.pointer='new'
  if self.on_commit:self.on_commit()
  return NEW_EXE
 def rollback_live(self,stage):assert stage is self.stage;self.events.append(('rollback',));self.pointer='old'
 def finalize_live(self,stage):self.events.append(('finalize',))
 def abort_live(self,stage):self.events.append(('abort',))
class Service:
 def __init__(self):
  self.shutdown=threading.Event();self.cancel_check=threading.Event();self.guard=threading.RLock();self.updater=Update();self.action=Mock();self._stop_owned=Mock(return_value=True);self.core=object();self.bridge=object();self._tun_before={'synthetic':'active snapshot'};self.state=Mock(side_effect=lambda:{'running':True,'tun':{'active':True},'core_pid':123,'xray_pid':456});self.diagnostics=Mock(return_value={'local':'fixture'})
def hello(proc,version):return proc.client.request('hello',{'protocol':ipc.PROTOCOL,'owner_api':ipc.OWNER_API,'version':version,'test':False})
def ready(proc,version):hello(proc,version);value=proc.client.request('state');proc.client.request('ready',{'ready':True});return value
class SessionOwnerIndependentQA(unittest.TestCase):
 def setup_owner(self):
  s=Service();spawn=Spawn();owner=so.SessionOwner(s,OLD,spawn=spawn);owner.START_TIMEOUT=.7;owner.RETIRE_TIMEOUT=.1;old=owner.start(OLD_EXE);ready(old.proc,OLD);self.addCleanup(lambda:([p.crash() for p in spawn.procs if p.poll() is None],owner.close()));return s,spawn,owner,old
 def begin_update(self,owner,spawn):
  result=[]
  def run():
   try:result.append(('ok',owner.live_update(NEW)))
   except Exception as e:result.append(('error',type(e).__name__))
  t=threading.Thread(target=run,daemon=True);t.start();wait(lambda:len(spawn.procs)>=2 or result);return t,result
 def test_candidate_read_only_then_exact_promotion_revokes_old(self):
  s,spawn,owner,old=self.setup_owner();t,result=self.begin_update(owner,spawn);candidate=owner.candidate;self.assertIsNotNone(candidate);self.assertEqual(s.updater.pointer,'old');self.assertEqual(spawn.paths,[OLD_EXE,NEW_EXE]);value=hello(candidate.proc,NEW);self.assertTrue(value['candidate']);self.assertEqual(value['owner_version'],OLD)
  for op,data in [('action',{'action':'stop'}),('action',{'action':'exit'}),('action',{'action':'update_install','version':NEW}),('action',{'action':'tun_connect','confirm':True})]:
   with self.assertRaises(ipc.IPCError):candidate.proc.client.request(op,data)
  s.action.assert_not_called();s._stop_owned.assert_not_called();self.assertEqual(s.updater.pointer,'old');self.assertIs(owner.active,old);state=candidate.proc.client.request('state');self.assertTrue(state['ui_candidate']);self.assertEqual(state['backend_version'],OLD);self.assertEqual(state['ui_version'],NEW);self.assertTrue(state['tun']['active']);self.assertEqual(state['core_pid'],123);self.assertEqual(state['xray_pid'],456)
  candidate.proc.client.request('ready',{'ready':True});t.join(2);self.assertEqual(result[0][0],'ok',result);self.assertEqual(s.updater.pointer,'new');self.assertIs(owner.active,candidate);self.assertIsNone(owner.candidate);self.assertEqual(s.ui_version,NEW);self.assertFalse(s.shutdown.is_set());s._stop_owned.assert_not_called();self.assertEqual(old.proc.client.request('control')['retire'],True)
  with self.assertRaises(ipc.IPCError):old.proc.client.request('action',{'action':'stop'})
  candidate.proc.client.request('action',{'action':'diagnose'});s.action.assert_called_once_with('diagnose',{'action':'diagnose'});state=candidate.proc.client.request('state');self.assertFalse(state['ui_candidate']);self.assertTrue(state['live_ui']['backend_restart_required']);self.assertTrue(state['tun']['active']);self.assertEqual(s._tun_before,{'synthetic':'active snapshot'})
 def test_candidate_failure_timeout_and_commit_race_preserve_old(self):
  for mode in ('crash','close','timeout','commit_race','incompatible'):
   s,spawn,owner,old=self.setup_owner()
   if mode=='incompatible':
    s.updater.stage['compatible']=False;result=owner.live_update(NEW);self.assertIn('несовместимо',result);self.assertEqual(len(spawn.procs),1)
   else:
    t,result=self.begin_update(owner,spawn);candidate=owner.candidate;self.assertIsNotNone(candidate)
    if mode=='crash':candidate.proc.crash()
    elif mode=='close':hello(candidate.proc,NEW);ipc.write_frame(candidate.proc.client.writer,{'seq':2,'op':'close','data':{}},ipc.MAX_REQUEST)
    elif mode=='commit_race':s.updater.on_commit=candidate.proc.crash;hello(candidate.proc,NEW);candidate.proc.client.request('state');ipc.write_frame(candidate.proc.client.writer,{'seq':3,'op':'ready','data':{'ready':True}},ipc.MAX_REQUEST)
    t.join(3);self.assertEqual(result[0][0],'error',result);self.assertIsNone(owner.candidate);self.assertFalse(candidate.alive())
   self.assertEqual(s.updater.pointer,'old');self.assertIs(owner.active,old);self.assertEqual(old.role,'active');self.assertFalse(s.shutdown.is_set());s._stop_owned.assert_not_called();old.proc.client.request('action',{'action':'diagnose'});self.assertTrue(s.action.called)
  # Retire explicitly via cleanup after all assertions.
 def test_active_close_or_crash_terminates_owner_not_candidate_failure(self):
  for mode in ('close','crash','exit'):
   s,spawn,owner,old=self.setup_owner();t=threading.Thread(target=owner.run,daemon=True);t.start()
   if mode=='close':ipc.write_frame(old.proc.client.writer,{'seq':4,'op':'close','data':{}},ipc.MAX_REQUEST)
   elif mode=='exit':ipc.write_frame(old.proc.client.writer,{'seq':4,'op':'action','data':{'action':'exit'}},ipc.MAX_REQUEST)
   else:old.proc.crash()
   wait(s.shutdown.is_set);t.join(3);self.assertFalse(t.is_alive());self.assertTrue(owner.closing);self.assertFalse(old.alive())
 def test_malformed_sequence_hello_replay_ready_before_state_fail(self):
  s,spawn,owner,old=self.setup_owner()
  # A second hello on the same lease is a protocol failure, not a new token.
  ipc.write_frame(old.proc.client.writer,{'seq':4,'op':'hello','data':{'protocol':1,'owner_api':1,'version':OLD,'test':False}},ipc.MAX_REQUEST)
  wait(old.failed.is_set)
  for mode in ('seq_bool','replay','ready_first','oversize','bad_hello'):
   s2=Service();sp=Spawn();o=so.SessionOwner(s2,OLD,spawn=sp);o.START_TIMEOUT=.3;lease=o.start(OLD_EXE);self.addCleanup(lambda o=o,sp=sp:([p.crash() for p in sp.procs if p.poll() is None],o.close()));cl=lease.proc.client
   if mode=='oversize':cl.writer.write((ipc.MAX_REQUEST+1).to_bytes(4,'big'));cl.writer.flush()
   elif mode=='seq_bool':ipc.write_frame(cl.writer,{'seq':True,'op':'hello','data':{'protocol':1,'owner_api':1,'version':OLD,'test':False}},ipc.MAX_REQUEST)
   elif mode=='bad_hello':ipc.write_frame(cl.writer,{'seq':1,'op':'hello','data':{'protocol':True,'owner_api':1,'version':OLD,'test':False}},ipc.MAX_REQUEST)
   else:
    hello(lease.proc,OLD)
    if mode=='replay':ipc.write_frame(cl.writer,{'seq':1,'op':'state','data':{}},ipc.MAX_REQUEST)
    else:
     with self.assertRaises(ipc.IPCError):cl.request('ready',{'ready':True})
     # invalid ready can be a user error rather than channel kill; never ready.
     self.assertFalse(lease.ready.is_set());continue
   wait(lease.failed.is_set);self.assertFalse(lease.ready.is_set());s2.action.assert_not_called()
if __name__=='__main__':unittest.main(verbosity=2)

"""Persistent local TCP across UI lease swaps, with optional real isolated cores."""
import sys,os,threading,time,tempfile,socket,struct,subprocess,unittest,copy
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import app,desktop,session_owner as so,session_ipc as ipc,updater
from test_session_owner_qa_029 import Spawn,hello,ready,wait,Service,NEW,OLD,OLD_EXE
import test_live_updater_029 as live
import test_portable_014 as old
NEXT=live.NEXT
CORE=os.environ.get('SMARTROUTE_TEST_CORE')
XRAY=os.environ.get('SMARTROUTE_TEST_XRAY')
ECHO_CODE='''import socket,sys
with socket.socket() as server:
 server.bind(('127.0.0.1',0));server.listen(1);print(server.getsockname()[1],flush=True)
 connection,_=server.accept()
 with connection:
  while True:
   data=connection.recv(4096)
   if not data:break
   connection.sendall(data)
'''
def exact(sock,n):
 out=b''
 while len(out)<n:
  data=sock.recv(n-len(out))
  if not data:raise AssertionError('TCP connection closed')
  out+=data
 return out

def echo(sock,data):sock.sendall(data);assert exact(sock,len(data))==data

def local_echo():
 p=subprocess.Popen([sys.executable,'-u','-c',ECHO_CODE],stdout=subprocess.PIPE,text=True);port=int(p.stdout.readline().strip());p.stdout.close();return p,port

def socks_echo(mixed,port):
 sock=socket.create_connection(('127.0.0.1',mixed),timeout=4);sock.sendall(b'\x05\x01\x00');assert exact(sock,2)==b'\x05\x00';sock.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('127.0.0.1')+struct.pack('!H',port));reply=exact(sock,4);assert reply[0:2]==b'\x05\x00';length={1:4,4:16}.get(reply[3]);length=exact(sock,1)[0] if reply[3]==3 else length;assert length is not None;exact(sock,length+2);return sock
class PersistentTCPIndependentQA(unittest.TestCase):
 def test_actual_echo_process_and_socket_survive_fake_gui_handoff(self):
  p,port=local_echo();sock=socket.create_connection(('127.0.0.1',port),timeout=3);self.addCleanup(lambda:(sock.close(),p.terminate() if p.poll() is None else None,p.wait(timeout=3)))
  s=Service();s.core=p;spawn=Spawn();owner=so.SessionOwner(s,OLD,spawn=spawn);owner.START_TIMEOUT=.7;old_lease=owner.start(OLD_EXE);ready(old_lease.proc,OLD);self.addCleanup(lambda:([q.crash() for q in spawn.procs if q.poll() is None],owner.close()));pid=p.pid;echo(sock,b'first')
  def launch():
   outcome=[]
   def run():
    try:outcome.append(owner.live_update(NEW))
    except Exception:outcome.append(None)
   thread=threading.Thread(target=run,daemon=True);thread.start();wait(lambda:owner.candidate is not None);return thread,outcome,owner.candidate
  t,out,candidate=launch();candidate.proc.crash();t.join(2);self.assertEqual(out,[None]);echo(sock,b'after failed update');self.assertEqual(p.pid,pid);self.assertIsNone(p.poll())
  t,out,candidate=launch();ready(candidate.proc,NEW);t.join(2);self.assertTrue(out[0]);echo(sock,b'after successful update');self.assertEqual(p.pid,pid);self.assertIsNone(p.poll());self.assertIs(s.core,p);s._stop_owned.assert_not_called();self.assertEqual(s.updater.pointer,'new')
 @unittest.skipUnless(CORE,"official isolated test core required")
 def test_actual_mihomo_tcp_and_portable_lock_survive_real_staged_pointer_swap(self):
  p,port=local_echo();self.addCleanup(lambda:(p.terminate() if p.poll() is None else None,p.wait(timeout=3)))
  with tempfile.TemporaryDirectory() as d:
   base=Path(d)/'chosen';old.mock_native(base,app.APP_VERSION);data=base/'data';spawn=Spawn();sock=None;owner=None;thread=None
   try:
    with desktop.LocalRuntime(data,dev=True,core=CORE,portable=True,http=False) as rt:
     s=rt.service;self.assertIsNone(rt.server);self.assertIsNotNone(rt.lock)
     if XRAY:
      s.core.bridge.exe_override=XRAY;s.action('import',{'name':'synthetic','text':'vless://00000000-0000-4000-8000-000000000033@127.0.0.1:443?security=tls&type=ws&heartbeatPeriod=1'});wait(lambda:not s.task,10)
     s.action('start',{});wait(lambda:not s.task,10);self.assertTrue(s.core.running,s.result);proc=s.core.proc;pid=proc.pid;config=copy.deepcopy(s.core.config);bridge_proc=s.core.bridge.proc if XRAY else None
     if XRAY:self.assertTrue(s.core.bridge.running);self.assertIsNotNone(bridge_proc)
     sock=socks_echo(s.core.mixed,port);echo(sock,b'before update')
     s.updater=live.staged(data);owner=so.SessionOwner(s,app.APP_VERSION,spawn=spawn);owner.START_TIMEOUT=2;old_lease=owner.start(base/'SmartRoute.exe');ready(old_lease.proc,app.APP_VERSION);thread=threading.Thread(target=owner.run,daemon=True);thread.start();pointer=data/'updates/current.json'
     def invoke():
      outcome=[]
      def command():
       try:outcome.append(old_lease.proc.client.request('action',{'action':'update_install','version':NEXT,'confirm':True,'restart':False}))
       except Exception as exc:outcome.append(('error',str(exc)))
      t=threading.Thread(target=command,daemon=True);t.start();wait(lambda:owner.candidate is not None or outcome);assert owner.candidate is not None,outcome;return t,outcome,owner.candidate
     t,out,candidate=invoke();candidate.proc.crash();t.join(3);self.assertEqual(out[0][0],'error',out);self.assertFalse(pointer.exists());self.assertIs(owner.active,old_lease);self.assertIs(s.core.proc,proc);self.assertIs(s.core.bridge.proc,bridge_proc) if XRAY else None;echo(sock,b'candidate failure kept TCP')
     t,out,candidate=invoke();hello(candidate.proc,NEXT);state=candidate.proc.client.request('state');self.assertTrue(state['ui_candidate']);self.assertTrue(state['running']);self.assertFalse(pointer.exists());echo(sock,b'candidate read only');
     with self.assertRaises(ipc.IPCError):candidate.proc.client.request('action',{'action':'stop'})
     candidate.proc.client.request('ready',{'ready':True});t.join(3);self.assertTrue(out[0],out);self.assertTrue(pointer.is_file());self.assertEqual(updater.current_launcher(data,app.APP_VERSION),spawn.paths[-1]);self.assertIsNone(s.updater.launch_path);self.assertIs(owner.active,candidate);self.assertIs(s.core.proc,proc);self.assertEqual(s.core.proc.pid,pid);self.assertEqual(s.core.config,config);self.assertIsNotNone(rt.lock)
     if XRAY:self.assertIs(s.core.bridge.proc,bridge_proc);self.assertTrue(s.core.bridge.running)
     echo(sock,b'promoted UI same TCP');
     with self.assertRaises(Exception):
      with desktop.instance_lock(data):pass
     # Active GUI closes -> owner exits; LocalRuntime then stops actual core.
     ipc.write_frame(candidate.proc.client.writer,{'seq':candidate.proc.client.seq+1,'op':'close','data':{}},ipc.MAX_REQUEST);wait(s.shutdown.is_set);thread.join(4);self.assertFalse(thread.is_alive())
    self.assertIsNotNone(proc.poll());self.assertIsNone(rt.lock)
    if XRAY:self.assertIsNotNone(bridge_proc.poll())
   finally:
    if sock:sock.close()
    for child in spawn.procs:
     if child.poll() is None:child.crash()
    if owner:owner.close()
    if thread:thread.join(1)
if __name__=='__main__':unittest.main(verbosity=2)

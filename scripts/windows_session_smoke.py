"""Windows native private IPC / UI lease handoff smoke, no system TUN or DNS.

Run source roles: python scripts/windows_session_smoke.py
Run actual frozen windowed roles: python scripts/windows_session_smoke.py --native PATH
A Job-owned loopback TCP echo fixture proves the same process and established
connection survive both failed and successful replacement. No external traffic.
"""
from pathlib import Path
import argparse
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app import APP_VERSION, UserError
from engine import win_job
from desktop import instance_lock, StartupError
from session_ipc import close_handle, process_identity, spawn_child, TEST_ROLE, ROLE
from session_owner import SessionOwner

ROOT=Path(__file__).resolve().parents[1]
PYTHON=str(Path(getattr(sys,"_base_executable",None) or sys.executable).resolve(strict=True))
ECHO=r"""
import socket,sys
with socket.socket() as s:
 s.bind(('127.0.0.1',0));s.listen()
 print(s.getsockname()[1],flush=True)
 conn,_=s.accept()
 with conn:
  while True:
   data=conn.recv(4096)
   if not data:break
   conn.sendall(data)
"""


class StubUpdater:
    def __init__(self,launcher):
        self.launcher=launcher;self.fail=True;self.committed=0;self.aborted=0;self.finalized=0
        self.launch_path=None
    def stage_live(self,version):
        return {"compatible":True,"version":version,"launcher":self.launcher}
    def verify_live_for_launch(self,stage):return stage["launcher"]
    def commit_live(self,stage,ready_check):
        assert ready_check()
        if self.fail:raise UserError("fixture: ready candidate refused")
        self.committed+=1
        return stage["launcher"]
    def abort_live(self,stage):self.aborted+=1
    def finalize_live(self,stage):self.finalized+=1
    def rollback_live(self,stage):self.committed-=1


class StubService:
    def __init__(self,launcher):
        self.shutdown=threading.Event()
        self.updater=StubUpdater(launcher)
        self.live_ui_status="idle"
        self.ui_version=APP_VERSION
        self.live_update_request=None
        self.close_fixture=False


def until(predicate, seconds=20):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        if predicate():return
        time.sleep(.05)
    raise AssertionError("timed out waiting for fixture")


def run(native):
    source=native is None
    path=(ROOT/"desktop.py") if source else Path(native).resolve(strict=True)
    if not source and path.name.casefold()!="smartroute.exe":raise ValueError("expected built SmartRoute.exe")
    with tempfile.TemporaryDirectory(prefix="sr-native-session-") as d:
        temp=Path(d)
        # A real exact Windows process HANDLE and actual Job; no TUN or system changes.
        fixture=subprocess.Popen([PYTHON,"-c",ECHO],stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL,
                                 text=True,bufsize=1,close_fds=True,creationflags=0x08000000)
        job=None;conn=None;owner=None;data_lock=None
        stop_echo=threading.Event();samples=[];errors=[]
        try:
            job=win_job(fixture)
            assert job
            initial=process_identity(int(fixture._handle))
            # Bound expected fixture startup rather than hanging on a bad process.
            port_result=[]
            def port_reader():
                line=fixture.stdout.readline()
                if line:port_result.append(int(line))
            threading.Thread(target=port_reader,daemon=True).start()
            until(lambda:port_result or fixture.poll() is not None,10)
            assert port_result and fixture.poll() is None
            conn=socket.create_connection(("127.0.0.1",port_result[0]),timeout=5)
            conn.settimeout(2)
            def echo_watch():
                seq=0
                try:
                    while not stop_echo.is_set():
                        payload=("lease-fixture-%08d"%seq).encode()
                        conn.sendall(payload);result=b""
                        while len(result)<len(payload):
                            data=conn.recv(len(payload)-len(result))
                            if not data:raise AssertionError("fixture socket interrupted")
                            result+=data
                        assert result==payload
                        samples.append(seq);seq+=1
                        stop_echo.wait(.03)
                except Exception as e:errors.append(type(e).__name__)
            watcher=threading.Thread(target=echo_watch,daemon=True);watcher.start()
            until(lambda:len(samples)>=3)
            # Source harness never executes the dummy stage path; production
            # uses only verified exact release executables via spawn_child.
            launcher=path if not source else temp/"SmartRoute.exe"
            def spawn(_path, *,test,source=False):
                return spawn_child(path, test=True, source=(native is None))
            service=StubService(launcher)
            data_lock=instance_lock(temp/"data")
            data_lock.__enter__()
            owner=SessionOwner(service,APP_VERSION,spawn=spawn,test=True)
            old=owner.start(path,source=source)
            owner_thread=threading.Thread(target=owner.run,daemon=True)
            owner_thread.start()
            until(lambda:old.ready.is_set() or not old.alive(),45)
            assert old.ready.is_set() and old.alive()
            # Candidate is authenticated and rendered, but pointer commit refuses:
            # old lease and existing socket remain live, candidate terminated.
            try:
                owner.live_update(APP_VERSION)
                raise AssertionError("expected candidate refusal")
            except UserError:pass
            assert owner.active is old and old.alive()
            assert service.updater.committed==0 and service.updater.aborted==1
            assert fixture.poll() is None
            assert process_identity(int(fixture._handle))==initial
            service.updater.fail=False
            owner.live_update(APP_VERSION)
            current=owner.active
            assert current is not old and current.ready.is_set() and current.alive()
            assert old.role=="retired"
            assert service.updater.committed==service.updater.finalized==1
            try:
                with instance_lock(temp/"data"):pass
                raise AssertionError("instance lock released during live handoff")
            except StartupError:pass
            until(lambda:old.proc.poll() is not None,12)
            assert not service.shutdown.is_set()
            assert fixture.poll() is None
            assert process_identity(int(fixture._handle))==initial
            count=len(samples);until(lambda:len(samples)>count+3)
            assert not errors
            # Active UI crash is ordinarily owner shutdown, not an orphan.
            current.proc.terminate()
            until(lambda:service.shutdown.is_set(),10)
            owner_thread.join(10)
            assert not owner_thread.is_alive()
            # A normal close traverses actual private RPC and causes owner shutdown.
            normal=StubService(launcher)
            normal_owner=SessionOwner(normal,APP_VERSION,spawn=spawn,test=True)
            try:
                normal_ui=normal_owner.start(path,source=source)
                normal_thread=threading.Thread(target=normal_owner.run,daemon=True)
                normal_thread.start()
                until(lambda:normal_ui.ready.is_set() or not normal_ui.alive(),45)
                assert normal_ui.ready.is_set() and normal_ui.alive()
                normal.close_fixture=True
                until(lambda:normal.shutdown.is_set(),10)
                normal_thread.join(10)
                assert not normal_thread.is_alive()
            finally:normal_owner.close()
            # Direct private-role invocation without inherited pipes is refused.
            command=([PYTHON,str(path)] if source else [str(path)])
            for role in ([TEST_ROLE] if source else [TEST_ROLE,ROLE]):
                p=subprocess.run(command+[role],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL,timeout=15,creationflags=0x08000000)
                assert p.returncode!=0
            # Valid pipe types but a noncooperating fake parent: partial frame
            # must time out without acquiring a data/Service lock.
            stalled=subprocess.Popen(command+[TEST_ROLE],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL,bufsize=0,close_fds=True,creationflags=0x08000000)
            try:
                stalled.stdin.write(b"\x00\x00");stalled.stdin.flush()
                assert stalled.wait(timeout=27)==43
            finally:
                if stalled.poll() is None:stalled.terminate();stalled.wait(timeout=5)
                stalled.stdin.close();stalled.stdout.close()
            stop_echo.set();watcher.join(2)
            assert not errors
            print("Windows private inherited handles, failed+successful UI handoff, "
                  "same Job-owned TCP fixture connection, shutdown and direct-role rejection: PASS")
        finally:
            stop_echo.set()
            if owner:owner.close()
            if data_lock:data_lock.__exit__(None,None,None)
            if conn:
                try:conn.close()
                except OSError:pass
            if job:close_handle(job) # KILL_ON_JOB_CLOSE exercises actual Windows Job
            if fixture.poll() is None:
                try:fixture.terminate()
                except OSError:pass
            fixture.wait(timeout=10)
            assert fixture.poll() is not None



def crash_job_smoke():
    """Killing an actual owner process closes its last Job handle, killing its own child."""
    import ctypes
    from ctypes import wintypes as w
    snippet=(
        "import subprocess,sys,time; from engine import win_job; "
        "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(120)'], "
        "creationflags=0x08000000); j=win_job(p); assert j; "
        "print(p.pid,flush=True); time.sleep(120)"
    )
    parent=subprocess.Popen([PYTHON,"-c",snippet],cwd=ROOT,stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL,text=True,bufsize=1,close_fds=True,
                            creationflags=0x08000000)
    child_handle=None
    try:
        values=[]
        def reader():
            line=parent.stdout.readline()
            if line:values.append(int(line))
        threading.Thread(target=reader,daemon=True).start()
        until(lambda:values or parent.poll() is not None,10)
        assert values and parent.poll() is None
        kernel=ctypes.WinDLL("kernel32",use_last_error=True)
        kernel.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD];kernel.OpenProcess.restype=w.HANDLE
        # PID came from the exact test owner pipe and is resolved to one
        # persistent handle before killing owner; never select another program.
        child_handle=kernel.OpenProcess(0x00100000|0x1000,False,values[0])
        assert child_handle
        child=process_identity(child_handle);own=process_identity(int(parent._handle))
        assert child["token"]==own["token"] and child["path"]==own["path"] and child["created"]>=own["created"]
        parent.terminate();parent.wait(timeout=10)
        kernel.WaitForSingleObject.argtypes=[w.HANDLE,w.DWORD];kernel.WaitForSingleObject.restype=w.DWORD
        assert kernel.WaitForSingleObject(child_handle,10000)==0
        print("Actual Windows owner crash closes its owned Job and terminates fixture: PASS")
    finally:
        if parent.poll() is None:
            parent.terminate();parent.wait(timeout=10)
        if child_handle:close_handle(child_handle)


def main():
    if os.name!="nt":raise SystemExit("Windows smoke must run on Windows")
    p=argparse.ArgumentParser()
    p.add_argument("--native",type=Path)
    args=p.parse_args()
    run(args.native)
    crash_job_smoke()


if __name__=="__main__":main()

"""Exercise native Windows identity and event handoff primitives, without UAC.

No elevated process, system settings, network interfaces or data profiles are
changed. The events belong only to this short-lived test process.
"""
from pathlib import Path
import os,re,secrets,sys,tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from elevation import admin,user_sid,root_digest,_event,_signal,_wait,_close,ElevationError

def main():
    if os.name!='nt':raise SystemExit('Windows smoke must run on Windows')
    assert type(admin()) is bool
    assert re.fullmatch(r'S-1-(?:[0-9]+-)*[0-9]+',user_sid())
    with tempfile.TemporaryDirectory() as root:
        assert re.fullmatch(r'[0-9a-f]{64}',root_digest(root))
    nonce=secrets.token_hex(24);handles=[]
    try:
        created=_event(nonce,'ready',True);handles.append(created)
        opened=_event(nonce,'ready',False);handles.append(opened)
        assert _wait([created],.02) is None
        _signal(opened)
        assert _wait([created],.2)==0
        try:_event(nonce,'ready',True);raise AssertionError('duplicate event creation accepted')
        except ElevationError:pass
    finally:
        for handle in reversed(handles):_close(handle)
    print('Actual Windows current-user identity and restart event primitives: PASS')
if __name__=='__main__':main()

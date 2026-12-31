"""Disposable Windows ACL fixture: genuine linked token if available, else restricted token.
Never touches a real SmartRoute folder, VPN, registry or user settings.
"""
import ctypes,os,pathlib,sys,tempfile
from ctypes import wintypes as W
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import update_acl as acl
from elevation import admin,user_sid

class SidAttr(ctypes.Structure):
    _fields_=[('sid',ctypes.c_void_p),('attrs',W.DWORD)]
class SA(ctypes.Structure):
    _fields_=[('length',W.DWORD),('descriptor',ctypes.c_void_p),('inherit',W.BOOL)]


def synthetic_filtered_token():
    # Isolated fallback when CI has an elevated token but no UAC-linked token.
    # Disable only the administrator group and privileges on a duplicate token;
    # never impersonate it. AccessCheck uses this token only for the fixture.
    current=W.HANDLE();restricted=W.HANDLE();duplicate=W.HANDLE();group=ctypes.c_void_p()
    try:
        process=acl.api('kernel32','GetCurrentProcess',W.HANDLE,[])()
        assert acl.api('advapi32','OpenProcessToken',W.BOOL,[W.HANDLE,W.DWORD,ctypes.POINTER(W.HANDLE)])(process,0xA,ctypes.byref(current))
        assert acl.api('advapi32','ConvertStringSidToSidW',W.BOOL,[W.LPCWSTR,ctypes.POINTER(ctypes.c_void_p)])('S-1-5-32-544',ctypes.byref(group))
        disabled=SidAttr(group.value,0)
        assert acl.api('advapi32','CreateRestrictedToken',W.BOOL,[W.HANDLE,W.DWORD,W.DWORD,ctypes.POINTER(SidAttr),W.DWORD,ctypes.c_void_p,W.DWORD,ctypes.c_void_p,ctypes.POINTER(W.HANDLE)])(current,1,1,ctypes.byref(disabled),0,None,0,None,ctypes.byref(restricted))
        assert acl.api('advapi32','DuplicateToken',W.BOOL,[W.HANDLE,ctypes.c_int,ctypes.POINTER(W.HANDLE)])(restricted,2,ctypes.byref(duplicate))
        return duplicate.value
    finally:acl.close(current.value);acl.close(restricted.value);acl.free(group)


def protected_folder(path):
    # Explicit fixture descriptor: owned and writable by Administrators/SYSTEM
    # only, with inherited permissions for its synthetic child files.
    sd=ctypes.c_void_p();size=W.DWORD()
    try:
        assert acl.api('advapi32','ConvertStringSecurityDescriptorToSecurityDescriptorW',W.BOOL,[W.LPCWSTR,W.DWORD,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(W.DWORD)])('O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)',1,ctypes.byref(sd),ctypes.byref(size))
        sa=SA(ctypes.sizeof(SA),sd.value,False)
        assert acl.api('kernel32','CreateDirectoryW',W.BOOL,[W.LPCWSTR,ctypes.POINTER(SA)])(str(path),ctypes.byref(sa))
    finally:acl.free(sd)

if os.name!='nt':raise SystemExit('Windows fixture only')
if not admin():print('SKIP: no elevated token');raise SystemExit(0)
sid=user_sid()
try:linked=acl.linked_token(sid);kind='real UAC-linked filtered token'
except acl.UpdateAccessError:linked=synthetic_filtered_token();kind='synthetic restricted token (not a real UAC account transition)'
try:
    with tempfile.TemporaryDirectory(prefix='sr-acl-fixture-') as d:
        folder=pathlib.Path(d)/'protected';protected_folder(folder);asset=folder/'asset.zip';asset.write_bytes(b'synthetic')
        for target,mask in ((folder,acl.RX),(asset,acl.R)):
            with acl.locked_path(target,write=True) as h:
                _,_,_,before=acl.security(h)
                try:
                    assert not acl.can_access(before,linked,mask), 'fixture must initially deny read'
                    old=[acl.can_access(before,linked,m) for m in (2,4,0x10000,0x40000,0x80000)]
                    protection=bool(acl.descriptor_control(before)&0x1000)
                finally:acl.free(before)
                if target==asset:
                    try:os.rename(asset,asset.with_suffix('.moved'))
                    except OSError:pass
                    else:raise AssertionError('verified file could be renamed while locked')
                    try:
                        with asset.open('r+b'):pass
                    except OSError:pass
                    else:raise AssertionError('verified file could be opened for writes while locked')
                    # Production verification reads through a separate Python
                    # handle, which must remain possible while the lock is held.
                    assert asset.read_bytes()==b'synthetic'
                    try:os.rename(folder,folder.with_name('moved-parent'))
                    except OSError:pass
                    else:raise AssertionError('verified ancestor could be renamed while locked')
                acl.grant(h,sid,linked,mask)
                _,_,_,after=acl.security(h)
                try:
                    assert acl.can_access(after,linked,mask)
                    assert not any(acl.can_access(after,linked,m) and not prior for m,prior in zip((2,4,0x10000,0x40000,0x80000),old))
                    assert bool(acl.descriptor_control(after)&0x1000)==protection
                finally:acl.free(after)
        assert asset.read_bytes()==b'synthetic'
    print('PASS: protected artifacts readable, no new write rights, DACL protection retained; '+kind)
finally:acl.close(linked)

"""Explicit, same-user native Windows UAC restart; no data or network mutation."""
from __future__ import annotations
import ctypes
from ctypes import wintypes as W
import hashlib
import os
from pathlib import Path
import re
import secrets
import sys
from portable import resolve_data_root,legacy_root,validate_data_root,validate_update_repair_root
from updater import is_reparse

class ElevationError(RuntimeError):
    def __init__(self,reason,message):super().__init__(message);self.reason=reason

def _fail(reason="failed"):
    return ElevationError(reason,{"cancelled":"Запрос UAC отменён. SmartRoute и ядра продолжают работать.",
        "identity":"Не подтверждён тот же пользователь Windows и папка SmartRoute. Перезапуск отменён.",
        "failed":"Не удалось выполнить безопасный перезапуск с правами администратора. Откройте SmartRoute.exe от имени администратора вручную."}[reason])

def _api(dll,name,restype,argtypes):
    fn=getattr(ctypes.WinDLL(dll,use_last_error=True),name);fn.restype=restype;fn.argtypes=argtypes;return fn

def _kernel(name,restype,args):return _api("kernel32",name,restype,args)
def _close(handle):
    if handle:_kernel("CloseHandle",W.BOOL,[W.HANDLE])(handle)

def admin():
    if os.name!="nt":return False
    try:return bool(_api("shell32","IsUserAnAdmin",W.BOOL,[])())
    except Exception:return False

def user_sid():
    """Current process's Windows TokenUser SID, not username or environment."""
    if os.name!="nt":raise _fail("identity")
    tok=W.HANDLE()
    try:
        process=_kernel("GetCurrentProcess",W.HANDLE,[])()
        if not _api("advapi32","OpenProcessToken",W.BOOL,[W.HANDLE,W.DWORD,ctypes.POINTER(W.HANDLE)])(process,0x0008,ctypes.byref(tok)):raise ValueError()
        info=_api("advapi32","GetTokenInformation",W.BOOL,[W.HANDLE,ctypes.c_int,ctypes.c_void_p,W.DWORD,ctypes.POINTER(W.DWORD)])
        size=W.DWORD();info(tok,1,None,0,ctypes.byref(size))
        if not 8<=size.value<=65536:raise ValueError()
        buf=ctypes.create_string_buffer(size.value)
        if not info(tok,1,buf,size,ctypes.byref(size)):raise ValueError()
        sid=ctypes.cast(buf,ctypes.POINTER(ctypes.c_void_p))[0]
        string=ctypes.c_void_p()
        convert=_api("advapi32","ConvertSidToStringSidW",W.BOOL,[ctypes.c_void_p,ctypes.POINTER(ctypes.c_void_p)])
        if not convert(sid,ctypes.byref(string)):raise ValueError()
        try:value=ctypes.wstring_at(string)
        finally:_kernel("LocalFree",ctypes.c_void_p,[ctypes.c_void_p])(string)
        if not re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+",value) or len(value)>184:raise ValueError()
        return value
    except Exception:raise _fail("identity") from None
    finally:
        if tok:_close(tok)

def root_digest(root):
    return hashlib.sha256(os.path.normcase(str(Path(root).resolve(strict=True))).encode("utf-8")).hexdigest()

def verified_executable(root,repair_only=False):
    if os.name!="nt" or not getattr(sys,"frozen",False):raise _fail("identity")
    try:
        path=Path(sys.executable)
        buffer=ctypes.create_unicode_buffer(32768)
        size=_kernel("GetModuleFileNameW",W.DWORD,[W.HMODULE,W.LPWSTR,W.DWORD])(None,buffer,len(buffer))
        if not 0<size<len(buffer) or path.name.casefold()!="smartroute.exe" or not path.is_file() or is_reparse(path) or path.resolve()!=Path(buffer.value).resolve():raise ValueError()
        expected=resolve_data_root(path,True,legacy_root())
        if expected.resolve()!=Path(root).resolve():raise ValueError()
        (validate_update_repair_root if repair_only else validate_data_root)(root)
        return path.resolve(strict=True)
    except Exception:raise _fail("identity") from None

def _event_name(nonce,kind):return "Local\\SmartRouteElevation-"+nonce+"-"+kind
def _event(nonce,kind,create):
    name=_event_name(nonce,kind)
    if create:
        fn=_kernel("CreateEventW",W.HANDLE,[ctypes.c_void_p,W.BOOL,W.BOOL,W.LPCWSTR])
        handle=fn(None,True,False,name)
        if not handle:raise _fail()
        if ctypes.get_last_error()==183:_close(handle);raise _fail()
    else:
        handle=_kernel("OpenEventW",W.HANDLE,[W.DWORD,W.BOOL,W.LPCWSTR])(0x00100002,False,name)
        if not handle:raise _fail()
    return handle

def _signal(handle):
    if not _kernel("SetEvent",W.BOOL,[W.HANDLE])(handle):raise _fail()

def _wait(handles,seconds):
    array=(W.HANDLE*len(handles))(*handles)
    value=_kernel("WaitForMultipleObjects",W.DWORD,[W.DWORD,ctypes.POINTER(W.HANDLE),W.BOOL,W.DWORD])(len(handles),array,False,int(seconds*1000))
    return int(value) if 0<=value<len(handles) else None

class _ShellExecuteInfo(ctypes.Structure):
    _fields_=[("cbSize",W.DWORD),("fMask",W.ULONG),("hwnd",W.HWND),("lpVerb",W.LPCWSTR),("lpFile",W.LPCWSTR),("lpParameters",W.LPCWSTR),("lpDirectory",W.LPCWSTR),("nShow",ctypes.c_int),("hInstApp",W.HINSTANCE),("lpIDList",ctypes.c_void_p),("lpClass",W.LPCWSTR),("hkeyClass",W.HKEY),("dwHotKey",W.DWORD),("hIcon",W.HANDLE),("hProcess",W.HANDLE)]

def _runas(path,params):
    info=_ShellExecuteInfo();info.cbSize=ctypes.sizeof(info);info.fMask=0x40|0x100;info.lpVerb="runas";info.lpFile=str(path);info.lpParameters=params;info.lpDirectory=str(path.parent);info.nShow=1
    run=_api("shell32","ShellExecuteExW",W.BOOL,[ctypes.POINTER(_ShellExecuteInfo)])
    # Microsoft recommends initializing COM on the calling thread before
    # ShellExecuteEx; this is a dedicated backend worker, not WebView's UI.
    init=_api("ole32","CoInitializeEx",ctypes.c_long,[ctypes.c_void_p,W.DWORD])
    hr=init(None,0x2|0x4)
    if hr not in (0,1):raise _fail()
    try:
        if not run(ctypes.byref(info)):
            raise _fail("cancelled" if ctypes.get_last_error()==1223 else "failed")
        if not info.hProcess:raise _fail()
        return info.hProcess
    finally:_api("ole32","CoUninitialize",None,[])()

class ParentHandoff:
    def __init__(self,root):
        self.handles={};self.process=None
        try:
            path=verified_executable(root)
            if admin():raise _fail("identity")
            sid=user_sid();digest=root_digest(root);nonce=secrets.token_hex(24)
            for key in ("ready","go","cancel"):self.handles[key]=_event(nonce,key,True)
            # All arguments derived internally, restricted ASCII, never from API.
            self.process=_runas(path,f"--elevated-restart {nonce} {sid} {digest}")
            if _wait([self.handles["ready"],self.process],20)!=0:raise _fail("identity")
        except Exception:
            self.finish(False)
            raise
    def finish(self,success):
        # Signal only after parent has completed verified stop AND released lock.
        try:
            handle=self.handles.get("go" if success else "cancel")
            if handle:_signal(handle)
        finally:
            for handle in self.handles.values():_close(handle)
            self.handles.clear()
            if self.process:_close(self.process);self.process=None

def await_parent(root,args):
    """Elevated child: identity checks before data/HTTP/core startup."""
    if len(args)!=3:raise _fail("identity")
    nonce,sid,digest=args
    if not re.fullmatch("[0-9a-f]{48}",nonce) or not re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+",sid) or len(sid)>184 or not re.fullmatch("[0-9a-f]{64}",digest):
        raise _fail("identity")
    verified_executable(root)
    if not admin() or user_sid()!=sid or root_digest(root)!=digest:raise _fail("identity")
    handles={}
    try:
        for key in ("ready","go","cancel"):handles[key]=_event(nonce,key,False)
        _signal(handles["ready"])
        if _wait([handles["go"],handles["cancel"]],150)!=0:raise _fail("cancelled")
    finally:
        for handle in handles.values():_close(handle)


def request_update_acl_repair(root):
    """Explicit UAC repair child, not a network/elevation restart."""
    if admin():raise _fail("identity")
    path=verified_executable(root,repair_only=True);sid=user_sid();digest=root_digest(root)
    child=_runas(path,f"--repair-update-access {sid} {digest}")
    try:
        if _wait([child],180)!=0:raise _fail("failed")
        code=W.DWORD()
        if not _kernel("GetExitCodeProcess",W.BOOL,[W.HANDLE,ctypes.POINTER(W.DWORD)])(child,ctypes.byref(code)) or code.value!=0:raise _fail("identity")
    finally:_close(child)

def verify_update_acl_repair_child(root,args):
    if len(args)!=2:raise _fail("identity")
    sid,digest=args
    if not re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+",sid) or len(sid)>184 or not re.fullmatch(r"[0-9a-f]{64}",digest):raise _fail("identity")
    verified_executable(root,repair_only=True)
    if not admin() or user_sid()!=sid or root_digest(root)!=digest:raise _fail("identity")

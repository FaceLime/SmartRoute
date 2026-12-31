"""Same-user, read/execute-only Windows ACL fix for verified updater artifacts.
CPython protected mkdir(0o700) under UAC can be owned by Administrators;
rename preserves this ACL: https://github.com/python/cpython/issues/157876
"""
from __future__ import annotations
import contextlib,ctypes,os,re
from ctypes import wintypes as W
from pathlib import Path
class UpdateAccessError(RuntimeError):pass
ERROR="Не удалось подтвердить доступ исходного пользователя к проверенным файлам обновления. Данные не удалены."
R=0x00120089
RX=0x001200A9  # FILE_GENERIC_READ|FILE_GENERIC_EXECUTE; no write, delete, WRITE_DAC
INVALID=ctypes.c_void_p(-1).value
VERSION=re.compile(r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)-[0-9a-f]{12}-[0-9a-f]{8}")
ASSET=re.compile(r"asset-[0-9a-f]{64}\.zip")
class Info(ctypes.Structure):
    _fields_=[("attributes",W.DWORD),("created",W.FILETIME),("accessed",W.FILETIME),("modified",W.FILETIME),("volume",W.DWORD),("size_high",W.DWORD),("size_low",W.DWORD),("links",W.DWORD),("index_high",W.DWORD),("index_low",W.DWORD)]
class Trustee(ctypes.Structure):
    _fields_=[("multiple",ctypes.c_void_p),("operation",ctypes.c_int),("form",ctypes.c_int),("kind",ctypes.c_int),("name",ctypes.c_void_p)]
class Entry(ctypes.Structure):
    _fields_=[("permissions",W.DWORD),("mode",ctypes.c_int),("inheritance",W.DWORD),("trustee",Trustee)]
class Mapping(ctypes.Structure):
    _fields_=[("read",W.DWORD),("write",W.DWORD),("execute",W.DWORD),("all",W.DWORD)]
def api(dll,name,restype,args):
    f=getattr(ctypes.WinDLL(dll,use_last_error=True),name);f.restype=restype;f.argtypes=args;return f
def close(h):
    if h is not None and h!=INVALID:api("kernel32","CloseHandle",W.BOOL,[W.HANDLE])(h)
def free(p):
    if p:api("kernel32","LocalFree",ctypes.c_void_p,[ctypes.c_void_p])(p)
def open_checked(path,write=False,directory=None):
    # Metadata-only handles (READ_CONTROL/READ_ATTRIBUTES/WRITE_DAC)
    # do not participate in Windows read/write/delete share enforcement.
    # Request FILE_READ_DATA (or FILE_LIST_DIRECTORY for ancestors) so
    # FILE_SHARE_READ genuinely prevents concurrent byte writes and renames.
    access=0x20000|0x80|0x1|(0x40000 if write else 0)
    # OPEN_REPARSE_POINT + BACKUP_SEMANTICS; hold ancestors without share
    # write/delete so the verified path identity cannot be substituted.
    h=api("kernel32","CreateFileW",W.HANDLE,[W.LPCWSTR,W.DWORD,W.DWORD,ctypes.c_void_p,W.DWORD,W.DWORD,W.HANDLE])(str(path),access,1,None,3,0x02200000,None)
    if h is None or h==INVALID:raise UpdateAccessError(ERROR)
    try:
        info=Info()
        if not api("kernel32","GetFileInformationByHandle",W.BOOL,[W.HANDLE,ctypes.POINTER(Info)])(h,ctypes.byref(info)):raise UpdateAccessError(ERROR)
        isdir=bool(info.attributes&0x10)
        if info.attributes&0x400 or (directory is not None and directory!=isdir) or (not isdir and info.links!=1):raise UpdateAccessError("Обновление содержит ссылку или неожиданный тип файла. Этот путь отклонён, данные не удалены.")
        return h
    except BaseException:close(h);raise
@contextlib.contextmanager
def locked_path(path,write=False,directory=None,verify=None):
    path=Path(os.path.abspath(path));handles=[]
    try:
        for p in reversed(path.parents):
            h=open_checked(p,directory=True);handles.append(h)
            if verify and p in (verify[0],verify[0].parent) and owner_of(h)!=verify[1]:raise UpdateAccessError(ERROR)
        handles.append(open_checked(path,write,directory));yield handles[-1]
    finally:
        for h in reversed(handles):close(h)
class VerifiedHandles:
    """Keep the exact objects and their ancestors pinned across verification/grants."""
    def __init__(self,data,sid):
        self.data=Path(os.path.abspath(data));self.sid=sid;self.stack=contextlib.ExitStack();self.handles={}
    def __enter__(self):return self
    def __exit__(self,*args):return self.stack.__exit__(*args)
    def hold(self,path,directory=False,grantable=True):
        path=Path(os.path.abspath(path));key=(path,grantable)
        if key not in self.handles:
            h=self.stack.enter_context(locked_path(path,write=grantable,directory=directory,verify=(self.data,self.sid)))
            self.handles[key]=h
        return self.handles[key]
    def grant(self,paths,staging=False):
        paths=list(paths)
        if not paths or any(not scoped(self.data,p,staging) or (Path(os.path.abspath(p)),True) not in self.handles for p in paths):raise UpdateAccessError(ERROR)
        linked=linked_token(self.sid)
        try:
            # Children first; the formerly protected root remains inaccessible
            # until its verified descendants have received their explicit ACEs.
            return sum(int(grant(self.handles[(Path(os.path.abspath(p)),True)],self.sid,linked,R if Path(p).parent.name=="updates" or staging and Path(p).name=="asset.zip" else RX)) for p in sorted(paths,key=lambda p:len(Path(p).parts),reverse=True))
        finally:close(linked)

def security(h):
    owner=ctypes.c_void_p();group=ctypes.c_void_p();dacl=ctypes.c_void_p();sd=ctypes.c_void_p()
    result=api("advapi32","GetSecurityInfo",W.DWORD,[W.HANDLE,ctypes.c_int,W.DWORD,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_void_p),ctypes.c_void_p,ctypes.POINTER(ctypes.c_void_p)])(h,1,7,ctypes.byref(owner),ctypes.byref(group),ctypes.byref(dacl),None,ctypes.byref(sd))
    if result or not owner or not group or not dacl or not sd:free(sd);raise UpdateAccessError(ERROR)
    return owner,group,dacl,sd
def sid_string(sid):
    value=ctypes.c_void_p()
    if not api("advapi32","ConvertSidToStringSidW",W.BOOL,[ctypes.c_void_p,ctypes.POINTER(ctypes.c_void_p)])(sid,ctypes.byref(value)):raise UpdateAccessError(ERROR)
    try:return ctypes.wstring_at(value)
    finally:free(value)
def owner_of(h):
    owner,_,_,sd=security(h)
    try:return sid_string(owner)
    finally:free(sd)
def elevated_update_user(data):
    if os.name!="nt":return None
    from elevation import admin,user_sid
    if not admin():return None
    sid=user_sid()
    if not re.fullmatch(r"(?:S-1-5-21-(?:[0-9]+-){2,}[0-9]+|S-1-12-1-(?:[0-9]+-){3}[0-9]+)",sid):raise UpdateAccessError(ERROR)
    data=Path(data)
    if data.name.casefold()!="data":raise UpdateAccessError(ERROR)
    for p in (data.parent,data):
        with locked_path(p,directory=True) as h:
            if owner_of(h)!=sid:raise UpdateAccessError(ERROR)
    return sid
def linked_token(expected_sid=None):
    tok=W.HANDLE();linked=W.HANDLE();duplicate=W.HANDLE();size=W.DWORD()
    try:
        process=api("kernel32","GetCurrentProcess",W.HANDLE,[])()
        if not api("advapi32","OpenProcessToken",W.BOOL,[W.HANDLE,W.DWORD,ctypes.POINTER(W.HANDLE)])(process,8,ctypes.byref(tok)):raise UpdateAccessError(ERROR)
        if not api("advapi32","GetTokenInformation",W.BOOL,[W.HANDLE,ctypes.c_int,ctypes.c_void_p,W.DWORD,ctypes.POINTER(W.DWORD)])(tok,19,ctypes.byref(linked),ctypes.sizeof(linked),ctypes.byref(size)):raise UpdateAccessError(ERROR)
        if expected_sid is not None:
            info=api("advapi32","GetTokenInformation",W.BOOL,[W.HANDLE,ctypes.c_int,ctypes.c_void_p,W.DWORD,ctypes.POINTER(W.DWORD)])
            info(linked,1,None,0,ctypes.byref(size))
            if not 8<=size.value<=65536:raise UpdateAccessError(ERROR)
            buf=ctypes.create_string_buffer(size.value)
            if not info(linked,1,buf,size,ctypes.byref(size)) or sid_string(ctypes.cast(buf,ctypes.POINTER(ctypes.c_void_p))[0])!=expected_sid:raise UpdateAccessError(ERROR)
        if not api("advapi32","DuplicateToken",W.BOOL,[W.HANDLE,ctypes.c_int,ctypes.POINTER(W.HANDLE)])(linked,2,ctypes.byref(duplicate)):raise UpdateAccessError(ERROR)
        return duplicate.value
    finally:close(tok.value);close(linked.value)
def can_access(sd,token,mask=RX):
    mapping=Mapping(0x00120089,0x00120116,0x001200A0,0x001F01FF)
    privileges=ctypes.create_string_buffer(1024);size=W.DWORD(len(privileges));granted=W.DWORD();allowed=W.BOOL()
    okay=api("advapi32","AccessCheck",W.BOOL,[ctypes.c_void_p,W.HANDLE,W.DWORD,ctypes.POINTER(Mapping),ctypes.c_void_p,ctypes.POINTER(W.DWORD),ctypes.POINTER(W.DWORD),ctypes.POINTER(W.BOOL)])(sd,token,mask,ctypes.byref(mapping),privileges,ctypes.byref(size),ctypes.byref(granted),ctypes.byref(allowed))
    return bool(okay and allowed.value and granted.value&mask==mask)
def descriptor_control(sd):
    value=W.WORD();revision=W.DWORD()
    if not api("advapi32","GetSecurityDescriptorControl",W.BOOL,[ctypes.c_void_p,ctypes.POINTER(W.WORD),ctypes.POINTER(W.DWORD)])(sd,ctypes.byref(value),ctypes.byref(revision)):raise UpdateAccessError(ERROR)
    return value.value

def grant(h,sid,linked,mask=RX):
    owner,group,dacl,sd=security(h);target=ctypes.c_void_p();new=ctypes.c_void_p()
    try:
        if sid_string(owner) not in (sid,"S-1-5-32-544"):raise UpdateAccessError(ERROR)
        if can_access(sd,linked,mask):return False
        forbidden=(0x2,0x4,0x10000,0x40000,0x80000)
        before=[can_access(sd,linked,m) for m in forbidden]
        if not api("advapi32","ConvertStringSidToSidW",W.BOOL,[W.LPCWSTR,ctypes.POINTER(ctypes.c_void_p)])(sid,ctypes.byref(target)):raise UpdateAccessError(ERROR)
        entry=Entry(mask,1,0,Trustee(None,0,0,1,target.value)) # GRANT_ACCESS / NO_INHERITANCE / SID USER
        if api("advapi32","SetEntriesInAclW",W.DWORD,[W.DWORD,ctypes.POINTER(Entry),ctypes.c_void_p,ctypes.POINTER(ctypes.c_void_p)])(1,ctypes.byref(entry),dacl,ctypes.byref(new)):raise UpdateAccessError(ERROR)
        test=ctypes.create_string_buffer(64)
        if not api("advapi32","InitializeSecurityDescriptor",W.BOOL,[ctypes.c_void_p,W.DWORD])(test,1):raise UpdateAccessError(ERROR)
        if not api("advapi32","SetSecurityDescriptorOwner",W.BOOL,[ctypes.c_void_p,ctypes.c_void_p,W.BOOL])(test,owner,False) or not api("advapi32","SetSecurityDescriptorGroup",W.BOOL,[ctypes.c_void_p,ctypes.c_void_p,W.BOOL])(test,group,False) or not api("advapi32","SetSecurityDescriptorDacl",W.BOOL,[ctypes.c_void_p,W.BOOL,ctypes.c_void_p,W.BOOL])(test,True,new,False):raise UpdateAccessError(ERROR)
        if not can_access(test,linked,mask) or any(can_access(test,linked,m) and not old for m,old in zip(forbidden,before)):raise UpdateAccessError(ERROR) # never override an explicit deny or add write rights
        protected=bool(descriptor_control(sd)&0x1000)
        if api("advapi32","SetSecurityInfo",W.DWORD,[W.HANDLE,ctypes.c_int,W.DWORD,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p])(h,1,4|(0x80000000 if protected else 0),None,None,new,None):raise UpdateAccessError(ERROR)
        _,_,_,after=security(h)
        try:
            if bool(descriptor_control(after)&0x1000)!=protected or not can_access(after,linked,mask) or any(can_access(after,linked,m) and not old for m,old in zip(forbidden,before)):raise UpdateAccessError(ERROR)
        finally:free(after)
        return True
    finally:free(new);free(target);free(sd)
def scoped(data,path,staging=False):
    try:parts=Path(os.path.abspath(path)).relative_to(Path(os.path.abspath(data))).parts
    except ValueError:return False
    if staging:
        return bool(len(parts)==3 and parts[0]=="updates" and re.fullmatch(r"download-[a-z0-9_]{8}",parts[1]) and parts[2]=="asset.zip" or len(parts)>=4 and parts[0]=="versions" and re.fullmatch(r"\.(?:install|live)-[a-z0-9_]{8}",parts[1]) and parts[2:4]==("unpacked","SmartRoute") and all(p not in (".","..") for p in parts))
    return bool(len(parts)==2 and parts[0]=="updates" and ASSET.fullmatch(parts[1]) or len(parts)>=2 and parts[0]=="versions" and VERSION.fullmatch(parts[1]) and all(p not in (".","..") for p in parts))
def grant_update_read(data,paths,staging=False):
    if os.name!="nt":return 0
    sid=elevated_update_user(data)
    if sid is None:return 0
    paths=list(paths)
    if not paths or any(not scoped(data,p,staging) for p in paths):raise UpdateAccessError(ERROR)
    linked=linked_token(sid)
    try:
        changed=0
        for path in paths:
            with locked_path(path,write=True,verify=(Path(os.path.abspath(data)),sid)) as h:changed+=int(grant(h,sid,linked,R if Path(path).parent.name=="updates" or staging and Path(path).name=="asset.zip" else RX))
        return changed
    finally:close(linked)


def protected_update_artifacts(data):
    """Read-only evidence for the elevated startup repair prompt.

    This is not authorization for a grant. The repair independently verifies
    the complete official archive/tree and holds the exact grant handles.
    """
    sid=elevated_update_user(data)
    if sid is None:return False
    data=Path(data);linked=linked_token(sid)
    try:
        for folder,pattern,mask in ((data/"updates",ASSET,R),(data/"versions",VERSION,RX)):
            if not folder.exists():continue
            with locked_path(folder,directory=True,verify=(data,sid)):
                for path in folder.iterdir():
                    if not pattern.fullmatch(path.name):continue
                    with locked_path(path,directory=mask==RX,verify=(data,sid)) as h:
                        _,_,_,sd=security(h)
                        try:
                            if not can_access(sd,linked,mask):return True
                        finally:free(sd)
        return False
    finally:close(linked)

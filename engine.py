"""Owned Mihomo process: isolated by default; optional explicit Windows TUN."""
import base64, contextlib, ctypes, hashlib, http.client, io, json, os, platform, queue, re, secrets, socket, ssl, subprocess, tempfile, threading, time, urllib.error, urllib.parse, urllib.request, zipfile
from pathlib import Path
from html.parser import HTMLParser
from routing import UserError,TUN_DNS,encrypted_node,HTTP_RESTRICTED_CODES,probe_evidence
from xray_convert import XRAY_VERSION,XRAY_ASSETS,validate_xray_node
from hybrid_tun import bound_bridge,guard_rules

# Cloudflare documents error 1009 as an explicit country/region denial.
# Only an authenticated HTTPS origin 403 and a precise visible marker qualify.
# No body/headers are retained or logged, and redirects are never followed.
# https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-1xxx-errors/error-1009/
_REGION_BODY_LIMIT=16*1024
class _RegionText(HTMLParser):
    def __init__(self):super().__init__(convert_charrefs=True);self.hidden=0;self.parts=[];self.marker=False
    def handle_starttag(self,tag,attrs):
        if tag in ("script","style","template","noscript"):self.hidden+=1
        if not self.hidden:
            for k,v in attrs:
                if k in ("id","class") and v and set(v.split()) & {"cf-error-code","cf-error-details","cf-error-type"}:self.marker=True
    def handle_endtag(self,tag):
        if tag in ("script","style","template","noscript") and self.hidden:self.hidden-=1
    def handle_data(self,data):
        if not self.hidden:self.parts.append(data)
def _cloudflare_region_denial(resp,target,timeout):
    if target.scheme!="https" or resp.status!=403:return False
    try:
        if (resp.getheader("Server","").strip().casefold()!="cloudflare" or resp.getheader("Content-Type","").split(";",1)[0].strip().casefold()!="text/html" or resp.getheader("Content-Encoding","identity").strip().casefold() not in ("","identity")):return False
        size=resp.getheader("Content-Length")
        if size is not None and (not size.isdigit() or int(size)>_REGION_BODY_LIMIT):return False
        deadline=time.monotonic()+min(2,max(.1,timeout));body=bytearray()
        while len(body)<=_REGION_BODY_LIMIT:
            if time.monotonic()>deadline:return False
            chunk=resp.read1(min(4096,_REGION_BODY_LIMIT+1-len(body)))
            if not chunk:break
            body.extend(chunk)
        if len(body)>_REGION_BODY_LIMIT or size is not None and len(body)!=int(size) or time.monotonic()>deadline:return False
        parser=_RegionText();parser.feed(body.decode("utf-8","strict"));parser.close()
        visible=" ".join(" ".join(parser.parts).casefold().split())
        if not parser.marker or not re.search(r"\berror\s+1009\b",visible):return False
        return bool(re.search(r"\baccess denied\s*[:–—-]?\s*country or region banned\b",visible) or re.search(r"\bhas banned the country or region your ip address is in\b.{0,220}\bfrom accessing this website\b",visible))
    except (OSError,ValueError,TypeError,AttributeError,http.client.HTTPException):return False

VERSION="v1.19.36"
ASSETS={
"AMD64":("mihomo-windows-amd64-v1-v1.19.36.zip","a8d1ed596cf647bcc6075a4b277c75b5a11335e4c8d894efc3d663c412f99da1"),
"ARM64":("mihomo-windows-arm64-v1.19.36.zip","814bfafc43d5d5ddc51b7cf9d8c97f8a083a84b8ba9aab1a002d6ca4a69a96ed"),
"x86":("mihomo-windows-386-v1.19.36.zip","af2953bb43ee0eb8d64d0937c5d8caccf23718c80896e2d7e582c75348d7f9c5")}
def atom(path,data):
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=p.parent,prefix=".tmp-")
    try:
        with os.fdopen(fd,"wb") as f:f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def dpapi(data,decrypt=False):
    if os.name!="nt":raise UserError("DPAPI доступен только на Windows")
    class Blob(ctypes.Structure):
        _fields_=[("cbData",ctypes.c_ulong),("pbData",ctypes.POINTER(ctypes.c_ubyte))]
    buf=(ctypes.c_ubyte*len(data)).from_buffer_copy(data); src=Blob(len(data),buf); out=Blob()
    fn=ctypes.windll.crypt32.CryptUnprotectData if decrypt else ctypes.windll.crypt32.CryptProtectData
    fn.restype=ctypes.c_int
    if not fn(ctypes.byref(src),None,None,None,None,1,ctypes.byref(out)):raise UserError("Не удалось открыть хранилище DPAPI текущего пользователя")
    try:return ctypes.string_at(out.pbData,out.cbData)
    finally:
        free=ctypes.windll.kernel32.LocalFree;free.argtypes=[ctypes.c_void_p];free.restype=ctypes.c_void_p
        free(ctypes.cast(out.pbData,ctypes.c_void_p))
class Vault:
    def __init__(self, path, dev=False):self.path=Path(path);self.dev=dev
    def save(self,data):
        raw=json.dumps(data,ensure_ascii=False,allow_nan=False).encode("utf-8")
        atom(self.path,raw if self.dev else dpapi(raw))
    def load(self):
        raw=self.path.read_bytes()
        return json.loads(raw if self.dev else dpapi(raw,True))
def get_asset():
    arch=os.environ.get("PROCESSOR_ARCHITEW6432",platform.machine())
    key={"amd64":"AMD64","x86_64":"AMD64","arm64":"ARM64","aarch64":"ARM64","x86":"x86","i386":"x86"}.get(arch.lower())
    if not key:raise UserError("Архитектура Windows не поддержана")
    return ASSETS[key]
def download_core(root,cancel=None,write_lock=None):
    if os.name!="nt":raise UserError("Скачивание Windows-ядра доступно на Windows")
    name,digest=get_asset();path=root/name
    url=f"https://github.com/MetaCubeX/mihomo/releases/download/{VERSION}/{name}"
    try:
        with urllib.request.urlopen(url,timeout=60) as resp:
            blob=resp.read(60_000_001)
        if len(blob)>60_000_000 or hashlib.sha256(blob).hexdigest()!=digest:raise UserError("SHA-256 архива не совпадает. Ядро не установлено.")
        with (write_lock if write_lock is not None else contextlib.nullcontext()):
            if cancel is not None and cancel.is_set():raise UserError("Приложение завершает работу")
            atom(path,blob)
            return prepare_exe(root)
    except UserError:raise
    except Exception:raise UserError("Не удалось загрузить официальный архив. Проверьте доступ GitHub через действующий VPN-клиент.")
def prepare_exe(root):
    name,digest=get_asset();path=root/name
    if not path.is_file():raise UserError("Сначала скачайте проверенное ядро в разделе Настройки → Ядра и запуск")
    blob=path.read_bytes()
    if hashlib.sha256(blob).hexdigest()!=digest:raise UserError("Архив ядра не прошёл SHA-256")
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        entries=[i for i in archive.infolist() if i.filename.lower().endswith(".exe") and "mihomo" in i.filename.lower() and i.file_size<150_000_000]
        if len(entries)!=1:raise UserError("Неожиданный состав официального архива")
        data=archive.read(entries[0])
    exe=root/"mihomo.exe"
    if not exe.exists() or hashlib.sha256(exe.read_bytes()).digest()!=hashlib.sha256(data).digest():atom(exe,data)
    return exe
def core_env():
    # Upstream supports CLASH_OVERRIDE_*, CLASH_CONFIG_STRING and post-up/down
    # script environment variables. Never inherit those into an owned core,
    # particularly an administrator process.
    return {k:v for k,v in os.environ.items() if not k.upper().startswith(("CLASH_","MIHOMO_","XRAY_","XRAY.","V2RAY_","V2RAY.","SKIP_SYSTEM_IPV6_CHECK","SSLKEYLOGFILE","HYSTERIA_"))}
def free_port(preferred):
    for port in range(preferred,preferred+100):
        if port==8766:continue
        with socket.socket() as s:
            try:s.bind(("127.0.0.1",port));return port
            except OSError:pass
    raise UserError("Нет свободного локального порта")
def win_job(proc):
    """Kill-on-close job: only our spawned process, never any other VPN client."""
    if os.name!="nt":return None
    from ctypes import wintypes as w
    class Basic(ctypes.Structure):
        _fields_=[("PerProcessUserTimeLimit",ctypes.c_longlong),("PerJobUserTimeLimit",ctypes.c_longlong),("LimitFlags",w.DWORD),("MinimumWorkingSetSize",ctypes.c_size_t),("MaximumWorkingSetSize",ctypes.c_size_t),("ActiveProcessLimit",w.DWORD),("Affinity",ctypes.c_size_t),("PriorityClass",w.DWORD),("SchedulingClass",w.DWORD)]
    class IO(ctypes.Structure):
        _fields_=[(x,ctypes.c_ulonglong) for x in ("ReadOperationCount","WriteOperationCount","OtherOperationCount","ReadTransferCount","WriteTransferCount","OtherTransferCount")]
    class Ext(ctypes.Structure):
        _fields_=[("BasicLimitInformation",Basic),("IoInfo",IO),("ProcessMemoryLimit",ctypes.c_size_t),("JobMemoryLimit",ctypes.c_size_t),("PeakProcessMemoryUsed",ctypes.c_size_t),("PeakJobMemoryUsed",ctypes.c_size_t)]
    k=ctypes.windll.kernel32
    k.CreateJobObjectW.restype=w.HANDLE;k.CreateJobObjectW.argtypes=[ctypes.c_void_p,w.LPCWSTR]
    k.SetInformationJobObject.argtypes=[w.HANDLE,ctypes.c_int,ctypes.c_void_p,w.DWORD]
    k.AssignProcessToJobObject.argtypes=[w.HANDLE,w.HANDLE];k.CloseHandle.argtypes=[w.HANDLE]
    job=k.CreateJobObjectW(None,None)
    if not job:return None
    ext=Ext();ext.BasicLimitInformation.LimitFlags=0x2000
    if not k.SetInformationJobObject(job,9,ctypes.byref(ext),ctypes.sizeof(ext)) or not k.AssignProcessToJobObject(job,w.HANDLE(int(proc._handle))):
        k.CloseHandle(job);return None
    return job
def _xray_asset():
    arch=os.environ.get("PROCESSOR_ARCHITEW6432",platform.machine()).lower()
    key={"amd64":"AMD64","x86_64":"AMD64","arm64":"ARM64","aarch64":"ARM64","x86":"x86","i386":"x86"}.get(arch)
    if not key:raise UserError("Архитектура Xray Windows не поддержана")
    return XRAY_ASSETS[key]

def prepare_xray_exe(root):
    root=Path(root);name,digest=_xray_asset();archive=root/name
    if not archive.is_file():raise UserError("Скачайте проверенное ядро Xray перед применением этих узлов.")
    if archive.stat().st_size>60_000_000:raise UserError("Архив Xray слишком большой.")
    blob=archive.read_bytes()
    if hashlib.sha256(blob).hexdigest()!=digest:raise UserError("Архив Xray не прошёл SHA-256.")
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        entries=[i for i in z.infolist() if i.filename=="xray.exe" and 0<i.file_size<150_000_000]
        if len(entries)!=1:raise UserError("Неожиданный состав официального архива Xray.")
        data=z.read(entries[0])
    exe=root/"xray.exe"
    if not exe.exists() or hashlib.sha256(exe.read_bytes()).digest()!=hashlib.sha256(data).digest():atom(exe,data)
    return exe

def download_xray(root,cancel=None,write_lock=None):
    if os.name!="nt":raise UserError("Скачивание Xray Windows доступно только на Windows.")
    root=Path(root);name,digest=_xray_asset()
    url=f"https://github.com/XTLS/Xray-core/releases/download/{XRAY_VERSION}/{name}"
    try:
        with urllib.request.urlopen(url,timeout=60) as response:blob=response.read(60_000_001)
        if len(blob)>60_000_000 or hashlib.sha256(blob).hexdigest()!=digest:raise UserError("SHA-256 архива Xray не совпадает. Ядро не установлено.")
        with (write_lock if write_lock is not None else contextlib.nullcontext()):
            if cancel is not None and cancel.is_set():raise UserError("Приложение завершает работу")
            atom(root/name,blob)
            return prepare_xray_exe(root)
    except UserError:raise
    except Exception:raise UserError("Не удалось загрузить официальный архив Xray.") from None

def validate_bridge_config(config):
    """Defense in depth: no arbitrary process configuration accepted."""
    try:
        if set(config)!={"log","inbounds","outbounds","routing"} or config["log"]!={"loglevel":"none"}:raise ValueError()
        inbounds=config["inbounds"];outbounds=config["outbounds"]
        if not isinstance(inbounds,list) or not 1<=len(inbounds)<=500 or len(outbounds)!=len(inbounds)+1 or outbounds[0]!={"tag":"reject","protocol":"blackhole","settings":{}}:raise ValueError()
        ports=set();ids=set();rules=[]
        for inbound,outbound in zip(inbounds,outbounds[1:]):
            ident=outbound["tag"];port=inbound["port"]
            if not isinstance(ident,str) or not re.fullmatch(r"N-[0-9a-f]{20}",ident) or ident in ids or type(port) is not int or not 1024<=port<=65535 or port in ports:raise ValueError()
            account=inbound["settings"]["accounts"][0]
            password=account["pass"]
            if not isinstance(password,str) or not re.fullmatch(r"[A-Za-z0-9_-]{20,128}",password):raise ValueError()
            tag="in-"+ident
            expected={"tag":tag,"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"smartroute","pass":password}],"udp":True}}
            if inbound!=expected:raise ValueError()
            proto={"vless":"vless","hysteria":"hysteria2"}.get(outbound.get("protocol"))
            validate_xray_node({"backend":"xray","protocol":proto,"id":ident,"outbound":outbound})
            rules.append({"type":"field","inboundTag":[tag],"outboundTag":ident});ports.add(port);ids.add(ident)
        if config["routing"]!={"domainStrategy":"AsIs","rules":rules}:raise ValueError()
    except Exception:raise UserError("Небезопасная конфигурация локального моста Xray.") from None

class _XrayRuntimeCapture:
    """Drain exact owned Xray stderr; retain only fixed evidence, not log text.

    Keep at most one 4 KiB read plus a bounded partial-line prefix. Even a
    huge untrusted panic trace or an overlong line cannot fill the child's
    pipe or be stored/logged here. We only recognize Go runtime line prefixes;
    no arbitrary match text, remote address, UUID, or config is retained.
    """
    _PREFIX_LIMIT=256
    _READ_SIZE=4096
    _MARKERS=(
        ("go_out_of_memory",(b"fatal error: out of memory",b"runtime: out of memory",
                             b"fatal error: runtime: out of memory")),
        ("go_socks_domain_address_panic",(b"panic: calling ip() on a domainaddress",)),
        ("go_runtime_panic",(b"panic:",)),
        ("go_runtime_fatal",(b"fatal error:",)),
    )
    _STATUS={
        0xC0000005:"windows_access_violation",
        0xC00000FD:"windows_stack_overflow",
        0xC000001D:"windows_illegal_instruction",
        0xC0000017:"windows_no_memory",
        0xC000009A:"windows_insufficient_resources",
        0xC0000409:"windows_fail_fast",
        0xC000013A:"windows_control_exit",
        0xC0000374:"windows_heap_corruption",
    }
    _SIGNALS={-6:"signal_abort",-9:"signal_kill",-11:"signal_segmentation_fault",-15:"signal_terminate",-2:"signal_interrupt",-4:"signal_illegal_instruction"}

    def __init__(self,owned):
        self.owned=owned
        self.lock=threading.Lock()
        self.done=threading.Event()
        self.present=False
        self.complete=False
        self._markers=set()
        self.thread=threading.Thread(target=self._read,name="SmartRoute owned Xray stderr",daemon=True)
        self.thread.start()

    def _inspect(self,line):
        prefix=line.lower().lstrip(b" \t\r")
        found=[category for category,patterns in self._MARKERS if any(prefix.startswith(p) for p in patterns)]
        if found:
            with self.lock:self._markers.update(found)

    def _read(self):
        stream=getattr(self.owned,"stderr",None)
        prefix=bytearray()
        overflow=False
        try:
            if stream is None:return
            while True:
                chunk=getattr(stream,"read1",stream.read)(self._READ_SIZE)
                if not chunk:
                    if prefix:self._inspect(bytes(prefix))
                    with self.lock:self.complete=True
                    return
                with self.lock:self.present=True
                # Only a bounded start of each line is ever kept; discard the
                # rest even if the line has no newline for megabytes.
                pieces=chunk.split(b"\n")
                for i,piece in enumerate(pieces):
                    if not overflow:
                        remaining=self._PREFIX_LIMIT-len(prefix)
                        if len(piece)>remaining:
                            prefix.extend(piece[:remaining])
                            self._inspect(bytes(prefix))
                            prefix.clear()
                            overflow=True
                        else:prefix.extend(piece)
                    if i<len(pieces)-1:
                        if prefix:self._inspect(bytes(prefix))
                        prefix.clear()
                        overflow=False
        except Exception:
            # Pipe teardown/read failure is evidence missing, never a raw log.
            pass
        finally:
            prefix.clear()
            if stream is not None:
                with contextlib.suppress(Exception):stream.close()
            self.done.set()

    @classmethod
    def category(cls,code,markers,platform_name=None):
        platform_name=os.name if platform_name is None else platform_name
        # Prefer the most specific recognizable runtime marker. These are
        # reports made by the core/runtime, not a claim about root cause.
        for category,_ in cls._MARKERS:
            if category in markers:return category
        if type(code) is not int:return "exit_code_unavailable"
        if platform_name=="nt":
            if (code & 0xffffffff) in cls._STATUS:return cls._STATUS[code & 0xffffffff]
        elif code in cls._SIGNALS:return cls._SIGNALS[code]
        if code==0:return "exit_zero"
        return "exit_nonzero"

    def detail(self,code,wait=.4):
        self.done.wait(min(.4,max(0,float(wait))))
        if type(code) is not int or not (-0x80000000<=code<=0xffffffff):code=None
        with self.lock:
            return {"exit_code":code,"exit_category":self.category(code,self._markers),
                    "stderr_present":bool(self.present),"stderr_capture_complete":bool(self.complete)}


class XrayBridge:
    """One owned process; configuration via stdin only, never on disk."""
    def __init__(self,root,exe_override=None):
        self.root=Path(root);self.exe_override=exe_override
        self.proc=None;self.job=None;self.last_error=None;self.invalid_nodes=[];self.count=0;self.startup_cancelled=lambda:False;self._runtime_capture=None
    @property
    def running(self):return self.proc is not None and self.proc.poll() is None
    @property
    def installed(self):return bool(self.exe_override or (os.name=="nt" and (self.root/_xray_asset()[0]).is_file()))
    def executable(self):return Path(self.exe_override) if self.exe_override else prepare_xray_exe(self.root)
    def _invalid_ids(self,config,exe):
        # No raw stderr or node credentials are returned. Bounded static
        # validation splits the generated outbounds to locate failing IDs.
        deadline=time.monotonic()+15;budget=[20];bad=[]
        def visit(indices):
            if not indices or len(bad)>=10 or budget[0]<=0 or time.monotonic()>=deadline:return
            budget[0]-=1
            outbound=[config["outbounds"][0]]+[config["outbounds"][i+1] for i in indices]
            partial={"log":config["log"],"inbounds":[config["inbounds"][i] for i in indices],
                     "outbounds":outbound,"routing":{"domainStrategy":"AsIs","rules":[config["routing"]["rules"][i] for i in indices]}}
            try:
                raw=json.dumps(partial,ensure_ascii=False,allow_nan=False).encode()
                result=subprocess.run([str(exe),"run","-test","-config","stdin:"],input=raw,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=max(.1,min(3,deadline-time.monotonic())),env=core_env(),creationflags=0x08000000 if os.name=="nt" else 0)
                if result.returncode==0:return
            except Exception:return
            if len(indices)==1:
                tag=outbound[1].get("tag","")
                if re.fullmatch(r"N-[0-9a-f]{20}",tag):bad.append(tag)
            else:
                middle=len(indices)//2;visit(indices[:middle]);visit(indices[middle:])
        visit(list(range(len(config["inbounds"]))))
        return bad
    def validate(self,config,hybrid=None):
        self.last_error=None;self.invalid_nodes=[]
        try:
            validate_bridge_config(config)
            actual=bound_bridge(config,hybrid) if hybrid is not None else config
            raw=json.dumps(actual,ensure_ascii=False,allow_nan=False).encode()
            if len(raw)>8_000_000:raise UserError("Слишком большая конфигурация Xray.")
            exe=self.executable()
            r=subprocess.run([str(exe),"run","-test","-config","stdin:"],input=raw,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30,env=core_env(),creationflags=0x08000000 if os.name=="nt" else 0)
            if r.returncode:
                self.invalid_nodes=self._invalid_ids(actual,exe)
                hint=(" Узлы: "+", ".join(self.invalid_nodes)+".") if self.invalid_nodes else ""
                raise UserError("Xray отклонил конфигурацию."+hint+" Отключите несовместимые узлы.")
        except UserError:
            self.last_error="xray_validation_failed" if self.installed else "xray_missing"
            raise
        except Exception:
            self.last_error="xray_validation_failed"
            raise UserError("Не удалось проверить конфигурацию Xray.") from None
    @staticmethod
    def _recv_exact(sock,n):
        data=b""
        while len(data)<n:
            chunk=sock.recv(n-len(data))
            if not chunk:raise OSError()
            data+=chunk
        return data
    @classmethod
    def _verify_socks(cls,listener):
        port=listener["port"];account=listener["settings"]["accounts"][0]
        user=account["user"].encode();password=account["pass"].encode()
        # Verify that unauthenticated local access is refused and the private
        # authentication works. Never send CONNECT or any external request.
        with socket.create_connection(("127.0.0.1",port),timeout=.5) as conn:
            conn.sendall(b"\x05\x01\x00")
            if cls._recv_exact(conn,2)!=b"\x05\xff":raise OSError()
        with socket.create_connection(("127.0.0.1",port),timeout=.5) as conn:
            conn.sendall(b"\x05\x01\x02")
            if cls._recv_exact(conn,2)!=b"\x05\x02":raise OSError()
            conn.sendall(bytes((1,len(user)))+user+bytes((len(password),))+password)
            if cls._recv_exact(conn,2)!=b"\x01\x00":raise OSError()
    def start(self,config,hybrid=None):
        if self.running:raise UserError("Xray уже работает.")
        self.validate(config,hybrid) if hybrid is not None else self.validate(config)
        actual=bound_bridge(config,hybrid) if hybrid is not None else config
        raw=json.dumps(actual,ensure_ascii=False,allow_nan=False).encode()
        try:
            exe=self.executable()
            if self.startup_cancelled():raise UserError("Запуск Xray отменён.")
            self.proc=subprocess.Popen([str(exe),"run","-config","stdin:"],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,env=core_env(),creationflags=0x08000000 if os.name=="nt" else 0)
            try:self._runtime_capture=_XrayRuntimeCapture(self.proc)
            except Exception:
                with contextlib.suppress(Exception):self.proc.stderr.close()
                raise
            # stdin is held open until ownership is secured. No configuration
            # or listener can be initialized before the Job Object is attached.
            self.job=win_job(self.proc)
            if os.name=="nt" and not self.job:raise UserError("Не удалось создать защищённый Job Object Xray.")
            if self.startup_cancelled():raise UserError("Запуск Xray отменён.")
            self.proc.stdin.write(raw);self.proc.stdin.close()
            # Verify each loopback port and private SOCKS authentication.
            deadline=time.monotonic()+15
            while self.running and time.monotonic()<deadline:
                if self.startup_cancelled():raise UserError("Запуск Xray отменён.")
                try:
                    for listener in config["inbounds"]:
                        if self.startup_cancelled():raise UserError("Запуск Xray отменён.")
                        self._verify_socks(listener)
                    self.count=len(config["inbounds"]);self.last_error=None
                    return
                except OSError:time.sleep(.15)
            raise UserError("Xray не подтвердил локальные защищённые слушатели.")
        except Exception:
            self.last_error="xray_start_failed"
            self.stop()
            raise UserError("Не удалось запустить собственное ядро Xray.") from None
    def runtime_exit_detail(self,owned):
        capture=self._runtime_capture
        if owned is None or owned is not self.proc:
            return {"exit_code":None,"exit_category":"exit_code_unavailable","stderr_present":False,"stderr_capture_complete":False}
        try:code=owned.poll()
        except Exception:code=None
        if code is None:
            return {"exit_code":None,"exit_category":"exit_code_unavailable","stderr_present":False,"stderr_capture_complete":False}
        if capture is not None and capture.owned is owned:
            return capture.detail(code)
        if type(code) is not int or not (-0x80000000<=code<=0xffffffff):code=None
        return {"exit_code":code,"exit_category":_XrayRuntimeCapture.category(code,set()),"stderr_present":False,"stderr_capture_complete":False}
    def stop(self):
        if self.proc is not None and self.proc.stdin and not self.proc.stdin.closed:
            with contextlib.suppress(OSError):self.proc.stdin.close()
        if self.running:
            try:
                self.proc.terminate();self.proc.wait(4)
            except (OSError,subprocess.TimeoutExpired):
                try:self.proc.kill();self.proc.wait(4)
                except (OSError,subprocess.TimeoutExpired):pass
        # Closing our own Windows Job Object is an additional owned-only
        # termination mechanism. Keep Popen ownership if termination cannot
        # be confirmed, permitting an explicit retry and preventing restart.
        if self.job:
            ctypes.windll.kernel32.CloseHandle(self.job);self.job=None
            if self.running:
                try:self.proc.wait(4)
                except (OSError,subprocess.TimeoutExpired):pass
        if self.running:
            self.last_error="xray_stop_failed"
            raise UserError("Не удалось подтвердить остановку собственного Xray. Повторите остановку.")
        # The drainer owns stderr and closes it on EOF. Closing its stream
        # from another thread can deadlock on a buffered pipe read.
        capture=self._runtime_capture
        if capture:capture.done.wait(.2)
        self._runtime_capture=None
        self.proc=None;self.count=0

class Core:
    def __init__(self,root,exe_override=None,xray_exe_override=None):
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True);self.runtime=self.root/"runtime";self.runtime.mkdir(exist_ok=True)
        for filename in ("live.json","candidate.json"):(self.runtime/filename).unlink(missing_ok=True)
        self.exe_override=exe_override; self.proc=None;self.job=None;self.config=None;self.mixed=None;self.controller=None;self.secret=None;self.probe_slots=queue.Queue();self.last_error=None;self.tun_attempted=False;self.tun_cleanup_ack=None
        self.bridge=XrayBridge(self.root/"xray",xray_exe_override);self.bridge_exit_callback=None;self.startup_cancelled=lambda:False
        self.bridge.startup_cancelled=lambda:self.startup_cancelled()
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    @property
    def running(self):return self.proc is not None and self.proc.poll() is None
    @property
    def installed(self):return bool(self.exe_override or (os.name=="nt" and (self.root/get_asset()[0]).is_file()))
    def executable(self):return Path(self.exe_override) if self.exe_override else prepare_exe(self.root)
    def api(self,path,method="GET",data=None,timeout=8):
        if not self.running:raise UserError("Тестовое ядро не запущено")
        req=urllib.request.Request(f"http://127.0.0.1:{self.controller}"+path,method=method,headers={"Authorization":"Bearer "+self.secret,"Content-Type":"application/json"},data=json.dumps(data).encode() if data is not None else None)
        with self.opener.open(req,timeout=timeout) as r:
            raw=r.read(3_000_000)
        return json.loads(raw) if raw else {}
    def _error(self,stage,reason,code=None,nodes=None):
        self.last_error={"stage":stage,"reason":reason}
        if code is not None:self.last_error["code"]=int(code)
        if nodes:self.last_error["nodes"]=list(nodes)[:20]
    def validate(self,config):
        p=self.runtime/"candidate.json"
        self.last_error=None
        try:
            if config.get("_xray"):
                bridge=config["_xray"]
                validate_bridge_config(bridge)
                for inbound in bridge["inbounds"]:
                    ident=inbound["tag"][3:];password=inbound["settings"]["accounts"][0]["pass"]
                    expected={"name":ident,"type":"socks5","server":"127.0.0.1","port":inbound["port"],"username":"smartroute","password":password,"udp":True}
                    if [p for p in config.get("proxies",[]) if p.get("name")==ident]!=[expected]:raise UserError("Конфигурация локального моста Xray не соответствует Mihomo.")
                plan=config.get("_hybrid")
                if plan is not None:self.bridge.validate(bridge,plan)
                else:self.bridge.validate(bridge)
            elif config.get("_hybrid"):raise UserError("Гибридный профиль без Xray.")
            exe=self.executable();atom(p,json.dumps({k:v for k,v in config.items() if k not in ("_xray","_hybrid")},ensure_ascii=False).encode())
            result=subprocess.run([str(exe),"-t","-d",str(self.runtime),"-f",str(p)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=30,env=core_env(),creationflags=0x08000000 if os.name=="nt" else 0)
            if result.returncode:
                # Official core's raw error can include server addresses/passwords. Keep only
                # known opaque IDs and a small set of static categories; never return stdout.
                raw=(result.stdout or b"")[-100000:].decode("utf-8","replace").lower()
                ids=[n["name"] for n in config.get("proxies",[]) if re.fullmatch(r"N-[0-9a-f]{20}",n.get("name","")) and n["name"].lower() in raw]
                reason="invalid_configuration"
                for terms,label in [(("reality","public key"),"reality_parameters"),(("unsupported","not support","unknown proxy"),"unsupported_parameters"),(("geoip","geosite","geodata","mmdb"),"geodata_unavailable"),(("cipher","encrypt"),"encryption_parameters"),(("yaml","json","unmarshal"),"invalid_format"),(("uuid",),"uuid_format"),(("proxy", "adapter"),"proxy_configuration")]:
                    if any(term in raw for term in terms):reason=label;break
                self._error("validation",reason,result.returncode,ids)
                hint=(" Узлы: "+", ".join(ids)+".") if ids else ""
                raise UserError("Mihomo отклонил конфигурацию ("+reason+")."+hint+" Отключите несовместимые узлы или последние правила.")
        except subprocess.TimeoutExpired:
            self._error("validation","validation_timeout")
            raise UserError("Проверка конфигурации Mihomo превысила 30 секунд")
        except UserError:
            if self.last_error is None:
                self._error("validation",self.bridge.last_error or "core_unavailable",nodes=self.bridge.invalid_nodes)
            raise
        except Exception:
            self._error("validation","validation_failed")
            raise UserError("Не удалось проверить конфигурацию Mihomo")
        finally:p.unlink(missing_ok=True)
    def start(self,config):
        self._start(config,False)
    def start_tun(self,config):
        plan=config.get("_hybrid")
        bridge_names=set()
        if config.get("_xray"):
            if not plan or self.bridge.exe_override is not None:raise UserError("Xray TUN требует защищённый гибридный профиль.")
            # Only exact verified executable path; never trust path from a subscription.
            if plan.get("path")!=str(self.bridge.executable().resolve()):raise UserError("Не подтверждён путь собственного Xray.")
            expected=guard_rules(plan)
            if config.get("rules",[])[:len(expected)]!=expected:raise UserError("Не подтверждены правила защиты от рекурсии Xray.")
            validate_bridge_config(config["_xray"]);bound_bridge(config["_xray"],plan)
            bridge_names=set(plan["ips"])
        elif plan:raise UserError("Гибридный профиль без Xray.")
        if os.name!="nt" or self.exe_override is not None:raise UserError("TUN требует официального ядра Windows.")
        tun=config.get("tun",{});dns=config.get("dns",{})
        if not (tun.get("enable") is True and tun.get("auto-route") is True and tun.get("strict-route") is True
                and tun.get("auto-detect-interface") is True and tun.get("dns-mode")=="hijack"
                and set(tun.get("dns-hijack",[]))=={"any:53","tcp://any:53"}
                and re.fullmatch(r"SmartRoute-[0-9a-f]{8}",tun.get("device",""))
                and config.get("ipv6") is True and dns.get("ipv6") is True and dns.get("enable") is True
                and dns.get("enhanced-mode")=="redir-host" and not dns.get("listen")
                and any(all(dns.get(k)==urls for k in ("nameserver","default-nameserver","proxy-server-nameserver")) for urls in TUN_DNS.values())
                and not dns.get("fallback") and not dns.get("nameserver-policy")
                and all(n.get("name") in bridge_names or encrypted_node({"config":n}) for n in config.get("proxies",[]))):
            raise UserError("Безопасный профиль TUN не подтверждён.")
        self._start(config,True)
    def _start(self,config,system):
        if self.running:raise UserError("Ядро уже работает")
        if self.bridge.running:raise UserError("Сначала остановите оставшийся собственный Xray.")
        if config.get("allow-lan") is not False or config.get("bind-address")!="127.0.0.1" or not config["external-controller"].startswith("127.0.0.1:"):
            raise UserError("Изоляция локальных портов не подтверждена")
        if not system and (config.get("_hybrid") or config.get("tun",{}).get("enable") is not False or config.get("dns",{}).get("enable") is not False):
            raise UserError("Изоляция не подтверждена")
        self.tun_attempted=False;self.tun_cleanup_ack=None
        if any(l.get("listen")!="127.0.0.1" or l.get("type")!="mixed" or l.get("udp") is not False for l in config.get("listeners",[])):raise UserError("Небезопасный тестовый listener")
        self.validate(config)
        if self.startup_cancelled():raise UserError("Запуск ядра отменён.")
        self.mixed=config["mixed-port"];self.controller=int(config["external-controller"].split(":")[-1]);self.secret=config["secret"]
        # Register Job Object before any OS routes/firewall can be installed:
        # bootstrap controller/listeners/internal DNS with TUN disabled, then
        # explicitly activate via authenticated PATCH /configs.
        boot={k:v for k,v in config.items() if k not in ("_xray","_hybrid")}
        if system:boot["tun"]={**config["tun"],"enable":False}
        exe=self.executable();p=self.runtime/"live.json";atom(p,json.dumps(boot,ensure_ascii=False).encode())
        phase="xray_startup" if config.get("_xray") else "mihomo_spawn"
        try:
            if self.startup_cancelled():raise UserError("Запуск ядра отменён.")
            if config.get("_xray"):
                if config.get("_hybrid"):self.bridge.start(config["_xray"],config["_hybrid"])
                else:self.bridge.start(config["_xray"])
            if self.startup_cancelled():raise UserError("Запуск ядра отменён.")
            phase="mihomo_spawn"
            self.proc=subprocess.Popen([str(exe),"-d",str(self.runtime),"-f",str(p)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=core_env(),creationflags=0x08000000 if os.name=="nt" else 0)
            self.job=win_job(self.proc)
            if os.name=="nt" and not self.job:
                self._error("startup","job_object_failed");raise UserError("Не удалось создать защищённый Job Object")
            phase="mihomo_bootstrap"
            for _ in range(50):
                if self.startup_cancelled():raise UserError("Запуск ядра отменён.")
                if not self.running:break
                try:
                    ver=self.api("/version",timeout=0.4)
                    check=self.api("/configs",timeout=0.5)
                    if ver.get("meta") and check.get("mixed-port")==self.mixed and not (check.get("tun") or {}).get("enable",False):
                        # Health-check all local listeners too, not API alone.
                        for port in [self.mixed]+[l["port"] for l in config.get("listeners",[])]:
                            with socket.create_connection(("127.0.0.1",port),timeout=.3):pass
                        self.config=config;self.probe_slots=queue.Queue()
                        for i,l in enumerate(config.get("listeners",[])):self.probe_slots.put((i,l["port"]))
                        if system:
                            if self.startup_cancelled():raise UserError("Запуск TUN отменён.")
                            self.tun_attempted=True
                            phase="tun_patch"
                            self.api("/configs","PATCH",{"tun":config["tun"]},timeout=12)
                            phase="tun_status"
                            actual=self.api("/configs",timeout=3).get("tun") or {}
                            if actual.get("enable") is not True or actual.get("device")!=config["tun"]["device"]:
                                self._error("startup","tun_not_confirmed")
                                raise UserError("Mihomo не подтвердил запуск TUN.")
                        if self.startup_cancelled():raise UserError("Запуск ядра отменён.")
                        if config.get("_xray"):
                            phase="xray_health"
                            if not self.bridge.running:raise UserError("Xray неожиданно завершился.")
                            owned=self.bridge.proc
                            def watch():
                                try:owned.wait()
                                except Exception:return
                                callback=self.bridge_exit_callback
                                if callback:callback(owned)
                            threading.Thread(target=watch,name="SmartRoute Xray process monitor",daemon=True).start()
                        self.last_error=None
                        return
                except Exception:
                    if self.startup_cancelled() or self.tun_attempted or (config.get("_xray") and not self.bridge.running):raise
                    time.sleep(.2)
            exit_code=self.proc.poll() if self.proc else None
            self._error("startup","core_exited" if exit_code is not None else "local_listener_unavailable",exit_code)
            raise UserError("Изолированное ядро не запустилось или порты заняты")
        except Exception:
            if self.last_error is None:self._error("startup","start_cancelled" if self.startup_cancelled() else phase+"_failed")
            self.stop();raise
        finally:p.unlink(missing_ok=True)
    def stop(self):
        # PATCH re-creates/closes the core-managed TUN listener synchronously.
        # Windows terminate() is not graceful; first ask core to remove its
        # routes/DNS/firewall, then verify the controller flag before killing.
        if self.tun_attempted:
            self.tun_cleanup_ack=False
            if self.running:
                try:
                    self.api("/configs","PATCH",{"tun":{"enable":False}},timeout=10)
                    self.tun_cleanup_ack=(self.api("/configs",timeout=3).get("tun") or {}).get("enable") is False
                except Exception:pass
        if self.running:
            self.proc.terminate()
            try:self.proc.wait(4)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait()
        if self.job:
            ctypes.windll.kernel32.CloseHandle(self.job);self.job=None
        self.tun_attempted=False
        self.proc=None;self.config=None
        self.bridge.stop()
        for f in ("live.json","candidate.json"):(self.runtime/f).unlink(missing_ok=True)
        return self.tun_cleanup_ack
    def select(self,g,node):
        path="/proxies/"+urllib.parse.quote("SR-"+g,safe="")
        self.api(path,"PUT",{"name":node})
        if self.api(path).get("now")!=node:raise UserError("Маршрут не подтверждён ядром")
    def probe(self,node,url,expected,timeout):
        result=self.probe_detail(node,url,expected,timeout)
        return result["status"],result["delay"]
    def probe_detail(self,node,url,expected,timeout):
        # Dedicated per-worker listener/selector; never changes a production group.
        def outcome(status,reason,delay=None,http_code=None):
            row={"status":status,"reason":reason,"delay":delay,"http_code":http_code}
            # Only fixed outcome categories, no response body/headers or secrets.
            return {**row,**probe_evidence(row)}
        if self.config and self.config.get("_xray") and any(o.get("tag")==node for o in self.config["_xray"]["outbounds"][1:]) and not self.bridge.running:
            return outcome("error","xray_not_running")
        slot_queue=self.probe_slots
        try:slot,port=slot_queue.get(timeout=timeout)
        except queue.Empty:return outcome("error","probe_slot_unavailable")
        conn=None
        selected=False
        try:
            try:self.select("probe-"+str(slot),node);selected=True
            except Exception:return outcome("error","probe_selector_failed")
            target=urllib.parse.urlsplit(url)
            if target.scheme not in ("https","http") or not target.hostname:return outcome("error","invalid_target")
            auth="Basic "+base64.b64encode(("smartroute:"+self.secret).encode()).decode()
            path=urllib.parse.urlunsplit(("", "", target.path or "/", target.query, ""))
            start=time.monotonic()
            if target.scheme=="https":
                # TLS validation is mandatory; the target hostname is SNI/verification host
                # after CONNECT. Proxy-Authorization is a CONNECT header, never origin data.
                conn=http.client.HTTPSConnection("127.0.0.1",port,timeout=timeout,context=ssl.create_default_context())
                conn.set_tunnel(target.hostname,target.port or 443,headers={"Proxy-Authorization":auth})
                conn.request("GET",path,headers={"User-Agent":"SmartRoute-HTTPS-Probe/1","Connection":"close"})
            else:
                conn=http.client.HTTPConnection("127.0.0.1",port,timeout=timeout)
                conn.request("GET",url,headers={"Proxy-Authorization":auth,"User-Agent":"SmartRoute-HTTPS-Probe/1","Connection":"close"})
            resp=conn.getresponse();delay=max(1,round((time.monotonic()-start)*1000))
            code=resp.status
            if code==407:return outcome("error","local_proxy_auth",delay,code)
            if code==451:return outcome("uncertain","http_legal_restriction",delay,code)
            if code==403 and _cloudflare_region_denial(resp,target,timeout):return outcome("uncertain","http_region_denied",delay,code)
            if code in (403,429):return outcome("uncertain","http_access_or_rate_limit",delay,code)
            if code>=500:return outcome("fail","unexpected_http_status",delay,code)
            for part in expected.split("/"):
                bounds=part.split("-")
                if int(bounds[0])<=code<=int(bounds[-1]):return outcome("ok","expected_http_status",delay,code)
            if code in HTTP_RESTRICTED_CODES:return outcome("uncertain","http_access_or_rate_limit",delay,code)
            return outcome("fail","unexpected_http_status",delay,code)
        except ssl.SSLCertVerificationError:return outcome("fail","tls_certificate")
        except ssl.SSLError:return outcome("fail","tls_handshake")
        except (socket.timeout,TimeoutError):return outcome("fail","network_timeout")
        except ConnectionRefusedError:return outcome("error","local_listener_unavailable")
        except OSError as e:
            # CPython's CONNECT error carries status; never copy raw exception text.
            match=re.search(r"Tunnel connection failed: (\d{3})",str(e))
            if match:
                code=int(match.group(1))
                if code==407:return outcome("error","local_proxy_auth",http_code=code)
                return outcome("fail","proxy_connect_failed",http_code=code)
            if isinstance(e,(ConnectionResetError,BrokenPipeError)):return outcome("fail","connection_reset")
            return outcome("fail","network_error")
        except http.client.HTTPException:return outcome("fail","invalid_http_response")
        except Exception:return outcome("error","probe_internal_error")
        finally:
            if conn:conn.close()
            if selected:
                try:self.select("probe-"+str(slot),"REJECT")
                except Exception:pass
            slot_queue.put((slot,port))

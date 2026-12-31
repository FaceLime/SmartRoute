"""Private, bounded RPC over inherited anonymous parent/child pipes.

No listening sockets, path arguments, tokens, or credentials in the command line.
The Windows owner binds a child to the exact process handle from CreateProcess.
"""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import threading

PROTOCOL = 1
OWNER_API = 1
MAX_FRAME = 32_000_000
MAX_REQUEST = 4_400_000
ROLE = "--session-ui"
TEST_ROLE = "--session-ipc-self-test"
VERSION_RE = re.compile(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)")


class IPCError(RuntimeError):
    pass


def _read_exact(stream, size):
    out = bytearray()
    while len(out) < size:
        chunk = stream.read(size - len(out))
        if not chunk:
            raise IPCError("Канал SmartRoute закрыт.")
        out.extend(chunk)
    return bytes(out)


def _write_exact(stream, blob):
    data = memoryview(blob)
    while data:
        n = stream.write(data)
        if not n:
            raise IPCError("Канал SmartRoute закрыт.")
        data = data[n:]


def read_frame(stream, maximum=MAX_FRAME):
    try:
        size = struct.unpack("!I", _read_exact(stream, 4))[0]
        if not 0 < size <= maximum:
            raise IPCError("Недопустимый размер сообщения.")
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError()
                result[key] = value
            return result
        obj = json.loads(_read_exact(stream, size).decode("utf-8"), object_pairs_hook=unique,
                         parse_constant=lambda value: (_ for _ in ()).throw(ValueError()))
        if not isinstance(obj, dict):
            raise IPCError("Недопустимое сообщение.")
        return obj
    except IPCError:
        raise
    except Exception:
        raise IPCError("Недопустимое сообщение SmartRoute.") from None


def write_frame(stream, obj, maximum=MAX_FRAME):
    try:
        raw = json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
        if not 0 < len(raw) <= maximum:
            raise IPCError("Недопустимый размер сообщения.")
        _write_exact(stream, struct.pack("!I", len(raw)))
        _write_exact(stream, raw)
        stream.flush()
    except IPCError:
        raise
    except Exception:
        raise IPCError("Канал SmartRoute закрыт.") from None


def _api(dll, name, restype, argtypes):
    fn = getattr(ctypes.WinDLL(dll, use_last_error=True), name)
    fn.restype = restype
    fn.argtypes = argtypes
    return fn


def _kernel(name, result, args):
    return _api("kernel32", name, result, args)


def close_handle(handle):
    if os.name == "nt" and handle:
        from ctypes import wintypes as w
        _kernel("CloseHandle", w.BOOL, [w.HANDLE])(handle)


def current_handle():
    from ctypes import wintypes as w
    return _kernel("GetCurrentProcess", w.HANDLE, [])()


def _token_identity(handle):
    from ctypes import wintypes as w
    token = w.HANDLE()
    open_token = _api("advapi32", "OpenProcessToken", w.BOOL, [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)])
    query = _api("advapi32", "GetTokenInformation", w.BOOL, [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)])
    sid_string = _api("advapi32", "ConvertSidToStringSidW", w.BOOL, [ctypes.c_void_p, ctypes.POINTER(w.LPWSTR)])
    if not open_token(handle, 0x0008, ctypes.byref(token)):
        raise IPCError("Не подтверждён токен процесса.")
    def data(kind):
        needed = w.DWORD()
        query(token, kind, None, 0, ctypes.byref(needed))
        if not 0 < needed.value <= 65536:
            raise IPCError("Не подтверждён токен процесса.")
        buf = ctypes.create_string_buffer(needed.value)
        if not query(token, kind, buf, len(buf), ctypes.byref(needed)):
            raise IPCError("Не подтверждён токен процесса.")
        return buf
    def sid(kind):
        buf = data(kind)
        ptr = ctypes.c_void_p.from_buffer(buf).value
        value = w.LPWSTR()
        if not ptr or not sid_string(ptr, ctypes.byref(value)):
            raise IPCError("Не подтверждён SID процесса.")
        try:
            return value.value
        finally:
            _kernel("LocalFree", ctypes.c_void_p, [ctypes.c_void_p])(ctypes.cast(value, ctypes.c_void_p))
    try:
        # TOKEN_USER, TOKEN_MANDATORY_LABEL contain SID_AND_ATTRIBUTES first.
        return (sid(1), int(w.DWORD.from_buffer(data(12)).value), sid(25),
                int(w.DWORD.from_buffer(data(18)).value), int(w.DWORD.from_buffer(data(20)).value))
    finally:
        close_handle(token)


def process_identity(handle):
    """Use a real process handle, never a caller-supplied PID."""
    if os.name != "nt":
        raise IPCError("Проверка процесса Windows недоступна.")
    from ctypes import wintypes as w
    path = ctypes.create_unicode_buffer(32768)
    count = w.DWORD(len(path))
    query = _kernel("QueryFullProcessImageNameW", w.BOOL, [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)])
    if not query(handle, 0, path, ctypes.byref(count)) or not count.value:
        raise IPCError("Не подтверждён исполняемый файл.")
    times = [w.FILETIME() for _ in range(4)]
    get_times = _kernel("GetProcessTimes", w.BOOL, [w.HANDLE] + [ctypes.POINTER(w.FILETIME)] * 4)
    if not get_times(handle, *(ctypes.byref(x) for x in times)):
        raise IPCError("Не подтверждено время создания процесса.")
    pid = _kernel("GetProcessId", w.DWORD, [w.HANDLE])(handle)
    if not pid:
        raise IPCError("Не подтверждён процесс.")
    return {"pid": int(pid), "created": (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime,
            "path": os.path.normcase(str(Path(path.value).resolve(strict=True))), "token": _token_identity(handle)}


def verify_child(proc, executable):
    identity = process_identity(int(proc._handle))
    owner = process_identity(current_handle())
    if identity["path"] != os.path.normcase(str(Path(executable).resolve(strict=True))) or identity["token"] != owner["token"]:
        raise IPCError("Не подтверждён запущенный экземпляр SmartRoute.")
    return identity, owner


def duplicate_owner_handle(proc):
    """The UI can query/wait for its owner, not kill it or manipulate its handles."""
    from ctypes import wintypes as w
    out = w.HANDLE()
    duplicate = _kernel("DuplicateHandle", w.BOOL,
        [w.HANDLE,w.HANDLE,w.HANDLE,ctypes.POINTER(w.HANDLE),w.DWORD,w.BOOL,w.DWORD])
    own = current_handle()
    if not duplicate(own, own, int(proc._handle), ctypes.byref(out), 0x00100000 | 0x1000, False, 0):
        raise IPCError("Не удалось подтвердить владельца сеанса.")
    return int(out.value)


def owner_alive(handle):
    if os.name != "nt" or not handle:
        return False
    from ctypes import wintypes as w
    return _kernel("WaitForSingleObject", w.DWORD, [w.HANDLE,w.DWORD])(handle, 0) == 0x102


def inherited_streams():
    """PyInstaller --windowed sets sys.stdin/out to None. Win32 std handles remain."""
    if os.name != "nt":
        raise IPCError("Владелец сеанса доступен только в Windows.")
    import msvcrt
    from ctypes import wintypes as w
    std = _kernel("GetStdHandle", w.HANDLE, [w.DWORD])
    get_type = _kernel("GetFileType", w.DWORD, [w.HANDLE])
    input_h = std(0xFFFFFFF6)
    output_h = std(0xFFFFFFF5)
    if not input_h or not output_h or input_h == output_h or get_type(input_h) != 3 or get_type(output_h) != 3:
        raise IPCError("Отсутствует закрытый канал запуска SmartRoute.")
    # No descendants inherit the control channel.
    set_info = _kernel("SetHandleInformation", w.BOOL, [w.HANDLE,w.DWORD,w.DWORD])
    if not set_info(input_h, 1, 0) or not set_info(output_h, 1, 0):
        raise IPCError("Не удалось закрыть наследование канала.")
    return os.fdopen(msvcrt.open_osfhandle(int(input_h), os.O_RDONLY | os.O_BINARY), "rb", buffering=0), \
           os.fdopen(msvcrt.open_osfhandle(int(output_h), os.O_WRONLY | os.O_BINARY), "wb", buffering=0)


class PeerClient:
    """Synchronous request/response; one outstanding frame per child channel."""
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self._lock = threading.Lock()
        self.seq = 0
        self.owner_handle = None
        self.owner_version = None
        self.candidate = False

    def request(self, op, data=None):
        with self._lock:
            self.seq += 1
            seq = self.seq
            write_frame(self.writer, {"seq":seq,"op":op,"data":{} if data is None else data}, MAX_REQUEST)
            reply = read_frame(self.reader)
            if type(reply.get("seq")) is not int or reply["seq"] != seq or type(reply.get("ok")) is not bool:
                raise IPCError("Нарушен протокол сеанса.")
            if not reply["ok"]:
                error = reply.get("error")
                raise IPCError(error if isinstance(error, str) and len(error) <= 600 else "Операция не выполнена.")
            return reply.get("data")

    def bootstrap(self, version, executable, *, test=False):
        response = self.request("hello", {"protocol":PROTOCOL,"owner_api":OWNER_API,"version":version,"test":bool(test)})
        try:
            if not isinstance(response, dict) or set(response) != {"protocol","owner_api","owner_version","owner_handle","owner_pid","owner_created","candidate"}:
                raise ValueError()
            if type(response["protocol"]) is not int or response["protocol"] != PROTOCOL or type(response["owner_api"]) is not int or response["owner_api"] != OWNER_API:
                raise ValueError()
            h = response["owner_handle"]
            if type(h) is not int or h <= 0:
                raise ValueError()
            self.owner_handle = h
            actual = process_identity(h)
            our = process_identity(current_handle())
            if type(response["owner_pid"]) is not int or type(response["owner_created"]) is not int or actual["pid"] != response["owner_pid"] or actual["created"] != response["owner_created"] or actual["token"] != our["token"]:
                raise ValueError()
            if not owner_alive(h) or not VERSION_RE.fullmatch(response["owner_version"]) or type(response["candidate"]) is not bool:
                raise ValueError()
            if not test:
                # Both processes must be SmartRoute in the same portable root.
                from portable import resolve_data_root, legacy_root
                from updater import is_reparse
                parent_path = Path(actual["path"])
                expected = Path(executable).resolve(strict=True)
                if parent_path.name.casefold() != "smartroute.exe" or expected.name.casefold() != "smartroute.exe" or is_reparse(parent_path):
                    raise ValueError()
                if resolve_data_root(parent_path, True, legacy_root()).resolve() != resolve_data_root(expected, True, legacy_root()).resolve():
                    raise ValueError()
            self.owner_version = response["owner_version"]
            self.candidate = response["candidate"]
            return response
        except Exception:
            if self.owner_handle:
                close_handle(self.owner_handle)
                self.owner_handle = None
            raise IPCError("Не подтверждён владелец сеанса SmartRoute.") from None

    def close(self):
        for s in (self.writer, self.reader):
            try:s.close()
            except Exception:pass
        if self.owner_handle:
            close_handle(self.owner_handle)
            self.owner_handle = None


def spawn_child(executable, *, test=False, source=False):
    """Create one exact child; normal GUI role receives only the two pipe handles."""
    executable = Path(executable).resolve(strict=True)
    command = [str(executable), TEST_ROLE if test else ROLE]
    if source:
        # Source-mode test harness only, never used for a portable update.
        image = Path(getattr(sys,"_base_executable",None) or sys.executable).resolve(strict=True)
        # Windows venv launcher can create a second interpreter process;
        # test the actual Python process rather than a redirector HANDLE.
        command = [str(image), str(executable), TEST_ROLE]
    else:
        image = executable
    if os.name != "nt":
        raise IPCError("Владелец сеанса доступен только в Windows.")
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, bufsize=0, close_fds=True,
                            cwd=str(executable.parent), creationflags=0x08000000)
    try:
        identity, owner = verify_child(proc, image)
        inherited = duplicate_owner_handle(proc)
        return proc, identity, owner, inherited
    except BaseException:
        # Only terminate the process handle created above.
        try:proc.terminate();proc.wait(3)
        except Exception:pass
        for stream in (proc.stdin, proc.stdout):
            try:stream.close()
            except Exception:pass
        raise


def startup_deadline(seconds=15):
    """A private role without a cooperating owner cannot hang on a partial pipe.

    Only called in data-free UI/test child before authentication. It never
    terminates a Service/Job owner, touches data, or kills another process.
    """
    complete=threading.Event()
    def watchdog():
        if not complete.wait(seconds):
            os._exit(43)
    threading.Thread(target=watchdog,name="SmartRoute private startup deadline",daemon=True).start()
    return complete


def serve_self_test(version):
    """Harmless test client for actual windowed PyInstaller inherited handles."""
    client = None
    deadline = startup_deadline()
    try:
        client = PeerClient(*inherited_streams())
        client.bootstrap(version, sys.executable, test=True)
        deadline.set()
        value = client.request("state")
        if not isinstance(value,dict) or value.get("probe") != "isolated":
            return 31
        value = client.request("ready", {"ready":True})
        if not isinstance(value,dict) or not value.get("accepted"):
            return 32
        # Test harness explicitly closes the lease.
        while owner_alive(client.owner_handle):
            value = client.request("control")
            if value.get("retire"):
                return 0
            if value.get("request_close") is True:
                client.request("close")
                return 0
            import time
            time.sleep(.05)
        return 33
    except Exception:
        return 30
    finally:
        deadline.set()
        if client:client.close()

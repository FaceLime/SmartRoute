"""Native Windows entry point for SmartRoute.

Frozen builds retain one portable owner of Service, Jobs and the instance lock.
A private inherited-pipe UI child can be replaced without stopping that owner.
Source/developer builds retain the existing in-process window.
"""
from __future__ import annotations

import contextlib
import ctypes
import importlib.metadata
import importlib.util
import json
import os
import urllib.parse
from pathlib import Path
import secrets
import sys
import threading
import time

from app import Handler, Server, Service, free_port, APP_VERSION, ROOT
from portable import PortableError, legacy_root, resolve_data_root, prepare_data_root, migration_message, validate_data_root, check_data_access, create_webview_session, cleanup_webview_session, validate_update_repair_root
from updater import current_launcher, open_launcher, UpdateError, repair_update_access
from update_acl import UpdateAccessError, protected_update_artifacts
from elevation import ParentHandoff,await_parent,ElevationError,admin as current_admin,request_update_acl_repair,verify_update_acl_repair_child
from session_ipc import IPCError, PeerClient, inherited_streams, owner_alive, serve_self_test, startup_deadline, ROLE, TEST_ROLE
from session_owner import SessionOwner

RUNTIME_URL = "https://developer.microsoft.com/microsoft-edge/webview2/#download-section"
RUNTIME_CLIENT = r"Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"


class StartupError(RuntimeError):
    """A fixed, user-facing message (never raw exception text)."""


def _nonzero_version(value: object) -> bool:
    if not isinstance(value, str):
        return False
    parts = value.split(".")
    return len(parts) == 4 and all(p.isdigit() for p in parts) and any(int(p) > 0 for p in parts)


def webview2_available(registry=None) -> bool:
    """Read-only detection of the Microsoft Evergreen WebView2 Runtime."""
    if registry is None:
        if os.name != "nt":
            return False
        import winreg as registry
    views = {0, getattr(registry, "KEY_WOW64_32KEY", 0), getattr(registry, "KEY_WOW64_64KEY", 0)}
    for hive in (registry.HKEY_CURRENT_USER, registry.HKEY_LOCAL_MACHINE):
        for view in views:
            try:
                with registry.OpenKey(hive, RUNTIME_CLIENT, 0, registry.KEY_READ | view) as key:
                    value, kind = registry.QueryValueEx(key, "pv")
                    if kind == registry.REG_SZ and _nonzero_version(value):
                        return True
            except OSError:
                continue
    return False


@contextlib.contextmanager
def instance_lock(root: Path, wait_seconds: float = 0, repair_update=False):
    """Use the same OS byte-lock and never remove a live instance lock."""
    (validate_update_repair_root if repair_update else validate_data_root)(root)
    try:
        root.mkdir(parents=True, exist_ok=True)
        file=(root/"instance.lock").open("a+b")
    except OSError:
        raise StartupError("Нет доступа к корню папки data или блокировке SmartRoute. Проверьте права выбранной папки; данные не изменены.") from None
    try:
        deadline=time.monotonic()+max(0,min(float(wait_seconds),5))
        while True:
            try:
                if os.name=="nt":
                    import msvcrt
                    file.seek(0,os.SEEK_END)
                    if file.tell()==0:file.write(b"0");file.flush()
                    file.seek(0)
                    msvcrt.locking(file.fileno(),msvcrt.LK_NBLCK,1)
                else:
                    import fcntl
                    fcntl.flock(file.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic()<deadline:
                    time.sleep(.12);continue
                raise StartupError(
                    "SmartRoute уже работает или ещё завершает работу. Закрой предыдущий SmartRoute, дождись окончания остановки "
                    "и снова запусти SmartRoute.exe. Если окно уже закрыто, проверь оставшийся SmartRoute.exe в Диспетчере задач. "
                    "Не завершай другие VPN-клиенты и не удаляй папку data."
                ) from None
        yield
    finally:file.close()


class LocalRuntime:
    """Run the existing, authenticated loopback backend on a background thread."""

    def __init__(self, root: Path, port: int = 18900, dev: bool = False, core=None,portable=False,legacy=None,http=True):
        self.root = root
        self.port = port
        self.dev = dev
        self.core = core
        self.portable=portable
        self.legacy=legacy
        self.http=bool(http)
        self.lock = None
        self.service = None
        self.server = None
        self.thread = None
        self.last_close_result = None
        self.elevation_handoff = None
        self.elevation_recovery = False
        self.session_owner = None
        self.cache_session = None
        self.cache_identity = None

    @property
    def url(self) -> str:
        # Never pass the API token in the URL or to any external browser.
        return f"http://127.0.0.1:{self.server.server_port}/"

    def _run(self):
        try:
            while not self.service.shutdown.is_set():
                self.server.handle_request()
        finally:
            # Close the native window as well if the HTTP server unexpectedly exits.
            self.service.shutdown.set()

    def __enter__(self):
        # If lock acquisition itself fails, do not stop the other instance.
        lock = instance_lock(self.root, wait_seconds=3 if os.name=="nt" else 0)
        lock.__enter__()
        self.lock = lock
        try:
            check_data_access(self.root)
            report=prepare_data_root(self.root,self.legacy,self.dev) if self.portable else None
            if report and report.get("copied"):check_data_access(self.root)
            self.service = Service(self.root, self.dev, self.core)
            self.service.entry_path=Path(sys.executable if getattr(sys,"frozen",False) else __file__).resolve()
            self.service.legacy_path=self.legacy
            if os.name=="nt" and self.portable and not self.dev and getattr(sys,"frozen",False):
                elevated=current_admin()
                self.service.elevation={"available":not elevated,"admin":elevated,"status":"idle","reason":""}
                self.service.elevation_request=self.request_elevation
            if report:
                self.service.migration=report
                notice=migration_message(report)
                if notice:self.service.result=notice;self.service.result_status="ok";self.service.event(notice)
            if self.http:
                self.server = Server(("127.0.0.1", free_port(self.port)), Handler)
                self.server.service = self.service
                self.server.token = secrets.token_urlsafe(32)
                self.server.timeout = 0.25
                self.thread = threading.Thread(target=self._run, name="SmartRoute HTTP", daemon=True)
                self.thread.start()
            return self
        except BaseException:
            self.close()
            raise

    def request_elevation(self):
        service=self.service
        if not service or service.shutdown.is_set():raise StartupError("SmartRoute завершает работу.")
        service.elevation.update(status="requesting",reason="")
        handoff=None
        try:
            # UAC happens first; cancellation leaves existing processes alone.
            handoff=ParentHandoff(self.root)
            with service.guard:
                if service.shutdown.is_set() or service.stop_requested.is_set() or service.tun["active"] or service._tun_before is not None or service.tun["cleanup"]=="uncertain" and not service._elevation_recovery_allowed():
                    raise ElevationError("failed","Перезапуск отменён: приложение завершает работу или TUN не остановлен.")
                if not service._stop_owned():
                    raise ElevationError("failed","Не удалось подтвердить остановку собственных ядер. Перезапуск отменён.")
                self.elevation_recovery=service._elevation_recovery_allowed()
                self.elevation_handoff=handoff;handoff=None
                service.elevation.update(status="restarting",reason="")
                service.result="Права подтверждены. SmartRoute перезапускается; TUN не включится автоматически."
                service.result_status="ok"
                service.shutdown.set()
                return service.result
        except ElevationError as e:
            service.elevation.update(status="cancelled" if e.reason=="cancelled" else "failed",reason=str(e))
            service.result=str(e);service.result_status="warning" if e.reason=="cancelled" else "error"
            return str(e)
        except Exception:
            message="Не удалось безопасно перезапустить SmartRoute. Проверьте состояние собственных ядер."
            service.elevation.update(status="failed",reason=message)
            service.result=message;service.result_status="error"
            return message
        finally:
            if handoff:
                try:handoff.finish(False)
                except Exception:pass

    def close(self):
        try:
            if self.service is not None:
                self.service.shutdown.set()
            if self.thread is not None and self.thread.is_alive():
                self.thread.join(timeout=2)
            if self.server is not None:
                self.server.server_close()
        finally:
            try:
                if self.service is not None:
                    self.last_close_result = self.service.close()
            finally:
                try:
                    # UI action threads may still be finishing synchronous
                    # updater I/O. Stop network first, then retain the original
                    # data byte-lock until they complete or frozen process dies.
                    if self.session_owner is not None and not self.session_owner.join_workers():
                        if os.name=="nt" and getattr(sys,"frozen",False):os._exit(1)
                        raise StartupError("Не удалось завершить закрытый канал SmartRoute.")
                    # The former owner may still show a network-uncertainty
                    # dialog after the data lock is released. Close the SQLite
                    # handle before releasing that lock, once own workers are
                    # drained, so the next ordinary (non-elevated) instance does
                    # not contend with an elevated owner's history handles.
                    if self.service is not None:
                        workers=(self.service.worker,self.service.scheduler,self.service.stop_worker,self.service._tun_monitor,
                                 self.service._inventory_thread,self.service._connect_probe_thread)
                        if all(w is None or not w.is_alive() for w in workers):
                            with self.service.store.lock:self.service.store.db.close()
                    if self.cache_session is not None:
                        # Browser subprocess ACLs/locks must never postpone
                        # instance-lock release. Preserve the cache on failure.
                        try:cleanup_webview_session(self.root,self.cache_session,self.cache_identity)
                        except Exception:pass
                        self.cache_session=None;self.cache_identity=None
                finally:
                    if self.lock is not None:
                        self.lock.__exit__(None, None, None)
                self.thread = self.server = self.service = self.lock = None

    def __exit__(self, exc_type, exc_value, traceback):
        failed=exc_type is not None
        try:self.close()
        except BaseException:
            failed=True;raise
        finally:
            if failed and self.elevation_handoff:
                try:self.elevation_handoff.finish(False)
                finally:self.elevation_handoff=None


def confirm_native_exit(window, service) -> bool:
    """Native close confirmation; do not evaluate JS in a blocking closing event.

    This is deliberately conservative: even when the last frontend snapshot
    looks clean, a just-typed value could still be unsaved. A normal X/Alt+F4
    always warns; an explicitly confirmed UI exit skips this second prompt.
    """
    if os.name != "nt":
        return True  # only mocked/non-native tests use this path
    try:
        hwnd=None
        try:
            native=getattr(window,"native",None)
            if native is not None:hwnd=int(native.Handle.ToInt64())
        except Exception:
            hwnd=None
        message=("Сохранённые настройки останутся. Несохранённые изменения формы будут потеряны. "
                 "Собственные ядра SmartRoute будут остановлены.")
        if getattr(service,"tun",{}).get("active"):
            message += " Системный TUN/DNS отключится, и трафик может вернуться к обычной сети."
        message += "\n\nЗакрыть SmartRoute?"
        box=ctypes.windll.user32.MessageBoxW
        box.argtypes=[ctypes.c_void_p,ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_uint]
        box.restype=ctypes.c_int
        # MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2; a task-modal dialog is
        # used only if a native owner handle cannot be obtained. Default No.
        return box(hwnd,message,"SmartRoute",0x04|0x30|0x100|(0x2000 if hwnd is None else 0))==6
    except Exception:
        # Fail closed if the warning cannot be displayed. The explicit UI
        # Exit button is still available.
        return False


def run_window(runtime: LocalRuntime, webview):
    """Start WinForms/WebView2 only; never silently fall back to Internet Explorer."""
    # Allow the frontend's explicit, redacted diagnostic JSON export.
    # pywebview 6.2.1 EdgeChromium opens a native SaveFileDialog and cancels
    # when the user declines; no automatic destination is chosen.
    webview.settings["ALLOW_DOWNLOADS"] = True
    # Do NOT expose a Python JS API, start a second HTTP server or enable debug.
    # This avoids making the local service accessible to other origins.
    window = webview.create_window(
        "SmartRoute", url=runtime.url, width=1280, height=820,
        min_size=(760, 550), resizable=True,
    )
    selected = {"renderer": None}
    shutdown_event = runtime.service.shutdown
    closed = threading.Event()
    native_closing=threading.Event()
    watchdog_armed=threading.Event()

    def arm_exit_watchdog():
        # Only the frozen Windows application, only after an approved quit.
        # A wedged GUI or worker must not leave the own process holding the
        # instance lock forever. Closing the process also closes its Jobs.
        # An interrupted TUN session retains its conservative recovery marker.
        if os.name!="nt" or not getattr(sys,"frozen",False) or watchdog_armed.is_set():return
        watchdog_armed.set()
        timeout=120 if getattr(runtime.service,"_tun_before",None) is not None or runtime.service.tun.get("active") else 35
        def force_if_stuck():
            time.sleep(timeout)
            os._exit(1)
        threading.Thread(target=force_if_stuck,name="SmartRoute approved-exit watchdog",daemon=True).start()

    def verify_renderer(renderer):
        selected["renderer"] = renderer
        # The initialized event rejects window creation if a modern renderer
        # cannot load, even if pywebview otherwise attempts a legacy fallback.
        return renderer == "edgechromium"

    window.events.initialized += verify_renderer

    def on_closing():
        # The authenticated UI exit/update already confirmed the action.
        # Native X / Alt+F4 / taskbar Close need their own warning.
        if shutdown_event.is_set():
            arm_exit_watchdog();return True
        if getattr(runtime.service,"update_in_progress",False):return False
        if not getattr(runtime.service,"candidate",False) and not confirm_native_exit(window,runtime.service):return False
        native_closing.set();arm_exit_watchdog();shutdown_event.set()
        return True

    window.events.closing += on_closing

    def on_closed():
        closed.set()
        shutdown_event.set()

    window.events.closed += on_closed

    def close_on_exit():
        # Handles the explicit Exit button in the UI and backend shutdown.
        shutdown_event.wait()
        if closed.is_set() or native_closing.is_set():
            return
        try:
            window.destroy()
        except Exception:
            # The user may already have closed the window.
            pass

    # pywebview.start(func=...) creates a non-daemon worker even on failure.
    # Start our daemon only after the actual window is shown instead.
    def on_shown():
        threading.Thread(target=close_on_exit, name="SmartRoute UI exit", daemon=True).start()

    window.events.shown += on_shown
    runtime.cache_session=create_webview_session(runtime.root)
    info=runtime.cache_session.lstat();runtime.cache_identity=(info.st_dev,info.st_ino)
    webview.start(gui="edgechromium", debug=False, http_server=False, private_mode=True, storage_path=str(runtime.cache_session))
    if selected["renderer"] != "edgechromium":
        raise StartupError(
            "Не удалось запустить современный WebView2. Проверь Microsoft Edge WebView2 Runtime и .NET Framework 4.6.2 или новее, "
            f"затем перезапусти SmartRoute. Официальная страница WebView2: {RUNTIME_URL}"
        )


def show_error(message: str):
    """The launcher uses pythonw.exe; surface startup failures in a native dialog."""
    if os.name == "nt":
        try:
            ctypes.windll.user32.MessageBoxW(None, message, "SmartRoute", 0x10)
            return
        except Exception:
            pass
    if sys.stderr is not None:
        print(message, file=sys.stderr)



class ChildService:
    """UI-local facade: no Store, Core, updater, controller secret or data lock."""
    def __init__(self, client):
        self.client=client
        self.shutdown=threading.Event()
        self.tun={}
        self._tun_before=None
        self.candidate=client.candidate
        self.retired=False
        self.exit_sent=False
        self.update_in_progress=False

    def request(self,op,data=None):
        return self.client.request(op,data)

    def state(self):
        value=self.request("state")
        if not isinstance(value,dict):raise IPCError("Не получено состояние SmartRoute.")
        self.tun={"active":bool((value.get("tun") or {}).get("active"))}
        self.candidate=value.get("ui_candidate") is True
        return value

    def control(self):
        value=self.request("control")
        if not isinstance(value,dict):raise IPCError("Не получено состояние сеанса.")
        self.candidate=value.get("candidate") is True
        if value.get("retire") is True:
            self.retired=True
            self.shutdown.set()


class ChildHandler(Handler):
    """Only local static assets and a narrow owner RPC bridge.

    Unlike legacy source Handler, an unauthenticated HTML GET cannot reveal
    the per-window API capability. The token is supplied as a private in-memory
    WebView URL fragment and is removed by the frontend.
    """
    def do_GET(self):
        path=urllib.parse.urlsplit(self.path).path
        if not self.good(path.startswith("/api/")):return
        try:
            if path=="/":
                self.send(200,(ROOT/"web/index.html").read_text(encoding="utf-8").replace("__TOKEN__",""),"text/html; charset=utf-8")
            elif path in ("/app.js","/style.css"):
                self.send(200,(ROOT/"web"/path[1:]).read_bytes(),"text/javascript; charset=utf-8" if path.endswith(".js") else "text/css; charset=utf-8")
            elif path=="/api/state":self.send(200,self.server.service.state())
            elif path=="/api/diagnostics":self.send(200,self.server.service.request("diagnostics"))
            elif path=="/api/licenses":
                file=ROOT/"third_party_notices"/"THIRD_PARTY_NOTICES.txt"
                if not file.is_file() or file.stat().st_size>4_000_000:raise IPCError("Файл лицензий не найден.")
                self.send(200,{"text":file.read_text(encoding="utf-8")})
            else:self.send(404,{"error":"Не найдено"})
        except IPCError as exc:self.send(400,{"error":str(exc)[:600]})
        except Exception:self.send(500,{"error":"Не удалось получить данные"})

    def do_POST(self):
        if not self.good(True):return
        service=self.server.service
        try:
            if self.path not in ("/api/action","/api/ui-ready"):
                self.send(404,{"error":"Не найдено"});return
            size=int(self.headers.get("Content-Length","0"))
            if not 0<size<=4_300_000 or self.headers.get("Content-Type")!="application/json":
                raise IPCError("Некорректный запрос")
            raw=self.rfile.read(size)
            if len(raw)!=size:raise IPCError("Некорректный запрос")
            def unique(pairs):
                result={}
                for key,value in pairs:
                    if key in result:raise ValueError()
                    result[key]=value
                return result
            def reject_constant(value):raise ValueError()
            data=json.loads(raw.decode("utf-8"),object_pairs_hook=unique,parse_constant=reject_constant)
            if not isinstance(data,dict):raise IPCError("Некорректный запрос")
            if self.path=="/api/ui-ready":
                if set(data)!={"ready"} or data["ready"] is not True:raise IPCError("Некорректный запрос")
                self.send(200,service.request("ready",data));return
            action=data.get("action")
            if not isinstance(action,str):raise IPCError("Некорректный запрос")
            # Native X is conservatively blocked while an explicit live update
            # request is pending. Task kill is still detected by the owner.
            if action=="update_install":service.update_in_progress=True
            try:
                result=service.request("action",data)
                self.send(200,result)
                self.wfile.flush()
                if action=="exit":
                    service.exit_sent=True
                    service.shutdown.set()
            finally:
                if action=="update_install":service.update_in_progress=False
        except IPCError as exc:self.send(400,{"error":str(exc)[:600]})
        except Exception:self.send(400,{"error":"Некорректная операция; секреты не записаны"})


class ChildRuntime:
    def __init__(self, root, client):
        self.root=root;self.client=client
        self.service=ChildService(client)
        self.server=None;self.thread=None
        self.cache_session=None;self.cache_identity=None

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server.server_port}/#sr={self.server.token}"

    def _serve(self):
        try:
            while not self.service.shutdown.is_set():self.server.handle_request()
        finally:self.service.shutdown.set()

    def _control(self):
        while not self.service.shutdown.wait(.25):
            try:self.service.control()
            except Exception:
                self.service.retired=True
                self.service.shutdown.set()
                return

    def _parent_watch(self):
        while not self.service.shutdown.wait(.25):
            if not owner_alive(self.client.owner_handle):
                self.service.retired=True
                self.service.shutdown.set()
                return

    def __enter__(self):
        try:
            self.server=Server(("127.0.0.1",0),ChildHandler)
            self.server.service=self.service
            self.server.token=secrets.token_urlsafe(32)
            self.server.timeout=.25
            self.thread=threading.Thread(target=self._serve,name="SmartRoute UI HTTP",daemon=True)
            self.thread.start()
            threading.Thread(target=self._control,name="SmartRoute UI lease",daemon=True).start()
            threading.Thread(target=self._parent_watch,name="SmartRoute owner monitor",daemon=True).start()
            return self
        except BaseException:
            self.close()
            raise

    def close(self):
        self.service.shutdown.set()
        if self.thread and self.thread.is_alive():self.thread.join(timeout=1)
        if self.server:self.server.server_close()
        if not self.service.retired and not self.service.exit_sent and owner_alive(self.client.owner_handle):
            # Owner independently determines whether this exact lease is active;
            # a retired/candidate close can never stop another UI's owner.
            def notify_close():
                try:self.service.request("close")
                except Exception:pass
            closer=threading.Thread(target=notify_close,name="SmartRoute UI close",daemon=True)
            closer.start();closer.join(timeout=2)
        if self.cache_session is not None:
            try:cleanup_webview_session(self.root,self.cache_session,self.cache_identity)
            except Exception:pass
            self.cache_session=None;self.cache_identity=None
        self.client.close()

    def __exit__(self,*exc):self.close()


def run_ui_child():
    # Private role must authenticate inherited handles before touching data or
    # starting a browser/HTTP server. No data lock or Service is ever created.
    if os.name!="nt" or not getattr(sys,"frozen",False):return 40
    client=None
    deadline=startup_deadline()
    try:
        client=PeerClient(*inherited_streams())
        client.bootstrap(APP_VERSION,sys.executable)
        deadline.set()
        if not webview2_available():return 41
        import webview
        root=resolve_data_root(sys.executable,True,legacy_root())
        with ChildRuntime(root,client) as runtime:
            run_window(runtime,webview)
        client=None
        return 0
    except Exception:
        # Parent detects exact process death/pipe EOF; no candidate error dialog
        # may keep the verified update waiting forever.
        return 42
    finally:
        deadline.set()
        if client:
            try:client.close()
            except Exception:pass


def frozen_self_test():
    """Headless, offline bundle check: no server, GUI, data or core creation."""
    if os.name!="nt" or not getattr(sys,"frozen",False):return 10
    try:
        if sys.version_info[:2]!=(3,12):return 11
        manifest=json.loads((ROOT/"SmartRoute-release.json").read_text(encoding="utf-8"))
        if manifest!={"schema":1,"layout":"portable","version":APP_VERSION,"python":"3.12","arch":"x64"}:return 12
        live=json.loads((ROOT/"SmartRoute-live-ui.json").read_text(encoding="utf-8"))
        if live!={"schema":1,"layout":"session-owner","ui_version":APP_VERSION,"session_protocol":1,"owner_api":1,"ui_only_compatible":True}:return 17
        if not (ROOT/"third_party_notices"/"THIRD_PARTY_NOTICES.txt").is_file():return 13
        for name in ("index.html","app.js","style.css"):
            text=(ROOT/"web"/name).read_text(encoding="utf-8")
            if not text.strip():return 14
        if f"SmartRoute {APP_VERSION}" not in (ROOT/"web"/"index.html").read_text(encoding="utf-8"):return 15
    except Exception:return 16
    try:
        import yaml
        if importlib.metadata.version("PyYAML")!="6.0.5" or yaml.safe_load("fixture: true")!={"fixture":True}:return 20
    except Exception:return 21
    try:
        import webview
        if importlib.metadata.version("pywebview")!="6.2.1":return 22
        import clr
        # Directly import EdgeChromium's managed SDK bridge, never initialize
        # WinForms/IE fallback or create a WebView. WinForms module is collected
        # and discoverable, and normal startup checks the installed OS Runtime.
        if importlib.util.find_spec("webview.platforms.winforms") is None:return 23
        from webview.platforms import edgechromium
        from webview.util import interop_dll_path
        if edgechromium.renderer!="edgechromium":return 24
        for arch in ("win-x64","win-x86","win-arm64"):
            if not (Path(interop_dll_path(arch))/"WebView2Loader.dll").is_file():return 25
    except Exception:return 26
    try:
        from h2.connection import H2Connection
        for name,pin in {"h2":"4.4.1","hpack":"4.2.0","hyperframe":"6.2.1"}.items():
            if importlib.metadata.version(name)!=pin:return 27
        h2=H2Connection();h2.initiate_connection()
        if not h2.data_to_send().startswith(b"PRI * HTTP/2.0"):return 28
    except Exception:return 29
    return 0


def _confirm_update_acl_repair(already_elevated=False):
    try:
        return ctypes.windll.user32.MessageBoxW(None,"Windows ограничила чтение файлов обновления после запуска с повышенными правами. Восстановить только чтение/запуск проверенных ZIP и версий для текущего пользователя? "+("" if already_elevated else "Потребуется UAC. ")+"Настройки, подписки, история и сеть не изменяются. Если приложение уже работает, закройте его самостоятельно.","SmartRoute — доступ к обновлениям",0x34)==6
    except Exception:return False

def _repair_update_child(args):
    """Never enter LocalRuntime or start any owned core in this process."""
    try:
        if not getattr(sys,"frozen",False):raise StartupError("Восстановление доступно только в portable SmartRoute.exe.")
        root=resolve_data_root(sys.executable,True,legacy_root())
        verify_update_acl_repair_child(root,args)
        with instance_lock(root,wait_seconds=0,repair_update=True):
            repair_update_access(root);validate_data_root(root)
        return 0
    except (StartupError,PortableError,ElevationError,UpdateError,UpdateAccessError) as e:show_error(str(e));return 1
    except Exception:show_error("Не удалось безопасно восстановить доступ к обновлениям. Данные не удалены.");return 1

def main() -> int:
    if sys.argv[1:]==[TEST_ROLE]:return serve_self_test(APP_VERSION)
    if sys.argv[1:]==[ROLE]:return run_ui_child()
    if ROLE in sys.argv[1:] or TEST_ROLE in sys.argv[1:]:return 40
    if "--self-test" in sys.argv[1:]:return frozen_self_test()
    if "--repair-update-access" in sys.argv[1:]:
        if os.name!="nt" or len(sys.argv)!=4 or sys.argv[1]!="--repair-update-access":return 1
        return _repair_update_child(sys.argv[2:])
    if os.name != "nt":
        show_error("SmartRoute Desktop предназначен для Windows.")
        return 1
    try:
        if not webview2_available():
            raise StartupError(
                "В Windows не найден Microsoft Edge WebView2 Runtime. Установи официальный Evergreen Runtime "
                "для своего компьютера и снова запусти SmartRoute. Обычная вкладка браузера не открывается. "
                f"Ссылка: {RUNTIME_URL}"
            )
        try:
            import webview
        except Exception:
            if getattr(sys,"frozen",False):raise StartupError("В portable-сборке отсутствует оконная библиотека. Распакуй архив релиза заново; Python и Setup не требуются.") from None
            raise StartupError("Оконная библиотека не установлена. Запусти Setup.cmd и затем Start.cmd.") from None
        legacy=legacy_root()
        frozen=bool(getattr(sys,"frozen",False))
        root=resolve_data_root(sys.executable if frozen else __file__,frozen,legacy)
        elevation_child="--elevated-restart" in sys.argv[1:]
        if elevation_child:
            if not frozen or len(sys.argv)!=5 or sys.argv[1]!="--elevated-restart":raise StartupError("Некорректный перезапуск SmartRoute.")
            await_parent(root,sys.argv[2:])
        repaired=False
        try:validate_data_root(root)
        except PortableError as e:
            if not frozen or elevation_child or current_admin() or e.section!="updates" or not _confirm_update_acl_repair():raise
            request_update_acl_repair(root);validate_data_root(root);repaired=True
        # Old root launchers validate data before following the new pointer.
        # Offer recovery from the first elevated launch of the fixed build,
        # without requiring the user to replace their root launcher or stop
        # another instance. Declining leaves the old artifacts untouched.
        if frozen and current_admin() and (root/"updates").is_dir():
            try:
                with instance_lock(root,wait_seconds=0,repair_update=True):
                    try:needed=protected_update_artifacts(root)
                    except UpdateAccessError:needed=False # no positive linked-token denial evidence
                    if needed and _confirm_update_acl_repair(already_elevated=True):
                        repair_update_access(root);validate_data_root(root);repaired=True
            except (UpdateAccessError,UpdateError,PortableError) as e:
                show_error(str(e))
        if not elevation_child and "--rollback" not in sys.argv[1:]:
            try:
                redirect=current_launcher(root,APP_VERSION)
                if redirect:
                    open_launcher(redirect)
                    return 0
            except UpdateError as exc:
                if frozen and not repaired and not current_admin() and exc.code=="update_access" and _confirm_update_acl_repair():
                    request_update_acl_repair(root);validate_data_root(root)
                    redirect=current_launcher(root,APP_VERSION)
                    if redirect:open_launcher(redirect);return 0
                else:raise StartupError(str(exc)+" Запусти прежний SmartRoute.exe с параметром --rollback (или Rollback.cmd в исходной сборке).") from None
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SmartRoute.Desktop")
        except Exception:
            pass
        with LocalRuntime(root,portable=True,legacy=legacy,http=not frozen) as runtime:
            closed_service=runtime.service
            if frozen:
                owner=SessionOwner(closed_service, APP_VERSION)
                runtime.session_owner=owner
                # Keep a bounded exit watchdog with the actual Job owner,
                # not just the replaceable WebView child.
                def owner_watchdog():
                    closed_service.shutdown.wait()
                    timeout=120 if getattr(closed_service,"_tun_before",None) is not None or closed_service.tun.get("active") else 35
                    time.sleep(timeout)
                    os._exit(1)
                threading.Thread(target=owner_watchdog,name="SmartRoute owner exit watchdog",daemon=True).start()
                try:
                    owner.start(Path(sys.executable).resolve(strict=True))
                    owner.run()
                finally:owner.close()
            else:
                run_window(runtime, webview)
            launch_path=closed_service.updater.launch_path
        # Normal native close has now performed graceful owned-core cleanup.
        # If cleanup could not be verified, do not claim a restored network
        # or launch an update over an uncertain prior system session.
        cleanup_ok=bool(runtime.last_close_result and runtime.last_close_result.get("stopped")) and closed_service.tun.get("cleanup")!="uncertain" and not closed_service.core.running and not closed_service.core.bridge.running
        # A narrowly authorized same-user admin handoff can preserve the
        # regular recovery marker for read-only preflight; it does not assert
        # network restoration, launch an update, or activate system capture.
        recovery_handoff_ok=bool(runtime.elevation_handoff and runtime.elevation_recovery and launch_path is None and runtime.last_close_result and runtime.last_close_result.get("stopped") and closed_service._elevation_recovery_allowed())
        if runtime.elevation_handoff:
            try:runtime.elevation_handoff.finish(cleanup_ok or recovery_handoff_ok)
            except Exception:
                cleanup_ok=False;recovery_handoff_ok=False
            runtime.elevation_handoff=None
        if recovery_handoff_ok:return 0
        if not cleanup_ok:
            show_error("SmartRoute закрывается, но не удалось подтвердить остановку собственных ядер или восстановление сети. Проверьте подключения Windows; перед новым TUN при необходимости перезагрузите компьютер.")
            return 1
        # The previous LocalRuntime (including the instance lock and own Mihomo
        # process) is now closed. Only the explicit verified update can launch.
        if launch_path:
            try:
                redirect=current_launcher(root,APP_VERSION)
                if redirect!=launch_path:raise UpdateError("unsafe_pointer","Указатель новой версии не совпадает с проверенным обновлением.")
                open_launcher(redirect)
            except Exception:
                raise StartupError("Новая версия подготовлена, но её запуск не удался. Открой SmartRoute снова или запусти прежний SmartRoute.exe с параметром --rollback (Rollback.cmd в исходной сборке).") from None
        return 0
    except (StartupError,PortableError,ElevationError,IPCError) as exc:
        show_error(str(exc))
    except Exception:
        # No tracebacks containing subscription endpoints, credentials or paths.
        show_error(
            "Не удалось открыть SmartRoute. Проверь, что предыдущая версия закрыта, WebView2 установлен, "
            "а папка SmartRoute доступна для записи. Если ранее был включён системный TUN, проверь состояние сети Windows."
        )
    return 1


if __name__ == "__main__":
    code=main()
    # The native runtime already performed its bounded shutdown/lock release
    # and any requested relaunch. Avoid lingering in managed GUI threads.
    if os.name=="nt" and getattr(sys,"frozen",False):os._exit(code)
    raise SystemExit(code)

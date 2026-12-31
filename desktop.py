"""Native Windows entry point for SmartRoute.

Both the embedded WebView2 window and the localhost HTTP service belong to this
process. There is no separate backend process to leave running when the window
closes; the service's existing Core.stop/Windows Job Object handles Mihomo.
"""
from __future__ import annotations

import contextlib
import ctypes
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import secrets
import sys
import threading
import time

from app import Handler, Server, Service, free_port, APP_VERSION, ROOT
from portable import PortableError, legacy_root, resolve_data_root, prepare_data_root, migration_message, validate_data_root, check_data_access, create_webview_session, cleanup_webview_session
from updater import current_launcher, open_launcher, UpdateError
from elevation import ParentHandoff,await_parent,ElevationError,admin as current_admin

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
def instance_lock(root: Path, wait_seconds: float = 0):
    """Use the same OS byte-lock and never remove a live instance lock."""
    validate_data_root(root)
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

    def __init__(self, root: Path, port: int = 18900, dev: bool = False, core=None,portable=False,legacy=None):
        self.root = root
        self.port = port
        self.dev = dev
        self.core = core
        self.portable=portable
        self.legacy=legacy
        self.lock = None
        self.service = None
        self.server = None
        self.thread = None
        self.last_close_result = None
        self.elevation_handoff = None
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
                if service.shutdown.is_set() or service.stop_requested.is_set() or service.tun["active"] or service._tun_before is not None or service.tun["cleanup"]=="uncertain":
                    raise ElevationError("failed","Перезапуск отменён: приложение завершает работу или TUN не остановлен.")
                if not service._stop_owned():
                    raise ElevationError("failed","Не удалось подтвердить остановку собственных ядер. Перезапуск отменён.")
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
        if not confirm_native_exit(window,runtime.service):return False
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


def frozen_self_test():
    """Headless, offline bundle check: no server, GUI, data or core creation."""
    if os.name!="nt" or not getattr(sys,"frozen",False):return 10
    try:
        if sys.version_info[:2]!=(3,12):return 11
        manifest=json.loads((ROOT/"SmartRoute-release.json").read_text(encoding="utf-8"))
        if manifest!={"schema":1,"layout":"portable","version":APP_VERSION,"python":"3.12","arch":"x64"}:return 12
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


def main() -> int:
    if "--self-test" in sys.argv[1:]:return frozen_self_test()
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
        validate_data_root(root)
        if not elevation_child and "--rollback" not in sys.argv[1:]:
            try:
                redirect=current_launcher(root,APP_VERSION)
                if redirect:
                    open_launcher(redirect)
                    return 0
            except UpdateError as exc:
                raise StartupError(str(exc)+" Запусти прежний SmartRoute.exe с параметром --rollback (или Rollback.cmd в исходной сборке).") from None
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SmartRoute.Desktop")
        except Exception:
            pass
        with LocalRuntime(root,portable=True,legacy=legacy) as runtime:
            closed_service=runtime.service
            run_window(runtime, webview)
            launch_path=closed_service.updater.launch_path
        # Normal native close has now performed graceful owned-core cleanup.
        # If cleanup could not be verified, do not claim a restored network
        # or launch an update over an uncertain prior system session.
        cleanup_ok=bool(runtime.last_close_result and runtime.last_close_result.get("stopped")) and closed_service.tun.get("cleanup")!="uncertain" and not closed_service.core.running and not closed_service.core.bridge.running
        if runtime.elevation_handoff:
            try:runtime.elevation_handoff.finish(cleanup_ok)
            except Exception:
                cleanup_ok=False
            runtime.elevation_handoff=None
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
    except (StartupError,PortableError,ElevationError) as exc:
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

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

from app import Handler, Server, Service, free_port, APP_VERSION, ROOT
from portable import PortableError, legacy_root, resolve_data_root, prepare_data_root, migration_message, validate_data_root
from updater import current_launcher, open_launcher, UpdateError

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
def instance_lock(root: Path):
    """Use the SAME byte-lock as app.py to reject a concurrently running 0.1.0."""
    validate_data_root(root)
    root.mkdir(parents=True, exist_ok=True)
    file = (root / "instance.lock").open("a+b")
    try:
        try:
            if os.name == "nt":
                import msvcrt
                file.seek(0, os.SEEK_END)
                if file.tell() == 0:
                    file.write(b"0")
                    file.flush()
                file.seek(0)
                msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise StartupError(
                "SmartRoute уже запущен. Нажми «Выход» в предыдущем SmartRoute или закрой его старое консольное окно, "
                "затем снова открой Start.cmd. Действующий VPN-клиент закрывать не нужно."
            ) from None
        yield
    finally:
        file.close()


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
        lock = instance_lock(self.root)
        lock.__enter__()
        self.lock = lock
        try:
            report=prepare_data_root(self.root,self.legacy,self.dev) if self.portable else None
            self.service = Service(self.root, self.dev, self.core)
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
                    self.service.close()
            finally:
                if self.lock is not None:
                    self.lock.__exit__(None, None, None)
                self.thread = self.server = self.service = self.lock = None

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()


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

    def verify_renderer(renderer):
        selected["renderer"] = renderer
        # The initialized event rejects window creation if a modern renderer
        # cannot load, even if pywebview otherwise attempts a legacy fallback.
        return renderer == "edgechromium"

    window.events.initialized += verify_renderer

    def on_closed():
        closed.set()
        shutdown_event.set()

    window.events.closed += on_closed

    def close_on_exit():
        # Handles the explicit Exit button in the UI and backend shutdown.
        shutdown_event.wait()
        if closed.is_set():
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
    webview.start(gui="edgechromium", debug=False, http_server=False, private_mode=True, storage_path=str(runtime.root/"webview"))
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
        if "--rollback" not in sys.argv[1:]:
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
            run_window(runtime, webview)
            launch_path=runtime.service.updater.launch_path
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
    except (StartupError,PortableError) as exc:
        show_error(str(exc))
    except Exception:
        # No tracebacks containing subscription endpoints, credentials or paths.
        show_error(
            "Не удалось открыть SmartRoute. Проверь, что предыдущая версия закрыта, WebView2 установлен, "
            "а папка SmartRoute доступна для записи. Системные параметры сети не изменялись."
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

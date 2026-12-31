"""Portable lifecycle tests for the Windows desktop launcher (no native GUI)."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.request
import urllib.error

from desktop import LocalRuntime, StartupError, instance_lock, run_window, webview2_available


class Registry:
    HKEY_CURRENT_USER = 1
    HKEY_LOCAL_MACHINE = 2
    KEY_READ = 0x20019
    KEY_WOW64_32KEY = 0x200
    KEY_WOW64_64KEY = 0x100
    REG_SZ = 1

    def __init__(self, value=None, hive=HKEY_LOCAL_MACHINE):
        self.value = value
        self.hive = hive

    def OpenKey(self, hive, path, reserved, flags):
        if hive != self.hive or self.value is None:
            raise OSError()
        return self

    def QueryValueEx(self, key, value):
        return self.value, self.REG_SZ

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


class FakeEvent:
    def __init__(self):
        self.callbacks = []

    def __iadd__(self, callback):
        self.callbacks.append(callback)
        return self

    def call(self, *args):
        return [cb(*args) for cb in self.callbacks]


class FakeWebview:
    def __init__(self, renderer="edgechromium", exit_from_ui=None):
        self.renderer = renderer
        self.exit_from_ui = exit_from_ui
        self.events = type("Events", (), {"initialized": FakeEvent(), "closing": FakeEvent(), "closed": FakeEvent(), "shown": FakeEvent()})()
        self.closed = False
        self.closed_event = threading.Event()
        self.cfg = None
        self.settings = {"ALLOW_DOWNLOADS": False}

    def create_window(self, title, **kwargs):
        self.cfg = kwargs
        return self

    def destroy(self):
        if False in self.events.closing.call():return False
        self.closed = True
        self.events.closed.call()
        self.closed_event.set()
        return True

    def start(self, **kwargs):
        self.opts = kwargs
        if False in self.events.initialized.call(self.renderer):
            return
        self.events.shown.call()
        if self.exit_from_ui:
            self.exit_from_ui()
            assert self.closed_event.wait(2), "UI exit did not destroy the window"
        else:
            self.destroy()


class DesktopTests(unittest.TestCase):
    def test_detect_webview2_registry(self):
        self.assertFalse(webview2_available(Registry()))
        self.assertFalse(webview2_available(Registry("0.0.0.0")))
        self.assertFalse(webview2_available(Registry("invalid")))
        self.assertTrue(webview2_available(Registry("133.0.1.3")))
        self.assertTrue(webview2_available(Registry("133.0.1.3", Registry.HKEY_CURRENT_USER)))

    def test_lock_excludes_original_app_and_is_reusable(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with instance_lock(root):
                with self.assertRaises(StartupError):
                    with instance_lock(root):
                        pass
            with instance_lock(root):
                pass

    def test_loopback_service_and_window_lifecycle(self):
        # The real service is used in dev mode with temporary files. No system
        # proxy, no core, no provider subscription, and no Windows registry writes.
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with LocalRuntime(root, dev=True) as runtime:
                url = runtime.url
                token = runtime.server.token
                self.assertEqual(runtime.server.server_address[0], "127.0.0.1")
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(url, timeout=3) as reply:
                    self.assertEqual(reply.status, 200)
                with self.assertRaises(urllib.error.HTTPError) as e:
                    opener.open(url + "api/state", timeout=3)
                self.assertEqual(e.exception.code, 403)
                request = urllib.request.Request(url + "api/state", headers={"X-SmartRoute-Token": token})
                with opener.open(request, timeout=3) as reply:
                    self.assertIn("version", json.load(reply))
                service = runtime.service
                with patch.object(service.core, "stop", wraps=service.core.stop) as stop:
                    webview = FakeWebview()
                    run_window(runtime, webview)
                    self.assertTrue(webview.closed)
                    self.assertEqual(webview.opts["gui"], "edgechromium")
                    self.assertFalse(webview.opts["http_server"])
                    self.assertFalse(webview.opts["debug"])
                    self.assertTrue(webview.settings["ALLOW_DOWNLOADS"])
                    self.assertEqual(webview.cfg["url"], url)
                    self.assertNotIn("js_api", webview.cfg)
                    runtime.close()
                    stop.assert_called_once()
                self.assertTrue(service.shutdown.is_set())
            # After closing the window, the service lock is released.
            with instance_lock(root):
                pass

    def test_reject_legacy_renderer_and_release_lock(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(StartupError):
                with LocalRuntime(Path(d), dev=True) as runtime:
                    run_window(runtime, FakeWebview("mshtml"))
            with instance_lock(Path(d)):
                pass

    def test_ui_exit_closes_native_window(self):
        with tempfile.TemporaryDirectory() as d:
            with LocalRuntime(Path(d), dev=True) as runtime:
                def exit_button():
                    req = urllib.request.Request(runtime.url + "api/action", data=b'{"action":"exit"}', headers={"X-SmartRoute-Token": runtime.server.token, "Content-Type":"application/json"})
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    with opener.open(req, timeout=3) as reply:
                        self.assertEqual(reply.status, 200)
                webview = FakeWebview(exit_from_ui=exit_button)
                run_window(runtime, webview)
                self.assertTrue(webview.closed)
                self.assertTrue(runtime.service.shutdown.is_set())

    def test_native_close_cancel_then_confirm_preserves_core_until_close(self):
        with tempfile.TemporaryDirectory() as d:
            with LocalRuntime(Path(d), dev=True) as runtime:
                service=runtime.service
                webview=FakeWebview()
                def simulate_native(**kwargs):
                    webview.events.initialized.call("edgechromium");webview.events.shown.call()
                    self.assertFalse(webview.destroy())
                    self.assertFalse(webview.closed);self.assertFalse(service.shutdown.is_set())
                    self.assertTrue(webview.destroy())
                    self.assertTrue(service.shutdown.is_set());self.assertTrue(webview.closed)
                webview.start=simulate_native
                with patch("desktop.confirm_native_exit",side_effect=[False,True]) as confirm,patch.object(service.core,"stop",wraps=service.core.stop) as stop:
                    run_window(runtime,webview);self.assertEqual(confirm.call_count,2)
                    runtime.close();stop.assert_called_once()
    def test_explicit_exit_skips_duplicate_native_warning(self):
        with tempfile.TemporaryDirectory() as d:
            with LocalRuntime(Path(d), dev=True) as runtime:
                webview=FakeWebview(exit_from_ui=runtime.service.shutdown.set)
                with patch("desktop.confirm_native_exit") as confirm:
                    run_window(runtime,webview);confirm.assert_not_called();self.assertTrue(webview.closed)

    def test_api_exit_signal_stops_server(self):
        with tempfile.TemporaryDirectory() as d:
            with LocalRuntime(Path(d), dev=True) as runtime:
                req = urllib.request.Request(
                    runtime.url + "api/action", data=b'{"action":"exit"}',
                    headers={"X-SmartRoute-Token": runtime.server.token, "Content-Type":"application/json"}
                )
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(req, timeout=3) as reply:
                    self.assertEqual(reply.status, 200)
                self.assertTrue(runtime.service.shutdown.wait(2))


if __name__ == "__main__":
    unittest.main()

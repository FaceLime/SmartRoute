"""Install local Windows app dependencies, with YAML optional and wheel-only.

Run only using the project's own virtual environment (Setup.cmd does this).
The native WebView is required; JSON/URI/Base64 import needs no YAML module.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import platform
import subprocess
import sys

PYWEBVIEW = "6.2.1"
DOH_PINS = {"h2":"4.4.1","hpack":"4.2.0","hyperframe":"6.2.1"}
PYYAML = "6.0.5"
ROOT = Path(__file__).resolve().parent
PIP_ARGS = ["--isolated", "install", "--disable-pip-version-check", "--index-url", "https://pypi.org/simple"]


class Setup:
    def __init__(self, executable=None, prefix=None, root=ROOT, run=subprocess.run,
                 version_tag=None, emit=print):
        self.executable = str(executable or sys.executable)
        self.prefix = Path(prefix or sys.prefix)
        self.root = Path(root)
        self.run = run
        self.emit = emit
        self.version_tag = version_tag or f"{sys.implementation.cache_tag}|{sys.platform}|{platform.machine()}|PyYAML=={PYYAML}"
        self.marker = self.prefix / ".smartroute-yaml-wheel-skipped"

    def call(self, args, silent=False):
        kwargs = {"check": False}
        if silent:
            kwargs.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            return self.run([self.executable, *args], **kwargs).returncode == 0
        except OSError:
            return False

    def available(self, distribution, version, module):
        # Subprocess verifies the actual installed package and importability.
        code = ("from importlib.metadata import version; "
                f"assert version({distribution!r}) == {version!r}; import {module}")
        return self.call(["-c", code], silent=True)

    def ensure_pip(self):
        if self.call(["-m", "pip", "--version"], silent=True):
            return True
        self.emit("Repairing pip in the local virtual environment...")
        return self.call(["-m", "ensurepip", "--upgrade"]) and self.call(["-m", "pip", "--version"], silent=True)

    def ensure_webview(self):
        def ready():
            return self.available("pywebview", PYWEBVIEW, "webview") and all(self.available(name,pin,name) for name,pin in DOH_PINS.items())
        if ready():
            return True
        self.emit("Installing required native-window dependencies in the local .venv...")
        if not self.ensure_pip():
            return False
        return (self.call(["-m", "pip", *PIP_ARGS, "--only-binary=h2,hpack,hyperframe", "-r", str(self.root / "requirements-desktop.txt")]) and
                ready())

    def already_skipped(self):
        try:
            return self.marker.read_text(encoding="utf-8").strip() == self.version_tag
        except OSError:
            return False

    def remember_skip(self):
        try:
            self.marker.write_text(self.version_tag + "\n", encoding="utf-8")
        except OSError:
            pass

    def clear_skip(self):
        try:
            self.marker.unlink(missing_ok=True)
        except OSError:
            pass

    def optional_yaml(self, quiet=False):
        if self.available("PyYAML", PYYAML, "yaml"):
            self.clear_skip()
            return True
        if quiet and self.already_skipped():
            return False
        self.emit("Optional YAML support: checking for a compatible PyYAML wheel (no source builds)...")
        success = (self.ensure_pip() and
                   self.call(["-m", "pip", *PIP_ARGS, "--only-binary=:all:", "--no-deps", f"PyYAML=={PYYAML}"]) and
                   self.available("PyYAML", PYYAML, "yaml"))
        if success:
            self.clear_skip()
            self.emit("YAML support is available.")
            return True
        self.remember_skip()
        self.emit("YAML support is optional and was skipped: a compatible wheel is unavailable or PyPI is unreachable.")
        self.emit("SmartRoute can still import JSON, URI and Base64 subscriptions. Run Setup.cmd manually to retry YAML.")
        return False

    def execute(self, quiet=False):
        if not self.ensure_webview():
            self.emit("Required native-window or HTTPS DNS dependency installation failed. Retry Setup.cmd and verify Python/PyPI access.")
            return 1
        self.optional_yaml(quiet)
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quiet", action="store_true", help="Skip a previously unsuccessful optional wheel check")
    args = parser.parse_args()
    # Prevent accidental package installation to a system Python environment.
    if sys.version_info < (3, 10) or (sys.prefix == sys.base_prefix and not hasattr(sys, "real_prefix")):
        print("Run Setup.cmd: Python 3.10+ in the local .venv is required. No system Python packages were changed.")
        return 1
    return Setup().execute(args.quiet)


if __name__ == "__main__":
    raise SystemExit(main())

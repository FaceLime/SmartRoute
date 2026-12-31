"""Offline Windows setup regression: optional YAML wheel failure is non-fatal."""
from __future__ import annotations

import base64
import builtins
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from setup_deps import Setup, PYYAML, PYWEBVIEW, DOH_PINS
from routing import parse, UserError


class FakePip:
    def __init__(self, webview=False, yaml=False, yaml_wheel=False, pip=True, fatal=False):
        self.webview=webview
        self.doh=webview
        self.yaml=yaml
        self.yaml_wheel=yaml_wheel
        self.pip=pip
        self.fatal=fatal
        self.calls=[]
    def __call__(self, args, **kwargs):
        self.calls.append(args)
        if args[1]=="-c":
            text=args[2]
            status=self.webview if "pywebview" in text else self.yaml if "PyYAML" in text else self.doh
            return type("Result",(),{"returncode":0 if status else 1})()
        if args[1:]==["-m","pip","--version"]:
            return type("Result",(),{"returncode":0 if self.pip else 1})()
        if args[1:]==["-m","ensurepip","--upgrade"]:
            self.pip=True
            return type("Result",(),{"returncode":0})()
        if args[1:3]==["-m","pip"]:
            if f"PyYAML=={PYYAML}" in args:
                self.yaml=self.yaml_wheel
                return type("Result",(),{"returncode":0 if self.yaml else 1})()
            self.webview=not self.fatal
            self.doh=not self.fatal
            return type("Result",(),{"returncode":0 if self.webview else 1})()
        raise AssertionError(f"unrecognized command: {args}")
    def optional_installs(self):
        return [c for c in self.calls if f"PyYAML=={PYYAML}" in c]
    def required_installs(self):
        return [c for c in self.calls if "-r" in c]


class SetupTests(unittest.TestCase):
    def make(self,prefix,runner,tag="cp315-win-amd64"):
        return Setup(executable="fixture-venv-python",prefix=prefix,run=runner,version_tag=tag,emit=lambda _:None)

    def test_cp315_missing_yaml_wheel_native_setup_still_succeeds(self):
        with tempfile.TemporaryDirectory() as d:
            runner=FakePip(yaml_wheel=False)
            setup=self.make(d,runner)
            self.assertEqual(setup.execute(quiet=True),0)
            self.assertTrue(runner.webview)
            self.assertFalse(runner.yaml)
            self.assertTrue(setup.marker.exists())
            self.assertEqual(len(runner.required_installs()),1)
            self.assertEqual(len(runner.optional_installs()),1)
            self.assertIn("--only-binary=:all:",runner.optional_installs()[0])
            self.assertIn("--no-deps",runner.optional_installs()[0])
            self.assertEqual(runner.required_installs()[0][0],"fixture-venv-python")
            # Failed optional attempt is remembered per interpreter, not mandatory.
            self.assertEqual(setup.execute(quiet=True),0)
            self.assertEqual(len(runner.optional_installs()),1)
            self.assertEqual(len(runner.required_installs()),1)

    def test_manual_retry_installs_new_pinned_wheel(self):
        with tempfile.TemporaryDirectory() as d:
            runner=FakePip(webview=True,yaml_wheel=False)
            setup=self.make(d,runner)
            self.assertEqual(setup.execute(quiet=True),0)
            runner.yaml_wheel=True
            self.assertEqual(setup.execute(quiet=False),0)
            self.assertTrue(runner.yaml)
            self.assertEqual(len(runner.optional_installs()),2)
            self.assertFalse(setup.marker.exists())
            self.assertEqual(PYYAML,"6.0.5")

    def test_interpreter_change_retries_and_pip_repair_is_local(self):
        with tempfile.TemporaryDirectory() as d:
            runner=FakePip(pip=False)
            setup=self.make(d,runner)
            self.assertEqual(setup.execute(quiet=True),0)
            self.assertTrue(any(c[1:]==["-m","ensurepip","--upgrade"] for c in runner.calls))
            runner.yaml_wheel=True
            changed=self.make(d,runner,tag="cp312-win-amd64")
            self.assertEqual(changed.execute(quiet=True),0)
            self.assertTrue(runner.yaml)
            self.assertEqual(len(runner.optional_installs()),2)

    def test_existing_webview_repairs_missing_doh(self):
        with tempfile.TemporaryDirectory() as d:
            runner=FakePip(webview=True,yaml=True);runner.doh=False
            self.assertEqual(self.make(d,runner).execute(quiet=True),0)
            self.assertTrue(runner.doh)
            self.assertEqual(len(runner.required_installs()),1)

    def test_required_dependency_failure_is_fatal(self):
        with tempfile.TemporaryDirectory() as d:
            runner=FakePip(fatal=True)
            self.assertEqual(self.make(d,runner).execute(quiet=True),1)
            self.assertFalse(runner.optional_installs())

    def test_requirements_mandatory_native_window_and_doh(self):
        root=Path(__file__).resolve().parents[1]
        self.assertEqual((root/"requirements-desktop.txt").read_text().split(),[f"pywebview=={PYWEBVIEW}",*(f"{key}=={value}" for key,value in DOH_PINS.items())])
        setup=(root/"Setup.cmd").read_text()
        self.assertIn('if exist ".venv\\Scripts\\python.exe" goto check',setup)
        self.assertIn("3.12 3.13 3.14",setup)
        self.assertIn("setup_deps.py",setup)
        self.assertNotIn("--clear",setup)
        self.assertNotIn("rmdir ",setup.lower())


class OptionalYamlImportTests(unittest.TestCase):
    def test_without_yaml_json_uri_and_base64_work(self):
        genuine=builtins.__import__
        def block_yaml(name,*args,**kwargs):
            if name=="yaml" or name.startswith("yaml."):raise ImportError("fixture wheel missing")
            return genuine(name,*args,**kwargs)
        uri="vless://00000000-0000-4000-8000-000000000001@example.invalid:443?security=tls&type=ws&path=%2Ftest#Fixture"
        with patch("builtins.__import__",side_effect=block_yaml):
            self.assertEqual(len(parse(uri)[0]),1)
            self.assertEqual(len(parse(base64.b64encode(uri.encode()).decode())[0]),1)
            self.assertEqual(len(parse(json.dumps({"proxies":[{"name":"Fixture","type":"http","server":"127.0.0.1","port":19899}]}))[0]),1)
            with self.assertRaises(UserError) as ctx:parse("proxies:\n - name: test\n   type: http\n")
            self.assertIn("PyYAML",str(ctx.exception))
            self.assertIn("Setup.cmd",str(ctx.exception))
            self.assertIn("JSON",str(ctx.exception))


if __name__=="__main__":unittest.main()

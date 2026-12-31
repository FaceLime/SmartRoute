"""Regression tests for backend workflow, additive SQLite migration and export privacy."""
import json, os, re, sqlite3, subprocess, sys, tempfile, threading, time, unittest, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app import Service, Store, Server, Handler, APP_VERSION
from routing import META, initial, normalize
from engine import Core

class MigrationTests(unittest.TestCase):
    def test_existing_sqlite_and_vault_migrate_additively(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);db=sqlite3.connect(root/"history.sqlite3")
            db.executescript("CREATE TABLE probes(t REAL,g TEXT,n TEXT,status TEXT,delay INTEGER);CREATE TABLE events(t REAL,msg TEXT);")
            db.execute("INSERT INTO probes VALUES(?,?,?,?,?)",(time.time(),"store","DIRECT","ok",30));db.commit();db.close()
            state=initial();state["settings"]["timeout"]=7
            (root/"settings.dpapi").write_text(json.dumps(state),encoding="utf-8")
            s=Store(root,dev=True)
            self.assertEqual(s.state["settings"]["timeout"],7)
            h=s.hist("store","DIRECT")[0];self.assertEqual(h["delay"],30);self.assertIsNone(h["reason"])
            s.record("store","DIRECT","uncertain",42,"http_access_or_rate_limit",429)
            self.assertEqual(s.hist("store","DIRECT")[0]["http_code"],429)
            s.db.close()
    def test_sanitized_export_and_api_token(self):
        with tempfile.TemporaryDirectory() as d:
            s=Service(d,dev=True);http=Server(("127.0.0.1",0),Handler)
            http.service=s;http.token="secret-api-token"
            thread=threading.Thread(target=http.serve_forever,daemon=True);thread.start()
            try:
                secret="very-private-password";uid="00000000-0000-4000-8000-000000000001"
                node=normalize({"name":"Private custom label","type":"vless","server":"private.example","port":443,"uuid":uid,"tls":True})
                s.st["subs"]=[{"id":"PRIVATE-SUB","name":"Secret subscription name","url":"https://private.example/"+secret,"nodes":[node],"report":{"format":"Base64 URI","accepted":1,"rejected":50,"reasons":{"неподдерживаемые параметры":50}},"expiry":None,"updated":time.time(),"auto":False}]
                s.store.event("legacy exception may mention "+secret)
                s.store.diagnostic("route_probe","fail",group="opencode",node=node["id"],reason="network_timeout",http_code=None)
                url=f"http://127.0.0.1:{http.server_port}/api/diagnostics"
                op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with self.assertRaises(urllib.error.HTTPError) as ctx:op.open(url)
                self.assertEqual(ctx.exception.code,403)
                payload=op.open(urllib.request.Request(url,headers={"X-SmartRoute-Token":http.token})).read().decode()
                for banned in (secret,uid,"private.example","Private custom label","Secret subscription name","PRIVATE-SUB",http.token):self.assertNotIn(banned,payload)
                report=json.loads(payload)
                self.assertEqual(report["version"],APP_VERSION)
                self.assertEqual(report["subscriptions"][0]["reasons"]["неподдерживаемые параметры"],50)
                self.assertEqual(report["diagnostic_events"][0]["reason"],"network_timeout")
            finally:http.shutdown();http.server_close();s.close()

class ApplySaveTests(unittest.TestCase):
    def test_apply_and_rollback_while_stopped_never_launch(self):
        with tempfile.TemporaryDirectory() as d:
            s=Service(d,dev=True)
            try:
                s.action("rule",{"type":"DOMAIN","value":"fixture.example","group":"default","priority":100,"enabled":True})
                with patch.object(s.core,"start") as start, patch.object(s.core,"validate") as validate:
                    s.action("apply_config",{})
                    s.worker.join(5)
                    self.assertFalse(s.core.running)
                    self.assertIsNone(s.active)
                    self.assertFalse(s.state()["active_count"])
                    self.assertEqual(s.result_status,"ok")
                    start.assert_not_called();validate.assert_not_called()
                    import copy
                    s.st["last_good"]={k:copy.deepcopy(s.st[k]) for k in ("subs","groups","rules","settings")}
                    rule=s.st["rules"][0]
                    s.action("delete_rule",{"id":rule["id"]})
                    s.action("rollback",{})
                    s.worker.join(5)
                    self.assertEqual(s.st["rules"],[rule])
                    self.assertFalse(s.core.running)
                    self.assertIsNone(s.active)
                    start.assert_not_called();validate.assert_not_called()
            finally:s.close()

class ExitResponseTests(unittest.TestCase):
    def test_exit_acknowledgement_received_before_process_shutdown(self):
        root=Path(__file__).resolve().parents[1]
        # Exercise process teardown, not only a live in-process HTTP server.
        for _ in range(8):
            with tempfile.TemporaryDirectory() as d:
                p=subprocess.Popen([sys.executable,str(root/"app.py"),"--dev","--data",d,"--no-browser"],stdout=subprocess.PIPE,text=True)
                try:
                    url=re.search(r"http://127\.0\.0\.1:\d+/",p.stdout.readline()).group()
                    op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    token=re.search(r'name="smart-token" content="([^"]+)"',op.open(url,timeout=5).read().decode()).group(1)
                    req=urllib.request.Request(url+"api/action",data=b'{"action":"exit"}',headers={"X-SmartRoute-Token":token,"Content-Type":"application/json"})
                    with op.open(req,timeout=5) as response:self.assertEqual(json.load(response),{"ok":True})
                    self.assertEqual(p.wait(timeout=5),0)
                finally:
                    if p.poll() is None:p.terminate();p.wait(timeout=5)
                    p.stdout.close()

class LocalProxy(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def do_GET(self):self.send_response(429 if "limited" in self.path else 204);self.end_headers()
    def do_CONNECT(self):
        self.send_response(200,"Connection established");self.end_headers();self.wfile.flush()
        self.connection.settimeout(3)
        try:
            self.rfile.readline()
            while self.rfile.readline() not in (b"\r\n",b"\n",b""):pass
            self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");self.wfile.flush()
        except OSError:pass

@unittest.skipUnless(os.environ.get("SMARTROUTE_TEST_CORE"),"official test core required")
class WorkflowTests(unittest.TestCase):
    def test_import_while_running_then_explicit_apply_and_check_activate(self):
        with tempfile.TemporaryDirectory() as d:
            fixture=ThreadingHTTPServer(("127.0.0.1",0),LocalProxy)
            threading.Thread(target=fixture.serve_forever,daemon=True).start()
            s=Service(d,dev=True,exe=os.environ["SMARTROUTE_TEST_CORE"])
            try:
                s.apply()
                s.import_sub({"name":"Local fixture","text":json.dumps({"proxies":[{"name":"Local fixture","type":"http","server":"127.0.0.1","port":fixture.server_port}]})})
                state=s.state();n=next(iter(state["nodes"]));g=next(g for g in state["groups"] if g["id"]=="opencode")
                self.assertTrue(state["pending"]);self.assertEqual(state["active_count"],0)
                self.assertIn(n,g["options"]);self.assertNotIn(n,g["applied_options"]);self.assertEqual(g["route_status"],"no_route")
                s.apply()
                state=s.state();g=next(g for g in state["groups"] if g["id"]=="opencode")
                self.assertFalse(state["pending"]);self.assertEqual(state["active_count"],1);self.assertIn(n,g["applied_options"])
                self.assertFalse(s.st["settings"]["auto"])
                fake=tuple(["opencode","OpenCode","http://test.invalid/","204","vpn",["test.invalid"]])
                with patch.dict(META,{"opencode":fake}):
                    s.check("opencode",True)
                    self.assertEqual(s.routes()["opencode"],"REJECT")
                    self.assertEqual(s.progress["ok"],1)
                    self.assertEqual(s.store.hist("opencode",n)[0]["http_code"],204)
                    s.check("opencode",True,activate=True)
                self.assertEqual(s.routes()["opencode"],n);self.assertEqual(s.progress["selected"],1)
                self.assertEqual(s.routes()["community"],"DIRECT")
                self.assertEqual(s.routes()["youtube"],"REJECT")
                state=s.state();g=next(g for g in state["groups"] if g["id"]=="opencode")
                self.assertEqual(g["route_status"],"healthy");self.assertFalse(state["settings"]["auto"])
                self.assertEqual(s.core.probe_detail("DIRECT",f"http://127.0.0.1:{fixture.server_port}/limited","204",2)["reason"],"http_access_or_rate_limit")
            finally:s.close();fixture.shutdown();fixture.server_close()
    def test_core_invalid_node_error_never_echoes_credentials(self):
        with tempfile.TemporaryDirectory() as d:
            s=Service(d,dev=True,exe=os.environ["SMARTROUTE_TEST_CORE"])
            try:
                n={"id":"N-12345678901234567890","label":"Private","config":{"name":"N-12345678901234567890","type":"ss","server":"private.example","port":443,"cipher":"invalid-cipher","password":"SUPERSECRET"}}
                s.st["subs"]=[{"nodes":[n]}]
                with self.assertRaises(Exception) as ctx:s.apply()
                self.assertNotIn("SUPERSECRET",str(ctx.exception))
                self.assertNotIn("private.example",str(ctx.exception))
                self.assertIsNotNone(s.core_error)
                exported=json.dumps(s.diagnostics())
                self.assertNotIn("SUPERSECRET",exported);self.assertNotIn("private.example",exported)
            finally:s.close()

if __name__=="__main__":unittest.main()

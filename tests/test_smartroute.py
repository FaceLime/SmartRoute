import copy, importlib.util, json, os, subprocess, sys, tempfile, threading, time, unittest, urllib.request, urllib.error
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from routing import *
from engine import *
from app import Service

FAKE={"name":"Finland test","type":"vless","server":"example.invalid","port":443,"uuid":"00000000-0000-4000-8000-000000000001","tls":True,"network":"ws","ws-opts":{"path":"/test","headers":{"Host":"example.invalid"}}}
def sn():
    st=initial();nodes,report=parse(json.dumps({"proxies":[FAKE,FAKE]}))
    st["subs"]=[{"id":"test","name":"Fixture","nodes":nodes,"report":report}]
    return st
def hist(s,d=50,n=3):return [{"status":s,"delay":d,"t":time.time()} for _ in range(n)]
class ParserTests(unittest.TestCase):
    def test_clash_dedup(self):
        n,r=parse(json.dumps({"proxies":[FAKE,FAKE],"tun":{"enable":True},"external-controller":"0.0.0.0:9090"}))
        self.assertEqual(len(n),1);self.assertEqual(r["duplicates"],1);self.assertNotIn("tun",n[0]["config"])
    def test_tls_and_extra_rejected(self):
        n,r=parse(json.dumps({"proxies":[dict(FAKE,**{"skip-cert-verify":True}),dict(FAKE,**{"dialer-proxy":"x"})]}))
        self.assertEqual(n,[]);self.assertEqual(r["rejected"],2)
    def test_xray_reality(self):
        x={"outbounds":[{"protocol":"vless","tag":"Test","settings":{"vnext":[{"address":"example.invalid","port":443,"users":[{"id":FAKE["uuid"],"encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"example.invalid","fingerprint":"chrome","publicKey":"fake-key","shortId":"aabb"}}}]}
        n,r=parse(json.dumps(x));self.assertEqual(len(n),1);self.assertEqual(n[0]["config"]["reality-opts"]["short-id"],"aabb")
        x["outbounds"][0]["streamSettings"]["sockopt"]={"mark":5};self.assertEqual(len(parse(json.dumps(x))[0]),0)
    def test_uri(self):
        n,r=parse("vless://"+FAKE["uuid"]+"@example.invalid:443?security=tls&type=ws&path=%2Ftest&host=example.invalid#Finland")
        self.assertEqual(len(n),1);self.assertEqual(n[0]["config"]["ws-opts"]["path"],"/test")
    @unittest.skipUnless(importlib.util.find_spec("yaml"),"optional PyYAML is not installed")
    def test_yaml(self):
        import yaml
        n,r=parse(yaml.safe_dump({"proxies":[FAKE]}));self.assertEqual(len(n),1)
    def test_malformed(self):
        with self.assertRaises(UserError):parse("")
        self.assertEqual(parse('{"proxies":[{"type":"vless","server":"x","port":123}]}')[0],[])
class RoutingTests(unittest.TestCase):
    def test_isolation(self):
        s=sn();cfg=compile_config(s,19000,19100,"secret")
        self.assertFalse(cfg["tun"]["enable"]);self.assertFalse(cfg["dns"]["enable"]);self.assertFalse(cfg["allow-lan"]);self.assertEqual(cfg["external-controller"],"127.0.0.1:19100")
        self.assertTrue(cfg["rules"][0].endswith("DIRECT,no-resolve"))
        self.assertLess(cfg["rules"].index("DOMAIN-SUFFIX,4pda.ru,SR-4pda"),cfg["rules"].index("DOMAIN-SUFFIX,ru,SR-ru"))
        self.assertEqual(cfg["rules"][-1],"MATCH,SR-default")
        groups={g["name"]:g for g in cfg["proxy-groups"]}
        self.assertNotIn("DIRECT",groups["SR-opencode"]["proxies"]);self.assertEqual(groups["SR-opencode"]["default-selected"],"REJECT")
        self.assertEqual(groups["SR-store"]["default-selected"],"DIRECT")
    def test_failover(self):
        s=sn();g=s["groups"]["community"];n=next(iter(all_nodes(s)));opts=allowed(g,all_nodes(s),"community");cfg=s["settings"]
        self.assertIsNone(choose("community",g,"DIRECT",opts,{"DIRECT":hist("fail",n=2),n:hist("ok")},cfg,0,1000))
        self.assertEqual(choose("community",g,"DIRECT",opts,{"DIRECT":hist("fail"),n:hist("ok")},cfg,0,1000),n)
        self.assertIsNone(choose("community",g,n,opts,{"DIRECT":hist("ok"),n:hist("ok")},cfg,990,1000))
        self.assertEqual(choose("community",g,n,opts,{"DIRECT":hist("ok"),n:hist("ok")},cfg,0,1000),"DIRECT")
    def test_ambiguous_never_switch(self):
        s=sn();n=next(iter(all_nodes(s)));g=s["groups"]["store"]
        self.assertIsNone(choose("store",g,"DIRECT",allowed(g,all_nodes(s),"store"),{"DIRECT":hist("uncertain"),n:hist("ok")},s["settings"],0,1000))
    def test_rules(self):
        r=validate_rule({"type":"DOMAIN-SUFFIX","value":"пример.рф","group":"store","priority":0})
        self.assertTrue(r["value"].startswith("xn--"))
        for v in ("evil.com,DIRECT","foo\nMATCH"):
            with self.assertRaises(UserError):validate_rule({"type":"DOMAIN","value":v,"group":"store"})
    def test_vpn_first_returns_to_vpn(self):
        s=sn();n=next(iter(all_nodes(s)));g=s["groups"]["community"];g["mode"]="vpn_first"
        self.assertEqual(choose("community",g,"DIRECT",allowed(g,all_nodes(s),"community"),{"DIRECT":hist("ok"),n:hist("ok")},s["settings"],0,1000),n)
    def test_excluded_removed_from_core(self):
        s=sn();s["subs"][0]["nodes"][0]["excluded"]=True
        self.assertEqual(compile_config(s,19000,19100,"secret")["proxies"],[])
    def test_group_independent(self):
        s=sn();n=next(iter(all_nodes(s)));before=copy.deepcopy(s["groups"]["opencode"])
        s["groups"]["community"]["selected"]=n;self.assertEqual(s["groups"]["opencode"],before)
class HealthHandler(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def do_HEAD(self):
        self.send_response(429 if "limited" in self.path else 204);self.end_headers()
    do_GET=do_HEAD
    def do_CONNECT(self):
        self.send_response(200,"Connection established");self.end_headers();self.wfile.flush()
        self.connection.settimeout(3)
        try:
            self.rfile.readline()
            while self.rfile.readline() not in (b"\r\n",b"\n",b""):pass
            self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");self.wfile.flush()
        except OSError:pass
@unittest.skipUnless(os.environ.get("SMARTROUTE_TEST_CORE"),"official test core not provided")
class RealCoreTests(unittest.TestCase):
    def test_actual_core_api(self):
        with tempfile.TemporaryDirectory() as d:
            c=Core(Path(d),os.environ["SMARTROUTE_TEST_CORE"]);server=ThreadingHTTPServer(("127.0.0.1",0),HealthHandler)
            threading.Thread(target=server.serve_forever,daemon=True).start()
            try:
                s=initial();node=normalize({"name":"Local fixture","type":"http","server":"127.0.0.1","port":server.server_port})
                s["subs"]=[{"nodes":[node]}];cfg=compile_config(s,free_port(19000),free_port(19100),"secret-test")
                c.start(cfg)
                self.assertEqual(c.api("/version")["version"],"v1.19.36")
                self.assertNotIn("DIRECT",c.api("/proxies/SR-opencode")["all"])
                self.assertEqual(c.api("/proxies/SR-store")["now"],"DIRECT")
                c.select("community",node["id"])
                self.assertEqual(c.api("/proxies/SR-community")["now"],node["id"])
                self.assertEqual(c.api("/proxies/SR-store")["now"],"DIRECT")
                self.assertEqual(c.api("/proxies/SR-opencode")["now"],"REJECT")
                result=c.probe("DIRECT",f"http://127.0.0.1:{server.server_port}/","204",2)
                self.assertEqual(result[0],"ok")
                self.assertEqual(c.probe("DIRECT",f"http://127.0.0.1:{server.server_port}/limited","204",2)[0],"uncertain")
                # local fixture will respond as HTTP proxy, no public site or private subscription touched
                self.assertEqual(c.probe(node["id"],"http://fixture.invalid/test","204",2)[0],"ok")
                unauth=urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with self.assertRaises(urllib.error.HTTPError) as ctx:unauth.open("http://127.0.0.1:"+str(c.controller)+"/proxies")
                self.assertEqual(ctx.exception.code,401)
            finally:c.stop();server.shutdown();server.server_close()
            self.assertFalse((Path(d)/"runtime"/"live.json").exists())
class StoreTests(unittest.TestCase):
    def test_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            s=Service(d,dev=True)
            try:
                s.action("rule",{"type":"DOMAIN","value":"example.com","group":"store","priority":10})
                s.store.record("store","DIRECT","ok",30)
            finally:s.close()
            s2=Service(d,dev=True)
            try:self.assertEqual(s2.st["rules"][0]["value"],"example.com");self.assertEqual(s2.store.hist("store","DIRECT")[0]["delay"],30)
            finally:s2.close()
if __name__=="__main__":unittest.main()

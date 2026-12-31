"""Regression cases for subscription importer. No live subscription/network."""
import base64, hashlib, importlib.util, json, os, sys, tempfile, unittest, urllib.parse, uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from routing import parse, compile_config, initial, normalize, UserError
from engine import Core, free_port

def b64(s):
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")
def link(i,**q):
    return f"vless://{uuid.UUID(int=i+1)}@node{i}.example.invalid:443?"+urllib.parse.urlencode(q)+"#Node-"+str(i)
PUB=base64.urlsafe_b64encode(bytes(range(1,33))).decode().rstrip("=")
def fixtures():
    rows=[]
    for i in range(12):rows.append(link(i,security="tls",type="ws",path="/example",host="cdn.example.invalid"))
    for i in range(12,22):rows.append(link(i,security="reality",type="raw",sni="example.invalid",pbk=PUB,sid="aabb",fp="chrome",spx="/",flow="xtls-rprx-vision"))
    for i in range(22,34):
        extra={"xmux":{"maxConcurrency":"4-8","hKeepAlivePeriod":10},"xPaddingBytes":"100-1000","scMaxEachPostBytes":1000000,"noGRPCHeader":True}
        q={"security":"tls","type":"xhttp","mode":"packet-up","sni":"cdn.example.invalid","host":"cdn.example.invalid","path":"/upload","extra":json.dumps(extra)}
        if i%2:q.update(security="reality",pbk=PUB,sid="aabb",fp="chrome",spx="/example")
        rows.append(link(i,**q))
    for i in range(34,44):rows.append(link(i,security="reality",type="grpc",sni="example.invalid",pbk=PUB,sid="aabb",fp="chrome",spx="/",serviceName="test-service",mode="gun"))
    for i in range(44,52):rows.append(f"hy2://user%3Apass@node{i}.example.invalid:443,8443-8445?sni=example.invalid&obfs=salamander&obfs-password=synthetic&insecure=0#Node-{i}")
    for i in range(52,57):rows.append(link(i,security="tls",type="httpupgrade",host="example.invalid",path="/socket",ed=2048))
    for i in range(57,62):
        if i%2:rows.append(f"ss://{b64('aes-128-gcm:synthetic')}@node{i}.example.invalid:8388#Node-{i}")
        else:rows.append(f"ss://{b64(f'aes-128-gcm:synthetic@node{i}.example.invalid:8388')}#Node-{i}")
    return rows

class SubscriptionTests(unittest.TestCase):
    def assert_counts(self,r):
        self.assertEqual(r["total"],r["accepted"]+r["duplicates"]+r["rejected"])
        self.assertEqual(r["rejected"],sum(r["reasons"].values()))
        self.assertEqual(r["rejected"],r["unsupported"]+r["invalid"]+r["insecure"])
        self.assertEqual(r["accepted"],sum(r["protocols"].values()))
    def test_synthetic_62(self):
        rows=fixtures();self.assertEqual(len(rows),62)
        # Standard and URL-safe, wrapping and CRLF, both supported.
        for enc in (base64.b64encode("\r\n".join(rows).encode()).decode(),b64("\n".join(rows))):
            wrapped="\n".join(enc[i:i+70] for i in range(0,len(enc),70))
            nodes,report=parse("\ufeff"+wrapped)
            self.assertEqual(report["accepted"],62,report)
            self.assertEqual(report["format"],"Base64 URI")
            self.assert_counts(report)
            self.assertEqual(report["protocols"],{"vless":49,"hysteria2":8,"ss":5})
    def test_reasons_and_duplicates(self):
        good=link(1,security="tls",type="tcp")
        reject=[link(2,security="tls",insecure="1"),link(3,security="tls",**{"I-am-a-secret": "private-tag"}),"vmess://not-base64!", "garbage",link(4,security="reality",type="tcp",sni="example.invalid",pbk=PUB,sid="aabb",pqv="secret"),link(5,security="tls",type="xhttp",extra=json.dumps({"unknown":"private-tag"}))]
        nodes,r=parse(b64("\n".join([good,good,*reject])))
        self.assertEqual(len(nodes),1);self.assertEqual(r["total"],8);self.assertEqual(r["duplicates"],1);self.assertEqual(r["rejected"],6);self.assertEqual(r["insecure"],1)
        self.assert_counts(r)
        self.assertNotIn("private-tag",json.dumps(r));self.assertNotIn("I-am-a-secret",json.dumps(r))
        self.assertNotIn("example.invalid",json.dumps(r));self.assertNotIn(PUB,json.dumps(r))
    def test_nested_xhttp_and_tls(self):
        ex={"xmux":{"maxConcurrency":"4-8"},"downloadSettings":{"address":"other.example.invalid","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"other.example.invalid","allowInsecure":False},"xhttpSettings":{"path":"/dl","extra":{"xmux":{"maxConnections":2}}}}}
        x=parse(link(3,security="tls",type="xhttp",mode="stream-up",path="/ul",host="example.invalid",extra=json.dumps(ex)))[0][0]["config"]
        self.assertEqual(x["network"],"xhttp")
        self.assertEqual(x["xhttp-opts"]["reuse-settings"]["max-concurrency"],"4-8")
        self.assertEqual(x["xhttp-opts"]["download-settings"]["reuse-settings"]["max-connections"],"2")
        self.assertEqual(x["xhttp-opts"]["download-settings"]["servername"],"other.example.invalid")
        ex["downloadSettings"]["tlsSettings"]["allowInsecure"]=True
        _,r=parse(link(3,security="tls",type="xhttp",extra=json.dumps(ex)))
        self.assertEqual(r["insecure"],1)
    def test_httpupgrade_and_early_data(self):
        x=parse(link(10,security="tls",type="ws",path="/test?a=%2F&ed=2048&b=3&eh=Sec-WebSocket-Protocol"))[0][0]["config"]["ws-opts"]
        self.assertEqual(x["path"],"/test?a=%2F&b=3")
        self.assertEqual(x["max-early-data"],2048)
        x=parse(link(11,security="tls",type="httpupgrade",path="/test",ed=1))[0][0]["config"]["ws-opts"]
        self.assertTrue(x["v2ray-http-upgrade"]);self.assertTrue(x["v2ray-http-upgrade-fast-open"])
    def test_hy2_and_ss(self):
        x=parse("hy2://user%3Apassword@example.invalid:443,8443-8445?insecure=0&sni=example.invalid&obfs=salamander&obfs-password=synthetic")[0][0]["config"]
        self.assertEqual(x["password"],"user:password")
        self.assertEqual(x["ports"],"443,8443-8445")
        x=parse("ss://"+b64("aes-128-gcm:secret") +"@example.invalid:8388/?plugin="+urllib.parse.quote("v2ray-plugin;tls;host=example.invalid;path=/ws"))[0][0]["config"]
        self.assertEqual(x["plugin"],"v2ray-plugin");self.assertTrue(x["plugin-opts"]["tls"])
        _,r=parse("ss://"+b64("aes-128-gcm:secret")+"@example.invalid:8388/?plugin="+urllib.parse.quote("v2ray-plugin;tls;skip-cert-verify=true"))
        self.assertEqual(r["insecure"],1)
    def test_vmess_and_tuic(self):
        j={"v":"2","ps":"fixture","add":"example.invalid","port":"443","id":str(uuid.UUID(int=42)),"aid":0,"net":"ws","type":"none","host":"example.invalid","path":"/socket","tls":"tls","sni":"example.invalid"}
        n,r=parse("vmess://"+b64(json.dumps(j)));self.assertEqual(len(n),1,r)
        n,r=parse(f"vmess://{uuid.UUID(int=42)}@example.invalid:443?security=tls&type=grpc&serviceName=test&encryption=auto")
        self.assertEqual(n[0]["config"]["grpc-opts"]["grpc-service-name"],"test")
        n,r=parse("tuic://synthetic-token@example.invalid:443?disable_sni=1&congestion_control=bbr")
        self.assertEqual(n[0]["config"]["token"],"synthetic-token")
        self.assertTrue(n[0]["config"]["disable-sni"])
    def test_xray_xhttp(self):
        d={"outbounds":[{"protocol":"vless","tag":"node","settings":{"vnext":[{"address":"example.invalid","port":443,"users":[{"id":str(uuid.UUID(int=42)),"encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"example.invalid"},"xhttpSettings":{"mode":"packet-up","path":"/","extra":{"xmux":{"maxConnections":2}}}}}]}
        n,r=parse(json.dumps(d));self.assertEqual(len(n),1,r)
        self.assertEqual(n[0]["config"]["xhttp-opts"]["reuse-settings"],{"max-connections":"2"})
        d["outbounds"][0]["streamSettings"]["tlsSettings"]["allowInsecure"]=True
        _,r=parse(json.dumps(d));self.assertEqual(r["insecure"],1)
    def test_unsafe_config_and_reality_flags(self):
        x={"type":"vless","server":"example.invalid","port":443,"uuid":str(uuid.UUID(int=42)),"network":"xhttp","tls":True,"xhttp-opts":{"download-settings":{"skip-cert-verify":True}}}
        _,r=parse(json.dumps({"proxies":[x]}));self.assertEqual(r["insecure"],1)
        del x["xhttp-opts"];x["dialer-proxy"]="sensitive"
        _,r=parse(json.dumps({"proxies":[x]}));self.assertEqual(r["unsupported"],1)
        _,r=parse(link(7,security="reality",type="tcp",pbk=PUB,sid="bad"))
        self.assertEqual(r["invalid"],1)
    def test_existing_simple_node_identity(self):
        x=link(25,security="tls",type="ws",path="/x",host="example.invalid")
        n=parse(x)[0][0]
        old=Path(__file__).resolve().parents[3]/"base"/"SmartRoute"/"routing.py"
        if old.exists():
            spec=importlib.util.spec_from_file_location("sr_baseline_parse",old);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
            self.assertEqual(n["id"],m.parse(x)[0][0]["id"])
        else:self.assertEqual(n["config"]["ws-opts"],{"path":"/x","headers":{"Host":"example.invalid"}})

    @unittest.skipUnless(os.environ.get("SMARTROUTE_TEST_CORE"),"official core not provided")
    def test_actual_core_accepts_62_synthetic_configs(self):
        nodes,report=parse(b64("\n".join(fixtures())))
        self.assertEqual(report["accepted"],62)
        s=initial();s["subs"]=[{"nodes":nodes}]
        with tempfile.TemporaryDirectory() as d:
            c=Core(Path(d),os.environ["SMARTROUTE_TEST_CORE"])
            c.validate(compile_config(s,free_port(19000),free_port(19100),"synthetic-test-secret"))
            self.assertFalse((Path(d)/"runtime"/"candidate.json").exists())
if __name__=="__main__":unittest.main()

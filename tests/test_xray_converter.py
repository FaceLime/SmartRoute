"""Pure converter tests and optional pinned Xray run -test only, no connections."""
import copy,json,os,pathlib,re,subprocess,tempfile,unittest,urllib.parse,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from xray_convert import convert_uri,validate_xray_node,mask_type_classes
from routing import ImportProblem
VLESS="vless://00000000-0000-4000-8000-000000000001@example.invalid:443?security=tls&type="
HY="hy2://synthetic-auth@example.invalid:443?sni=example.invalid"
FRAGMENT={"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"30-100","delay":"5-15"}}]}
SAL={"udp":[{"type":"salamander","settings":{"password":"dummy-fixture"}}]}
QUIC={"quicParams":{"congestion":"bbr","bbrProfile":"standard","maxIdleTimeout":30,"keepAlivePeriod":10}}
HEADER={"tcp":[{"type":"header-custom","settings":{"clients":[[{"type":"hex","packet":"010203"},{"rand":4}]],"servers":[[{"type":"array","packet":[1,2,3]}]]}}]}
SUDOKU={"tcp":[{"type":"sudoku","settings":{"password":"dummy-fixture","ascii":"prefer_entropy","paddingMin":5,"paddingMax":15,"customTable":"xpxvvpvv"}}]}
def param(uri,key,val):
    return uri+"&"+urllib.parse.urlencode({key:json.dumps(val,separators=(",",":")) if isinstance(val,dict) else val})
def fixtures():
    return [
        param(VLESS+"tcp","fm",FRAGMENT),VLESS+"ws&heartbeatPeriod=30",
        param(VLESS+"ws&heartbeatPeriod=30","fm",FRAGMENT),
        param(VLESS+"grpc&serviceName=test","fm",FRAGMENT),
        param(VLESS+"httpupgrade","fm",FRAGMENT),
        param(param(VLESS+"xhttp&mode=packet-up","extra",{"xPaddingBytes":"100-1000","xmux":{"maxConcurrency":"2-4"}}),"fm",FRAGMENT),
        param(VLESS+"xhttp&mode=packet-up&alpn=h3","fm",QUIC),
        param(HY,"fm",SAL),param(HY,"fm",QUIC),param(HY,"fm",{**SAL,**QUIC}),
        param(HY+"&obfs=salamander&obfs-password=dummy-fixture","fm",SAL),
        param(HY,"fm",{"udp":[{"type":"salamander","settings":{"password":"dummy-fixture","packetSize":"512-1200"}}]}),
        param(VLESS+"tcp","fm",HEADER),param(VLESS+"tcp","fm",SUDOKU),
        param(HY,"fm",{"quicParams":{"congestion":"bbr","debug":False,"brutalDown":0,"udpHop":{"ports":"21000-21010","interval":"10-20"}}}),
        param(VLESS.replace("security=tls","security=reality")+"tcp&pbk="+"A"*43+"&sid=abcd","fm",FRAGMENT),
    ]

class ConverterTests(unittest.TestCase):
    def test_roundtrip(self):
        for uri in fixtures():
            with self.subTest():
                node=convert_uri(uri)
                self.assertEqual(node["backend"],"xray")
                self.assertRegex(node["id"],r"^N-[0-9a-f]{20}$")
                self.assertEqual(validate_xray_node(node),node["outbound"])
                self.assertNotIn("uri",node)
    def test_mask_static_type_counts(self):
        self.assertEqual(mask_type_classes(param(VLESS+"tcp","fm",FRAGMENT)),["tcp_fragment"])
        self.assertEqual(mask_type_classes(param(HY,"fm",{**SAL,**QUIC})),["quic_params","udp_salamander"])
        private=param(VLESS+"tcp","fm",{"tcp":[{"type":"secret-private-type","settings":{"password":"secret-private-value"}}]})
        self.assertEqual(mask_type_classes(private),["tcp_other"])
        self.assertEqual(mask_type_classes("invalid no fm"),[])
    def test_reject_unsafe_and_malformed(self):
        cases=[
            VLESS+"tcp&allowInsecure=1", VLESS+"tcp&security=tls",
            HY.replace("synthetic-auth","%FF"),
            VLESS+"tcp&fm=%7B%22tcp%22%3A%5B%5D%2C%22tcp%22%3A%5B%5D%7D",
            VLESS+"tcp&heartbeatPeriod=10", VLESS+"ws&heartbeatPeriod=-1",
            param(VLESS+"tcp","fm",{"tcp":[{"type":"proxy-protocol","settings":{"version":2}}]}),
            param(VLESS+"tcp","fm",{"tcp":[{"type":"header-custom","settings":{"clients":[[{"transform":{"expr":"secret-script"}}]]}}]}),
            param(VLESS+"tcp","fm",{"tcp":[{"type":"fragment","settings":{"length":0}}]}),
            param(VLESS+"tcp","fm",{"tcp":[{"type":"fragment","settings":{"length":"50-4"}}]}),
            param(VLESS+"tcp","fm",{"quicParams":{}}),
            param(HY,"fm",{"quicParams":{"debug":True}}),
            param(HY,"fm",{"udp":[{"type":"udphop","settings":{"mode":"intervalremote","remoteIPs":["198.51.100.1"]}}]}),
            param(HY+"&obfs=salamander&obfs-password=other","fm",SAL),
            param(VLESS+"xhttp","extra",{"downloadSettings":{"address":"other.invalid"}}),
            VLESS+"tcp&pcs=secret-pin", VLESS+"tcp&fp=unsafe",
        ]
        for uri in cases:
            with self.subTest(),self.assertRaises(ImportProblem) as e:convert_uri(uri)
            self.assertNotIn("secret-script",str(e.exception))
            self.assertNotIn("secret-pin",str(e.exception))
    def test_tampered_storage_rejected_even_with_forged_hash(self):
        n=convert_uri(fixtures()[0])
        for bad in ({"dialerProxy":"direct"},{"sockopt":{"interface":"secret-interface"}},{"security":"none"},{"tlsSettings":{"allowInsecure":True}}):
            altered=copy.deepcopy(n);altered["outbound"]["streamSettings"].update(bad)
            with self.assertRaises(ImportProblem):validate_xray_node(altered)
    @unittest.skipUnless(os.environ.get("SMARTROUTE_TEST_XRAY"),"official test Xray required")
    def test_pinned_xray_config_parse_only(self):
        for uri in fixtures():
            with self.subTest(),tempfile.TemporaryDirectory() as d:
                ob=validate_xray_node(convert_uri(uri))
                path=pathlib.Path(d)/"config.json";path.write_text(json.dumps({"log":{"loglevel":"none"},"outbounds":[ob]}))
                r=subprocess.run([os.environ["SMARTROUTE_TEST_XRAY"],"run","-test","-config",str(path)],capture_output=True,timeout=10)
                self.assertEqual(r.returncode,0,"Pinned core rejected synthetic fixture")
if __name__=="__main__":unittest.main()

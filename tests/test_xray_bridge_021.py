"""Hybrid bridge regression. Real binaries only on synthetic loopback fixtures."""
import copy,json,os,pathlib,socket,struct,subprocess,tempfile,threading,time,unittest,urllib.parse,sys
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from app import Service,safe_count_report
from routing import parse,compile_config,initial,encrypted_node,tun_snapshot,META
from engine import Core,XrayBridge,validate_bridge_config,free_port
from xray_convert import convert_uri
CORE=os.environ.get("SMARTROUTE_TEST_CORE")
XRAY=os.environ.get("SMARTROUTE_TEST_XRAY")
UUID="00000000-0000-4000-8000-000000000001"
def uri(server="example.invalid",port=443):
    return f"vless://{UUID}@{server}:{port}?security=tls&type=ws&heartbeatPeriod=30"
def build_cfg():
    snap=initial();nodes,report=parse(uri());snap["subs"]=[{"nodes":nodes}]
    cfg=compile_config(snap,19000,19100,"fixture-test-secret-0123456789",bridge_ports={nodes[0]["id"]:22100})
    return snap,nodes[0],cfg

class BridgeTests(unittest.TestCase):
    def test_import_metadata_and_tun_exclusion(self):
        snap,node,cfg=build_cfg()
        self.assertEqual(node["backend"],"xray");self.assertFalse(encrypted_node(node))
        self.assertEqual(cfg["_xray"]["outbounds"][0]["protocol"],"blackhole")
        self.assertEqual(cfg["proxies"][0]["type"],"socks5")
        self.assertEqual(cfg["proxies"][0]["server"],"127.0.0.1")
        self.assertTrue(cfg["proxies"][0]["udp"])
        validate_bridge_config(cfg["_xray"])
        routes={g:node["id"] for g in META}
        tun,blocked,_=tun_snapshot(snap,routes,lambda *_:True)
        self.assertIn("default",blocked)
        cfg_tun=compile_config(tun,19000,19100,"fixture",tun_dns="quad9",tun_device="SmartRoute-deadbeef")
        self.assertFalse(cfg_tun["proxies"]);self.assertNotIn("_xray",cfg_tun)
        _,r=parse(uri())
        self.assertEqual(r["backends"],{"xray":1,"mihomo":0})
        r["mask_types"]={"tcp_fragment":1,"secret-value":2};r["backends"]["secret-value"]=2
        report=safe_count_report(r)
        self.assertEqual(report["mask_types"],{"tcp_fragment":1})
        self.assertNotIn("secret-value",json.dumps(report))
    def test_bridge_guard_rejects_mutated_schema(self):
        _,_,cfg=build_cfg()
        original=cfg["_xray"]
        for mut in (
            lambda c:c["inbounds"][0].update(listen="0.0.0.0"),
            lambda c:c["inbounds"][0]["settings"].update(auth="noauth"),
            lambda c:c["outbounds"][0].update(protocol="freedom"),
            lambda c:c["routing"]["rules"][0].update(outboundTag="reject"),
            lambda c:c["outbounds"][1]["streamSettings"].update(sockopt={"dialerProxy":"direct"}),
        ):
            c=copy.deepcopy(original);mut(c)
            with self.assertRaises(Exception):validate_bridge_config(c)
    @unittest.skipUnless(CORE,"official test core required")
    def test_stop_during_apply_validation_cancels_restart(self):
        with tempfile.TemporaryDirectory() as d:
            s=Service(d,dev=True,exe=CORE)
            entered=threading.Event();release=threading.Event()
            try:
                s.apply();self.assertTrue(s.core.running)
                original=s.core.validate
                def waiting(config):
                    entered.set();release.wait(5);return original(config)
                with patch.object(s.core,"validate",side_effect=waiting),patch.object(s.core,"start",wraps=s.core.start) as launch:
                    s.action("apply_config",{});self.assertTrue(entered.wait(5))
                    s.action("stop",{})
                    self.assertTrue(s.state()["stopping"]);self.assertTrue(s.cancel_check.is_set())
                    with self.assertRaises(Exception):s.action("start",{})
                    release.set()
                    limit=time.monotonic()+10
                    while s.stop_requested.is_set() and time.monotonic()<limit:time.sleep(.02)
                    self.assertFalse(s.stop_requested.is_set());self.assertFalse(s.core.running)
                    launch.assert_not_called();self.assertEqual(s.result_status,"ok")
            finally:release.set();s.close()
    @unittest.skipUnless(CORE,"official test core required")
    def test_stop_during_matrix_cancels_and_stops(self):
        with tempfile.TemporaryDirectory() as d:
            s=Service(d,dev=True,exe=CORE)
            entered=threading.Event();release=threading.Event()
            try:
                s.import_sub({"name":"Synthetic","text":"ss://YWVzLTEyOC1nY206Zml4dHVyZQ@example.invalid:443"})
                s.apply()
                def probe(*_):
                    entered.set();release.wait(5)
                    return {"status":"ok","delay":1,"reason":"expected_response","http_code":204}
                with patch.object(s.core,"probe_detail",side_effect=probe):
                    s.action("check",{"group":"default","activate":True})
                    self.assertTrue(entered.wait(5));s.action("stop",{});self.assertTrue(s.state()["stopping"])
                    release.set()
                    limit=time.monotonic()+10
                    while s.stop_requested.is_set() and time.monotonic()<limit:time.sleep(.02)
                    self.assertFalse(s.stop_requested.is_set());self.assertFalse(s.core.running)
                    self.assertEqual(s.result_status,"ok")
            finally:release.set();s.close()
    @unittest.skipUnless(CORE and XRAY,"both official cores required")
    def test_pending_missing_bridge_then_download_and_apply(self):
        with tempfile.TemporaryDirectory() as d:
            s=Service(d,dev=True,exe=CORE)
            def wait():
                limit=time.monotonic()+15
                while s.task and time.monotonic()<limit:time.sleep(.02)
                self.assertFalse(s.task)
            try:
                s.import_sub({"name":"Synthetic","text":"ss://YWVzLTEyOC1nY206Zml4dHVyZQ@example.invalid:443"})
                s.apply();self.assertTrue(s.core.running)
                s.import_sub({"name":"Synthetic Xray","text":uri()})
                s.action("apply_config",{});wait()
                st=s.state();self.assertTrue(st["pending"]);self.assertEqual(st["pending_status"],"failed")
                self.assertEqual(st["core_error"]["reason"],"xray_missing")
                self.assertTrue(s.core.running);self.assertEqual(st["active_count"],1)
                def install(*_):s.core.bridge.exe_override=XRAY;return True
                with patch("app.download_xray",side_effect=install):
                    s.action("download_xray",{});wait()
                st=s.state();self.assertTrue(st["pending"]);self.assertEqual(st["pending_status"],"draft")
                self.assertIsNone(st["core_error"]);self.assertTrue(s.core.running)
                s.action("apply_config",{});wait()
                st=s.state();self.assertFalse(st["pending"]);self.assertEqual(st["pending_status"],"none")
                self.assertEqual(st["active_count"],2);self.assertTrue(s.core.bridge.running)
            finally:s.close()
    @unittest.skipUnless(CORE and XRAY,"both official cores required")
    def test_real_bridge_auth_and_crash_watchdog(self):
        with tempfile.TemporaryDirectory() as d:
            s=Service(d,dev=True,exe=CORE,xray_exe=XRAY)
            try:
                s.import_sub({"name":"Private fixture","text":uri()})
                self.assertEqual(s.state()["xray"]["configured_count"],1)
                self.assertFalse(s.state()["xray"]["running"])
                s.apply()
                self.assertTrue(s.core.running and s.core.bridge.running)
                self.assertEqual(s.state()["xray"]["active_count"],1)
                self.assertTrue(all(not p.name.startswith("xray") or not p.name.endswith(".json") for p in pathlib.Path(d).rglob("*.json")))
                self.assertNotIn("example.invalid",json.dumps(s.diagnostics()))
                s.core.bridge.proc.terminate()
                end=time.monotonic()+6
                while s.core.running and time.monotonic()<end:time.sleep(.05)
                self.assertFalse(s.core.running)
                self.assertEqual(s.state()["xray"]["error"],"xray_exited")
            finally:s.close()
    @unittest.skipUnless(CORE and XRAY and os.name!="nt","local Linux synthetic TLS fixture required")
    def test_real_tcp_and_udp_through_local_vless_fixture(self):
        import shutil
        if not shutil.which("openssl"):self.skipTest("openssl unavailable")
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);key=root/"fixture.key";cert=root/"fixture.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost","-addext","basicConstraints=critical,CA:TRUE","-keyout",str(key),"-out",str(cert)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            server_port=free_port(24600)
            conf={"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":server_port,"protocol":"vless","settings":{"clients":[{"id":UUID}],"decryption":"none"},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"certificates":[{"certificateFile":str(cert),"keyFile":str(key)}]},"wsSettings":{"path":"/"}}}],"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.1/32"]},{"action":"block"}]}}]}
            server=subprocess.Popen([XRAY,"run","-config","stdin:"],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            server.stdin.write(json.dumps(conf).encode());server.stdin.close()
            class HTTP(BaseHTTPRequestHandler):
                def log_message(self,*a):pass
                def do_GET(self):self.send_response(204);self.end_headers()
            http=ThreadingHTTPServer(("127.0.0.1",0),HTTP)
            threading.Thread(target=http.serve_forever,daemon=True).start()
            udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);udp.bind(("127.0.0.1",0));udp.settimeout(8)
            def echo():
                try:data,address=udp.recvfrom(1024);udp.sendto(data,address)
                except OSError:pass
            threading.Thread(target=echo,daemon=True).start()
            c=Core(root/"core",CORE,XRAY)
            try:
                end=time.monotonic()+5
                while time.monotonic()<end:
                    try:
                        with socket.create_connection(("127.0.0.1",server_port),timeout=.2):break
                    except OSError:time.sleep(.05)
                # Production converter retains bundled public trust roots.
                # This test explicitly adds only a temporary fixture CA via
                # system-root mode; never disables cert verification. The
                # temporary mutation is not supported by production imports.
                node=convert_uri(uri("127.0.0.1",server_port)+"&sni=localhost")
                node["config"]={"name":node["id"],"type":"vless","udp":True}
                snap=initial();snap["subs"]=[{"nodes":[node]}]
                mixed=free_port(24650);controller=free_port(mixed+1);ports=[controller+1+i for i in range(4)]
                bridge_port=free_port(controller+5)
                secret="local-fixture-private-auth-0123456789"
                cfg=compile_config(snap,mixed,controller,secret,ports,bridge_ports={node["id"]:bridge_port})
                cfg["_xray"]["outbounds"][1]["streamSettings"]["tlsSettings"]["useSystemCA"]=True
                def fixture_guard(conf):
                    check=copy.deepcopy(conf)
                    check["outbounds"][1]["streamSettings"]["tlsSettings"].pop("useSystemCA")
                    validate_bridge_config(check)
                with patch("engine.validate_bridge_config",fixture_guard),patch.dict(os.environ,{"SSL_CERT_FILE":str(cert)}):
                    c.start(cfg)
                    result=c.probe_detail(node["id"],f"http://127.0.0.1:{http.server_port}/","204",5)
                    self.assertEqual(result["status"],"ok",result)
                    # Direct bridge UDP ASSOCIATE, still over authenticated
                    # local SOCKS and the real VLESS TLS server.
                    with socket.create_connection(("127.0.0.1",bridge_port),timeout=5) as conn, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
                        conn.sendall(b"\x05\x01\x02");self.assertEqual(XrayBridge._recv_exact(conn,2),b"\x05\x02")
                        user=b"smartroute";pw=secret.encode()
                        conn.sendall(bytes((1,len(user)))+user+bytes((len(pw),))+pw);self.assertEqual(XrayBridge._recv_exact(conn,2),b"\x01\x00")
                        conn.sendall(b"\x05\x03\x00\x01"+b"\x00"*6)
                        response=XrayBridge._recv_exact(conn,10);self.assertEqual(response[:4],b"\x05\x00\x00\x01",response)
                        relay=struct.unpack("!H",response[8:10])[0]
                        client.settimeout(5);payload=b"synthetic UDP echo"
                        packet=b"\x00\x00\x00\x01"+socket.inet_aton("127.0.0.1")+struct.pack("!H",udp.getsockname()[1])+payload
                        client.sendto(packet,("127.0.0.1",relay))
                        data,_=client.recvfrom(2048);self.assertTrue(data.endswith(payload))
            finally:
                c.stop();http.shutdown();http.server_close();udp.close()
                if server.poll() is None:server.terminate();server.wait(5)
if __name__=="__main__":unittest.main()

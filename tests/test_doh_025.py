"""Authenticated HTTP/2 DNS and pin readiness tests; loopback synthetic only."""
from pathlib import Path
import copy,os,secrets,shutil,socket,ssl,struct,subprocess,tempfile,threading,time,unittest,sys,importlib.util
from unittest.mock import patch,Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import hybrid_tun,tun_windows
import test_hybrid_tun_022 as hybrid
import test_ipv4_only_024 as ipv4
import test_tun_020 as legacy
from routing import initial,META
from app import Service

class DoHTests(unittest.TestCase):
    def test_wire_failure_categories(self):
        name,wire=hybrid_tun._qname("example.invalid");ident=31
        question=wire+struct.pack("!HH",1,1)
        for rcode,reason in ((2,"dns_servfail"),(3,"dns_nxdomain"),(5,"dns_refused")):
            data=struct.pack("!6H",ident,0x8180|rcode,1,0,0,0)+question
            self.assertEqual(hybrid_tun.parse_dns_response_detail(data,ident,name,1),([],reason))
        data=struct.pack("!6H",ident,0x8180,1,1,0,0)+question+b"\xc0\x0c"+struct.pack("!HHIH",1,1,60,4)+socket.inet_aton("127.0.0.1")
        self.assertEqual(hybrid_tun.parse_dns_response_detail(data,ident,name,1),([],"dns_nonpublic"))
        with self.assertRaises(ValueError):hybrid_tun.parse_dns_response_detail(data,ident+1,name,1)
    def test_same_resolver_only_and_no_fallback_to_plaintext(self):
        with patch("hybrid_tun._doh_post",side_effect=hybrid_tun.DohFailure("http2_negotiation")) as post:
            self.assertEqual(hybrid_tun.doh_resolve_detail("example.invalid","quad9",1),(None,"http2_negotiation"))
            self.assertEqual([(c.args[0],c.args[1]) for c in post.call_args_list],[("9.9.9.9","dns.quad9.net"),("149.112.112.112","dns.quad9.net")])
        with patch("hybrid_tun._doh_post",side_effect=hybrid_tun.DohFailure("tls_certificate")):
            self.assertEqual(hybrid_tun.doh_resolve_detail("example.invalid","cloudflare",1),(None,"tls_certificate"))
    def test_aggregate_failures_do_not_contain_hosts_or_ips(self):
        n=hybrid.xnode()
        with patch("hybrid_tun.doh_resolve_detail",return_value=(None,"dns_nxdomain")) as lookup:
            pins,fail=hybrid_tun.resolve_nodes_report({n["id"]:n},{"ipv6":False},"quad9",Mock(is_set=lambda:False))
            self.assertEqual(pins,{});self.assertEqual(fail,{"dns_nxdomain":1})
            lookup.assert_called_once_with("example.invalid","quad9",1)
    @unittest.skipUnless(importlib.util.find_spec("h2") and shutil.which("openssl"),"h2 and local OpenSSL fixture required")
    def test_real_tls_h2_post_with_authenticated_local_server(self):
        from h2.config import H2Configuration
        from h2.connection import H2Connection
        from h2.events import RequestReceived,DataReceived,StreamEnded
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);key=root/"fixture.key";cert=root/"fixture.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=dns.quad9.net","-addext","subjectAltName=DNS:dns.quad9.net","-addext","basicConstraints=critical,CA:TRUE","-keyout",str(key),"-out",str(cert)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server_context.load_cert_chain(cert,key);server_context.set_alpn_protocols(["h2"])
            client_context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);client_context.load_verify_locations(cert);client_context.set_alpn_protocols(["h2"])
            server_sock,client_sock=socket.socketpair();server_sock.settimeout(4);client_sock.settimeout(4)
            errors=[];seen={}
            def serve():
                try:
                    with server_context.wrap_socket(server_sock,server_side=True) as conn:
                        h=H2Connection(config=H2Configuration(client_side=False,header_encoding="ascii"));h.initiate_connection();conn.sendall(h.data_to_send())
                        body=bytearray()
                        while True:
                            for e in h.receive_data(conn.recv(16384)):
                                if isinstance(e,RequestReceived):seen["headers"]=dict(e.headers)
                                if isinstance(e,DataReceived):body.extend(e.data);h.acknowledge_received_data(e.flow_controlled_length,e.stream_id)
                                if isinstance(e,StreamEnded):
                                    ident=struct.unpack_from("!H",body)[0];question=bytes(body[12:])
                                    data=struct.pack("!6H",ident,0x8180,1,1,0,0)+question+b"\xc0\x0c"+struct.pack("!HHIH",1,1,60,4)+socket.inet_aton("8.8.8.8")
                                    h.send_headers(e.stream_id,[(":status","200"),("content-type","application/dns-message")])
                                    h.send_data(e.stream_id,data,end_stream=True);conn.sendall(h.data_to_send());time.sleep(.15);return
                            pending=h.data_to_send()
                            if pending:conn.sendall(pending)
                except Exception as e:errors.append(str(e))
            worker=threading.Thread(target=serve,daemon=True);worker.start()
            name,wire=hybrid_tun._qname("example.invalid");ident=17
            query=struct.pack("!6H",ident,0x0100,1,0,0,0)+wire+struct.pack("!HH",1,1)
            with client_context.wrap_socket(client_sock,server_hostname="dns.quad9.net") as conn:
                self.assertEqual(conn.selected_alpn_protocol(),"h2")
                result=hybrid_tun._h2_exchange(conn,"dns.quad9.net",query,time.monotonic()+4)
            worker.join(5);self.assertFalse(errors)
            self.assertEqual(seen["headers"][":authority"],"dns.quad9.net");self.assertEqual(seen["headers"][":method"],"POST")
            self.assertEqual(hybrid_tun.parse_dns_response_detail(result,ident,name,1),(["8.8.8.8"],"ok"))

class ReadinessTests(unittest.TestCase):
    def make(self,d):
        s,c=legacy.LifecycleTests().make_service(d);n=hybrid.xnode()
        st=initial();st["subs"]=[{"nodes":[n]}];s.st["subs"]=copy.deepcopy(st["subs"]);s.active=copy.deepcopy(st)
        s.routes=Mock(return_value={g:n["id"] if g!="ru" else "DIRECT" for g in META})
        c.bridge.installed=True
        return s,c,n
    def test_schema_green_address_failure_recalculates_groups(self):
        with tempfile.TemporaryDirectory() as d:
            s,c,n=self.make(d)
            try:
                before=ipv4.ipv4_only()
                with patch("tun_windows.read_snapshot",return_value=before),patch("hybrid_tun.resolve_nodes_report",return_value=({},{"http2_negotiation":1})) as resolve:
                    s._tun_preflight_result(True,"quad9")
                    self.assertEqual(s.tun["xray_schema_count"],1);self.assertEqual(s.tun["xray_eligible_count"],1)
                    self.assertEqual(s.tun["xray_resolved_count"],0);self.assertEqual(s.tun["xray_address_status"],"failed")
                    self.assertEqual(s.tun["xray_address_dns"],"quad9")
                    self.assertFalse(s.tun["checks"]["addresses_ready"]);self.assertFalse(s.tun["checks"]["routes_ready"]);self.assertTrue(s.tun["blocked_groups"])
                    self.assertEqual(s.tun["status"],"blocked");resolve.assert_called_once();c.stop.assert_not_called()
            finally:s.close()
    def test_ready_pins_then_start_rechecks_and_blocks_if_changed(self):
        with tempfile.TemporaryDirectory() as d:
            s,c,n=self.make(d)
            try:
                before=ipv4.ipv4_only()
                with patch("tun_windows.read_snapshot",return_value=before),patch("hybrid_tun.resolve_nodes_report",side_effect=[({n["id"]:"8.8.8.8"},{}),({},{"timeout":1})]) as resolve:
                    s._tun_preflight_result(True,"quad9");self.assertEqual(s.tun["status"],"ready");self.assertTrue(s.tun["checks"]["addresses_ready"])
                    with self.assertRaises(Exception):s._start_tun("quad9",True)
                    self.assertEqual(resolve.call_count,2);self.assertEqual(s.tun["status"],"blocked");c.stop.assert_not_called();c.start_tun.assert_not_called()
            finally:s.close()
if __name__=="__main__":unittest.main()

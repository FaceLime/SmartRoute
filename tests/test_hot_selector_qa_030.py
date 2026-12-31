"""Actual isolated Mihomo/Xray selector regression, loopback marker proxies only."""
import os
import copy
from pathlib import Path
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import app
import routing
from test_persistent_tcp_qa_029 import exact
CORE=os.environ.get("SMARTROUTE_TEST_CORE")
XRAY=os.environ.get("SMARTROUTE_TEST_XRAY")


class MarkerHandler(socketserver.BaseRequestHandler):
    def handle(self):
        sock=self.request
        sock.settimeout(8)
        try:
            head=exact(sock,2)
            assert head[0]==5
            exact(sock,head[1])
            sock.sendall(b"\x05\x00")
            head=exact(sock,4)
            assert head[:3]==b"\x05\x01\x00"
            size=exact(sock,1)[0] if head[3]==3 else {1:4,4:16}[head[3]]
            exact(sock,size+2)
            sock.sendall(b"\x05\x00\x00\x01"+b"\x00"*6)
            # Never connect to the requested destination. A synthetic marker
            # identifies which local SOCKS server actually received traffic.
            while True:
                data=sock.recv(4096)
                if not data:return
                sock.sendall(self.server.tag+data)
        except (OSError,AssertionError):return


class MarkerProxy(socketserver.ThreadingTCPServer):
    daemon_threads=True
    allow_reuse_address=True
    def __init__(self,tag):
        super().__init__(("127.0.0.1",0),MarkerHandler)
        self.tag=tag
        self.thread=threading.Thread(target=self.serve_forever,daemon=True)
        self.thread.start()
    def close(self):
        self.shutdown();self.server_close();self.thread.join(2)


def connect(mixed,host):
    sock=socket.create_connection(("127.0.0.1",mixed),timeout=4)
    try:
        sock.sendall(b"\x05\x01\x00")
        assert exact(sock,2)==b"\x05\x00"
        domain=host.encode()
        sock.sendall(b"\x05\x01\x00\x03"+bytes((len(domain),))+domain+struct.pack("!H",443))
        head=exact(sock,4)
        assert head[:2]==b"\x05\x00",head
        size=exact(sock,1)[0] if head[3]==3 else {1:4,4:16}[head[3]]
        exact(sock,size+2)
        return sock
    except Exception:
        sock.close();raise


class HotSelectorQA(unittest.TestCase):
    @unittest.skipUnless(CORE,"official isolated core fixture required")
    def test_new_route_changes_existing_unrelated_socket_and_pids_remain(self):
        p,q=MarkerProxy(b"A:"),MarkerProxy(b"B:")
        try:
            with tempfile.TemporaryDirectory() as d:
                s=app.Service(d,dev=True,exe=CORE,xray_exe=XRAY)
                try:
                    a,b=[routing.normalize(dict(name=k,type="socks5",server="127.0.0.1",port=server.server_address[1])) for k,server in [("A",p),("B",q)]]
                    nodes=[a,b]
                    if XRAY:
                        bridge,_=routing.parse("vless://00000000-0000-4000-8000-000000000033@127.0.0.1:443?security=tls&type=ws&heartbeatPeriod=1")
                        self.assertEqual(len(bridge),1)
                        nodes+=bridge
                    s.st["subs"]=[{"nodes":nodes}]
                    s.st["rules"]=[routing.validate_rule(dict(type="DOMAIN",value="route-b.invalid",group="discord")),routing.validate_rule(dict(type="DOMAIN",value="route-a.invalid",group="steam"))]
                    for g in ("steam","discord"):
                        s.st["groups"][g].update(mode="vpn",selected=a["id"])
                    # Independent CI workers or other local smoke tests may
                    # reserve the usual fixed port range concurrently.
                    used={p.server_address[1],q.server_address[1]}
                    def isolated_port(_start):
                        for _ in range(50):
                            with socket.socket() as reserve:
                                reserve.bind(("127.0.0.1",0));port=reserve.getsockname()[1]
                            if port not in used:
                                used.add(port);return port
                        raise AssertionError("no independent loopback port")
                    with patch.object(app,"free_port",side_effect=isolated_port):s.apply()
                    proc=s.core.proc;bridge_proc=s.core.bridge.proc
                    if XRAY:self.assertTrue(s.core.bridge.running)
                    running_config=copy.deepcopy(s.core.config);pid=proc.pid;bridge_pid=bridge_proc.pid if XRAY else None
                    with connect(s.core.mixed,"route-a.invalid") as old,connect(s.core.mixed,"route-b.invalid") as first:
                        def assert_marker(sock,text,marker):
                            sock.sendall(text)
                            self.assertEqual(exact(sock,len(text)+len(marker)),marker+text)
                        assert_marker(old,b"old",b"A:")
                        assert_marker(first,b"one",b"A:")
                        # Simulate only backend session flags: native core
                        # remains isolated, actual TUN is never enabled.
                        s.tun.update(active=True,status="active")
                        s._tun_original=copy.deepcopy(s.active)
                        s._hot_session="synthetic-hot-session"
                        s.store.record("discord",b["id"],"ok",10)
                        try:
                            # The marker SOCKS fixtures are intentionally
                            # plain loopback, not a claimed encrypted node.
                            # Only this QA eligibility check is mocked.
                            with patch.object(app,"encrypted_node",return_value=True),patch.object(s.core,"start",side_effect=AssertionError("restart forbidden")),patch.object(s.core,"start_tun",side_effect=AssertionError("native TUN forbidden")),patch.object(s.core,"stop",side_effect=AssertionError("stop forbidden")),patch.object(app.tun_windows,"read_snapshot",side_effect=AssertionError("OS inspection forbidden")),patch.object(s.core,"api",wraps=s.core.api) as api:
                                s.action("hot_route",{"group":"discord","node":b["id"],"session":s._hot_session,"confirm":True})
                                end=time.monotonic()+6
                                while s.task and time.monotonic()<end:time.sleep(.02)
                                self.assertFalse(s.task)
                                self.assertEqual(s.result_status,"ok",s.result)
                                self.assertEqual(s.st["groups"]["discord"]["pin"],b["id"])
                                writes=[call.args for call in api.call_args_list if len(call.args)>1 and call.args[1]!="GET"]
                                self.assertEqual(writes,[("/proxies/SR-discord","PUT",{"name":b["id"]})])
                        finally:
                            s.tun.update(active=False,status="stopped")
                            s._tun_original=None;s._hot_session=None
                        with connect(s.core.mixed,"route-b.invalid") as second:
                            assert_marker(old,b"old",b"A:")
                            assert_marker(second,b"new",b"B:")
                            self.assertEqual(s.routes()["steam"],a["id"])
                            self.assertEqual(s.routes()["discord"],b["id"])
                        self.assertIs(s.core.proc,proc);self.assertIsNone(proc.poll())
                        if XRAY:self.assertIs(s.core.bridge.proc,bridge_proc);self.assertTrue(s.core.bridge.running)
                        self.assertEqual(s.core.config,running_config);self.assertEqual(proc.pid,pid)
                        if XRAY:self.assertEqual(bridge_proc.pid,bridge_pid)
                finally:
                    # Service.close joins workers and stops cores. The
                    # production process normally exits afterward; explicitly
                    # release SQLite before deleting this test-only temporary
                    # data directory on Windows.
                    try:s.close()
                    finally:
                        with s.store.lock:s.store.db.close()
        finally:p.close();q.close()


if __name__=="__main__":unittest.main()

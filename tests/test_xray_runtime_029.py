"""Owned Xray crash diagnostics: bounded private capture, local UDP only."""
import concurrent.futures
import copy
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from engine import XrayBridge, _XrayRuntimeCapture, free_port, validate_bridge_config
from routing import compile_config, initial, parse

PRIVATE="fixture-secret-address@example.invalid"
XRAY=os.environ.get("SMARTROUTE_TEST_XRAY")


class ExitCaptureTests(unittest.TestCase):
    def test_runtime_category_fixed_ntstatus_and_signal(self):
        category=_XrayRuntimeCapture.category
        self.assertEqual(category(0xC0000005,set(),"nt"),"windows_access_violation")
        self.assertEqual(category(-1073741819,set(),"nt"),"windows_access_violation")
        self.assertEqual(category(0xC0000017,set(),"nt"),"windows_no_memory")
        self.assertEqual(category(-15,set(),"posix"),"signal_terminate")
        self.assertEqual(category(0,set(),"nt"),"exit_zero")
        self.assertEqual(category(2,set(),"nt"),"exit_nonzero")
        self.assertEqual(category(None,set(),"nt"),"exit_code_unavailable")

    def test_large_stderr_does_not_block_and_never_leaves_bytes(self):
        # 2 MB of a single line; a split marker and synthetic private text
        # follow. Process must exit promptly despite pipe output volume.
        code=("import os,sys,time;"
              "os.write(2,b'x'*2_000_000+b'\\npa');"
              "time.sleep(0.02);"
              "os.write(2,b'nic: Calling IP() on a DomainAddress. '+sys.argv[1].encode()+b'\\n');"
              "sys.exit(2)")
        child=subprocess.Popen([sys.executable,"-c",code,PRIVATE],stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE,close_fds=True)
        capture=_XrayRuntimeCapture(child)
        try:
            self.assertEqual(child.wait(timeout=8),2)
            detail=capture.detail(2)
            self.assertEqual(detail,{"exit_code":2,"exit_category":"go_socks_domain_address_panic",
                                     "stderr_present":True,"stderr_capture_complete":True})
            self.assertNotIn(PRIVATE,json.dumps(detail))
            self.assertEqual(capture._markers,{"go_socks_domain_address_panic","go_runtime_panic"})
            self.assertFalse(any(isinstance(v,(bytes,bytearray)) for v in vars(capture).values()))
        finally:
            if child.poll() is None:child.kill();child.wait(5)

    def test_exact_owned_instance_and_unknown_output(self):
        bridge=XrayBridge(Path("ignored-fixture"))
        child=subprocess.Popen([sys.executable,"-c","import sys; sys.stderr.write(sys.argv[1]); sys.exit(7)",PRIVATE],
                                stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        bridge.proc=child;bridge._runtime_capture=_XrayRuntimeCapture(child)
        try:
            child.wait(timeout=5)
            foreign=bridge.runtime_exit_detail(object())
            self.assertIsNone(foreign["exit_code"]);self.assertFalse(foreign["stderr_present"])
            actual=bridge.runtime_exit_detail(child)
            self.assertEqual(actual["exit_code"],7)
            self.assertEqual(actual["exit_category"],"exit_nonzero")
            self.assertTrue(actual["stderr_present"])
            self.assertNotIn(PRIVATE,json.dumps(actual))
        finally:bridge.stop()
        self.assertIsNone(bridge._runtime_capture)
        self.assertIsNone(bridge.runtime_exit_detail(child)["exit_code"])

    def test_runtime_fatal_priority(self):
        child=subprocess.Popen([sys.executable,"-c","import sys; sys.stderr.write('fatal error: out of memory\\n'); sys.exit(2)"],
                               stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        capture=_XrayRuntimeCapture(child)
        try:
            child.wait(timeout=5)
            self.assertEqual(capture.detail(2)["exit_category"],"go_out_of_memory")
        finally:
            if child.poll() is None:child.kill();child.wait(5)


def local_config():
    # Local-only generated VLESS/WS/TLS Xray bridge. No connection target is
    # contacted: the test stops at authenticated SOCKS UDP ASSOCIATE.
    nodes,report=parse("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?security=tls&type=ws&heartbeatPeriod=30#Synthetic")
    assert len(nodes)==1 and nodes[0]["backend"]=="xray"
    snap=initial();snap["subs"]=[{"nodes":nodes}]
    port=free_port(24500)
    cfg=compile_config(snap,19000,19100,"fixture-private-auth-0123456789",[19200,19201,19202,19203],
                       bridge_ports={nodes[0]["id"]:port})["_xray"]
    return cfg,port


class LocalUDPStress(unittest.TestCase):
    def test_explicit_empty_ip_not_accepted(self):
        config,_=local_config()
        self.assertNotIn("ip",config["inbounds"][0]["settings"])
        unsafe=copy.deepcopy(config)
        unsafe["inbounds"][0]["settings"]["ip"]=""
        with self.assertRaises(Exception):validate_bridge_config(unsafe)

    @unittest.skipUnless(XRAY,"verified local Xray fixture required")
    def test_repeated_authenticated_udp_associations_do_not_stop_core(self):
        with tempfile.TemporaryDirectory() as d:
            cfg,port=local_config()
            bridge=XrayBridge(Path(d),XRAY)
            bridge.start(cfg)
            owned=bridge.proc
            password=cfg["inbounds"][0]["settings"]["accounts"][0]["pass"].encode()
            def associate():
                with socket.create_connection(("127.0.0.1",port),timeout=5) as c:
                    c.settimeout(5)
                    c.sendall(b"\x05\x01\x02")
                    self.assertEqual(XrayBridge._recv_exact(c,2),b"\x05\x02")
                    user=b"smartroute";c.sendall(bytes((1,len(user)))+user+bytes((len(password),))+password)
                    self.assertEqual(XrayBridge._recv_exact(c,2),b"\x01\x00")
                    c.sendall(b"\x05\x03\x00\x01"+b"\x00"*6)
                    # Valid RFC 1928 UDP ASSOCIATE with unspecified source.
                    # No payload is sent, and hence no remote target traffic.
                    data=XrayBridge._recv_exact(c,10)
                    self.assertEqual(data[:4],b"\x05\x00\x00\x01")
                    self.assertEqual(data[4:8],socket.inet_aton("127.0.0.1"))
                    self.assertGreater(struct.unpack("!H",data[8:])[0],0)
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                    list(pool.map(lambda _:associate(),range(128)))
                self.assertIs(bridge.proc,owned)
                self.assertTrue(bridge.running,bridge.runtime_exit_detail(owned))
            finally:bridge.stop()


if __name__=="__main__":unittest.main()

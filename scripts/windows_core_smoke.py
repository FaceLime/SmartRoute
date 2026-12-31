"""Actual Windows owned-core lifecycle smoke. No TUN, DNS, external node traffic."""
from pathlib import Path
import os,secrets,sys,tempfile,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from engine import Core,download_core,download_xray,free_port
from routing import initial,compile_config,parse

def main():
    if os.name!='nt':raise SystemExit('Windows smoke must run on Windows')
    with tempfile.TemporaryDirectory(prefix='smartroute-core-smoke-') as d:
        root=Path(d)
        mihomo=download_core(root/'official-mihomo')
        xray=download_xray(root/'official-xray')
        nodes,report=parse('vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?security=tls&type=ws&heartbeatPeriod=1#LoopbackFixture')
        assert report['accepted']==1 and nodes[0]['backend']=='xray'
        snap=initial();snap['subs']=[{'nodes':nodes}]
        mixed=free_port(19000);controller=free_port(19100)
        ports=[];p=19200
        for _ in range(4):p=free_port(p);ports.append(p);p+=1
        bridge=free_port(22000);secret=secrets.token_urlsafe(32)
        cfg=compile_config(snap,mixed,controller,secret,ports,bridge_ports={nodes[0]['id']:bridge})
        assert cfg['tun']['enable'] is False and cfg['dns']['enable'] is False
        c=Core(root/'test-runtime',mihomo,xray)
        try:
            c.start(cfg)
            assert c.running and c.bridge.running
            assert c.job and c.bridge.job
            assert c.api('/configs')['tun']['enable'] is False
            # XrayBridge performs authenticated local SOCKS handshakes only.
            # Never issue CONNECT, probe the fixture, or activate system TUN.
        finally:c.stop()
        assert not c.running and not c.bridge.running
        # Same exact pinned binaries, still isolated. This test proves a
        # long-lived local socket survives a service-selector change and a
        # new connection follows the changed service. No system TUN/DNS.
        os.environ["SMARTROUTE_TEST_CORE"]=str(mihomo)
        os.environ["SMARTROUTE_TEST_XRAY"]=str(xray)
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tests"))
        from test_hot_selector_qa_030 import HotSelectorQA
        result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([
            HotSelectorQA("test_new_route_changes_existing_unrelated_socket_and_pids_remain")
        ]))
        if not result.wasSuccessful() or result.skipped:raise RuntimeError("Native isolated hot-selector continuity failed")
    print('Actual Windows isolated Mihomo/Xray lifecycle and Job Objects: PASS')
if __name__=='__main__':main()

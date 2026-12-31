"""Conservative no-op handling and value-free compatibility diagnostics."""
import base64
import json
from pathlib import Path
import tempfile
import unittest
import urllib.parse
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from routing import parse, SEMANTIC_CLASSES
from app import safe_count_report, Service

VL="vless://00000000-0000-4000-8000-000000000001@example.invalid:443?security=tls&type=tcp"
HY="hysteria2://synthetic-auth@example.invalid:443?sni=example.invalid"
WS=VL.replace("type=tcp","type=ws")
def add(uri,key,value):
    return uri+"&"+urllib.parse.urlencode({key:value})
def fm(uri,value):
    return add(uri,"fm",value)

class SemanticFieldsTests(unittest.TestCase):
    def assert_rejected(self,uri,category):
        nodes,report=parse(uri)
        self.assertEqual(nodes,[])
        self.assertEqual(report["rejected"],1)
        self.assertEqual(report["semantic_counts"],{category:1})
        return report
    def test_empty_fm_is_exact_same_mihomo_config_and_id(self):
        for uri in (VL,HY,WS):
            original=parse(uri)[0][0]
            for doc in ("{}",'{"tcp":[]}', '{"udp":[]}', '{ "udp": [], "tcp": [] }'):
                with self.subTest(uri=uri,doc=doc):
                    nodes,r=parse(fm(uri,doc))
                    self.assertEqual(nodes,[original])
                    self.assertEqual(r["semantic_counts"],{"fm_empty":1})
                    self.assertEqual(r["rejected"],0)
                    self.assertFalse(r["unsupported_fields"])
                    nodes,r=parse(uri+"\n"+fm(uri,doc))
                    self.assertEqual(len(nodes),1);self.assertEqual(r["duplicates"],1)
    def test_nonempty_and_malformed_never_dropped(self):
        cases=[
            ('{"tcp":[{"type":"fixture","settings":{"privateField":"sensitive-value"}}]}',"fm_tcp_mask"),
            ('{"udp":[{"type":"fixture","settings":{"privateField":"sensitive-value"}}]}',"fm_udp_mask"),
            ('{"tcp":[{}],"udp":[{}]}',"fm_tcp_udp_mask"),
            ('{"quicParams":{}}',"fm_quic"),('{"quicParams":null}',"fm_quic"),
            ('{"futureField":"sensitive-value"}',"fm_other"),
            ('{"tcp":null}',"fm_other"),('[]',"fm_other"),("null","fm_other"),
            ('{"tcp":[],"tcp":[]}',"fm_malformed"),
            ('{"udp":[{"key":NaN}]}',"fm_malformed"),
            ('not-json',"fm_malformed"),("","fm_malformed"),
            ('{"tcp":[],"padding":"'+("x"*16384)+'"}',"fm_oversize"),
        ]
        for uri in (VL,HY):
            for value,category in cases:
                with self.subTest(uri=uri,category=category):
                    if uri==HY and value=='{"quicParams":{}}':
                        nodes,report=parse(fm(uri,value))
                        self.assertEqual(len(nodes),1);self.assertEqual(nodes[0]["backend"],"xray")
                        self.assertEqual(report["semantic_counts"],{"fm_quic":1})
                    else:report=self.assert_rejected(fm(uri,value),category)
                    report_json=json.dumps(report)
                    for secret in ("privateField","sensitive-value","futureField","example.invalid","synthetic-auth","00000000-0000"):
                        self.assertNotIn(secret,report_json)
        self.assert_rejected(fm(fm(VL,"{}"),"{}"),"fm_duplicate")
        self.assert_rejected(fm("http://example.invalid:443?security=tls","{}"),"fm_wrong_protocol")
    def test_heartbeat_zero_only_websocket_and_exact_value(self):
        original=parse(WS)[0][0]
        self.assertEqual(parse(add(WS,"heartbeatPeriod","0"))[0],[original])
        self.assertEqual(parse(add(WS,"heartbeatPeriod","0"))[1]["semantic_counts"],{"heartbeat_zero":1})
        for v in ("1","30"):
            nodes,r=parse(add(WS,"heartbeatPeriod",v))
            self.assertEqual(len(nodes),1);self.assertEqual(nodes[0]["backend"],"xray")
            self.assertEqual(r["semantic_counts"],{"heartbeat_nonzero":1})
        self.assert_rejected(add(WS,"heartbeatPeriod","4294967295"),"heartbeat_nonzero")
        for v in ("-1","false","0.0","","00","4294967296"):
            self.assert_rejected(add(WS,"heartbeatPeriod",v),"heartbeat_invalid")
        for uri in (VL,HY,WS.replace("type=ws","type=httpupgrade")):
            self.assert_rejected(add(uri,"heartbeatPeriod","0"),"heartbeat_wrong_transport")
        self.assert_rejected(add(add(WS,"heartbeatPeriod","0"),"heartbeatPeriod","0"),"heartbeat_duplicate")
    def test_combined_fields_insecure_and_report_no_leaks(self):
        fixture="\n".join([fm(WS,"{}"),add(fm(WS,'{"tcp":[]}'),"heartbeatPeriod","0"),add(fm(WS,'{"tcp":[{}]}'),"heartbeatPeriod","25"),fm(VL,"{}")+"&allowInsecure=1"])
        text=base64.b64encode(fixture.encode()).decode()
        nodes,r=parse(text)
        self.assertEqual(len(nodes),1)
        self.assertEqual(r["duplicates"],1);self.assertEqual(r["insecure"],1)
        self.assertEqual(r["rejected"],2)
        self.assertEqual(r["semantic_counts"],{"fm_empty":3,"fm_tcp_mask":1,"heartbeat_nonzero":1,"heartbeat_zero":1})
        self.assertEqual(r["total"],r["accepted"]+r["rejected"]+r["duplicates"])
        report=safe_count_report({**r,"semantic_counts":{**r["semantic_counts"],"https://secret.invalid":55,"fm_quic":"secret","fm_other":501,"fm_malformed":True}})
        self.assertEqual(report["semantic_counts"],r["semantic_counts"])
        with tempfile.TemporaryDirectory() as d:
            s=Service(d,dev=True)
            try:
                s.import_sub({"name":"Private fixture","text":text})
                self.assertEqual(s.state()["subs"][0]["report"]["semantic_counts"],r["semantic_counts"])
                diagnostic=s.diagnostics()
                self.assertEqual(diagnostic["subscriptions"][0]["semantic_counts"],r["semantic_counts"])
                dump=json.dumps(diagnostic)
                for secret in ("Private fixture","example.invalid","00000000-0000","synthetic-auth"):
                    self.assertNotIn(secret,dump)
            finally:s.close()
if __name__=="__main__":unittest.main()

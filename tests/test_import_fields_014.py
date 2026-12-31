"""Diagnostic field names only, never URL, credentials or parameter values."""
import sys,json,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from routing import parse,safe_unknown_field
class UnsupportedFieldReport(unittest.TestCase):
    def test_vless_and_hy2_fields_counted(self):
        uri="vless://00000000-0000-4000-8000-000000000001@example.invalid:443?security=tls&type=tcp&customMode=SECRET-VALUE&pqv=PRIVATE-VALUE#private-label"
        hy="hysteria2://secret-password@example.invalid:443?sni=example.invalid&customMode=another-secret&newOption=value"
        nodes,r=parse(uri+"\n"+uri+"\n"+hy)
        self.assertEqual(len(nodes),0)
        self.assertEqual(r["unsupported_fields"],{"customMode":3,"newOption":1,"pqv":2})
        log=json.dumps(r)
        for s in ("SECRET-VALUE","PRIVATE-VALUE","private-label","secret-password","example.invalid","another-secret","00000000-0000"):
            self.assertNotIn(s,log)
    def test_opaque_keys_hidden(self):
        candidates=["ghp_abcdefghijklmnop","eyJabcdefghi","1234567890","abc.def","aaaaaaaaaaaaaaaaaaaaaa","hashabcdefabcdef"]
        for k in candidates:self.assertIsNone(safe_unknown_field(k),k)
        uri="vless://00000000-0000-4000-8000-000000000001@example.invalid:443?security=tls&type=tcp&"+'&'.join(k+'=secret' for k in candidates)
        _,r=parse(uri)
        self.assertEqual(r["unsupported_fields"],{})
        self.assertEqual(r["hidden_fields"],len(candidates))
if __name__=="__main__":unittest.main()

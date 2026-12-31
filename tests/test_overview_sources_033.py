"""Saved-source counts, not a network reachability assertion."""
import copy,pathlib,sys,tempfile,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from app import Service
from routing import parse
URI="ss://YWVzLTEyOC1nY206Zml4dHVyZQ@example.invalid:443"
class OverviewSourceTests(unittest.TestCase):
    def test_included_count_tracks_exclusion_and_effective_duplicates(self):
        with tempfile.TemporaryDirectory() as d:
            s=Service(d,dev=True)
            try:
                nodes,report=parse(URI)
                self.assertEqual(len(nodes),1)
                a={"id":"a","name":"Fixture","expiry":1,"updated":1,"auto":False,"url":"","nodes":nodes,"report":report}
                b={**a,"id":"b","expiry":None,"nodes":copy.deepcopy(nodes)}
                s.st["subs"]=[a,b]
                self.assertEqual([x["included_count"] for x in s.state()["subs"]],[1,1])
                s.action("exclude",{"node":nodes[0]["id"],"excluded":True})
                self.assertEqual([x["included_count"] for x in s.state()["subs"]],[0,0])
                self.assertTrue(s.state()["nodes"][nodes[0]["id"]]["excluded"])
            finally:s.close();s.store.db.close()
if __name__=="__main__":unittest.main()

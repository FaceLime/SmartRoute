"""Portable owner drains the database before relinquishing its instance lock."""
import json,pathlib,sqlite3,tempfile,unittest,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from desktop import LocalRuntime
class OwnerDataReleaseTests(unittest.TestCase):
    def test_uncertain_shutdown_preserves_vault_and_marker_reopens_history(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d)/"data"
            with LocalRuntime(root,dev=True,portable=True) as rt:
                s=rt.service
                s.st["settings"]["timeout"]=8;s.store.save()
                s.store.event("Synthetic retained history")
                s.tun["cleanup"]="uncertain";s._tun_marker.write_text(json.dumps({"boot":1}))
                connection=s.store.db
            with self.assertRaises(sqlite3.ProgrammingError):connection.execute("SELECT 1")
            with LocalRuntime(root,dev=True,portable=True) as rt:
                s=rt.service;self.assertEqual(s.st["settings"]["timeout"],8)
                self.assertEqual(s.tun["cleanup"],"uncertain")
                self.assertTrue(s._tun_marker.exists())
                self.assertEqual(s.store.db.execute("SELECT COUNT(*) FROM events WHERE msg=?",("Synthetic retained history",)).fetchone()[0],1)
                self.assertFalse(s.core.running)
if __name__=="__main__":unittest.main()

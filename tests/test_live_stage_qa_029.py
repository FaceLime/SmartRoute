"""Additional independent live-stage rejection tests using synthetic ZIPs."""
import copy,io,json,sys,tempfile,unittest,zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import app,updater
import test_live_updater_029 as live
import test_portable_014 as old

class LiveStageIndependentQA(unittest.TestCase):
    def test_exact_ready_boolean_and_aborted_or_copied_stage_cannot_replay(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);u=live.staged(root);pointer=root/'updates/current.json';stage=u.stage_live(live.NEXT)
            with self.assertRaises(updater.UpdateError):u.commit_live(stage,lambda:1)
            with self.assertRaises(updater.UpdateError):u.commit_live(copy.deepcopy(stage),lambda:True)
            self.assertFalse(pointer.exists());self.assertIsNone(u.launch_path);u.abort_live(stage)
            with self.assertRaises(updater.UpdateError):u.commit_live(stage,lambda:True)
            next_stage=u.stage_live(live.NEXT);self.assertNotEqual(stage['directory'],next_stage['directory'])
            with self.assertRaises(updater.UpdateError):u.commit_live(stage,lambda:True)
            self.assertFalse(pointer.exists());u.abort_live(next_stage)
    def test_mutated_cache_private_stage_or_previous_pointer_never_launches(self):
        for cause in ('cache','pointer','private_stage'):
            with tempfile.TemporaryDirectory() as d:
                root=Path(d);u=live.staged(root);pointer=root/'updates/current.json';stage=u.stage_live(live.NEXT)
                if cause=='cache':u._cache_path(stage['release']).write_bytes(b'synthetic corrupted archive')
                elif cause=='pointer':pointer.write_bytes(b'synthetic foreign pointer')
                else:stage['manifest']['owner_api']=2
                with self.assertRaises(updater.UpdateError):u.verify_live_for_launch(stage)
                with self.assertRaises(updater.UpdateError):u.commit_live(stage,lambda:True)
                if cause=='pointer':self.assertEqual(pointer.read_bytes(),b'synthetic foreign pointer')
                else:self.assertFalse(pointer.exists())
                self.assertIsNone(u.launch_path)
    def test_duplicate_oversized_extra_or_wrong_version_sidecar_deferred(self):
        manifest={'schema':1,'layout':'session-owner','ui_version':live.NEXT,'session_protocol':1,'owner_api':1,'ui_only_compatible':True}
        for raw in (b'{"schema":1,"schema":1}',b'{'*4097,json.dumps({**manifest,'extra':'synthetic'}).encode(),json.dumps({**manifest,'ui_version':app.APP_VERSION}).encode(),json.dumps({**manifest,'owner_api':True}).encode(),json.dumps({**manifest,'ui_only_compatible':1}).encode()):
            with tempfile.TemporaryDirectory() as d:
                root=Path(d);archive=io.BytesIO(old.portable_blob(live.NEXT))
                with zipfile.ZipFile(archive,'a') as z:z.writestr('SmartRoute/_internal/'+updater.LIVE_MANIFEST,raw)
                u=live.staged(root,blob=archive.getvalue());stage=u.stage_live(live.NEXT);self.assertFalse(stage['compatible']);self.assertIsNone(stage['launcher']);self.assertIsNotNone(u.staged);self.assertFalse((root/'updates/current.json').exists());self.assertIsNone(u.launch_path)
if __name__=='__main__':unittest.main()

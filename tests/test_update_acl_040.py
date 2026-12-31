"""Synthetic update ACL repair planning; never modify real Windows ACLs."""
import copy,hashlib,json,pathlib,tempfile,unittest,sys,os
from unittest.mock import patch,Mock
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import updater,update_acl,portable,desktop,elevation
from test_portable_014 import portable_blob,NEXT
from test_updater_012 import APP_VERSION
class Transport:
    def __init__(self,metadata):self.metadata=metadata;self.tags=[]
    def _manifest(self,tag):self.tags.append(tag);return copy.deepcopy(self.metadata)
def prepared(root):
    root=pathlib.Path(root);updates=root/'updates';versions=root/'versions';updates.mkdir();versions.mkdir()
    blob=portable_blob(NEXT);digest=hashlib.sha256(blob).hexdigest();asset=updates/f'asset-{digest}.zip';asset.write_bytes(blob)
    extracted=updater.safe_extract(asset,root/'stage',NEXT,True);directory=versions/f'v{NEXT}-{digest[:12]}-12345678';extracted.rename(directory)
    name=f'SmartRoute-{NEXT}-Portable-Windows.zip';meta={'draft':False,'prerelease':False,'tag_name':'v'+NEXT,'body':'fixture','assets':[{'name':name,'state':'uploaded','size':len(blob),'digest':'sha256:'+digest,'browser_download_url':f'{updater.GITHUB}v{NEXT}/{name}'}]}
    release=updater.parse_release(meta,APP_VERSION,True);(updates/'current.json').write_text(json.dumps({'schema':1,'release':release,'directory':directory.name}));return asset,directory,meta
class RepairTests(unittest.TestCase):
    def test_exact_verified_archive_and_members_only(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);asset,folder,meta=prepared(root);t=Transport(meta);plan=updater._repair_update_plan(root,t)
            self.assertEqual(t.tags,['v'+NEXT]);self.assertIn(asset,plan);self.assertIn(folder/'SmartRoute.exe',plan);self.assertIn(folder/'_internal'/'web'/'app.js',plan);self.assertTrue(all(update_acl.scoped(root,p) for p in plan));self.assertNotIn(root/'updates/current.json',plan);self.assertNotIn(root/'settings.dpapi',plan)
    def test_tampered_zip_manifest_tree_or_links_rejected_before_grant(self):
        for kind in ('wrong_official','missing_manifest','tree','hardlink','unknown_version','zip'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as d:
                root=pathlib.Path(d);asset,folder,meta=prepared(root)
                if kind=='wrong_official':meta['assets'][0]['digest']='sha256:'+'f'*64
                elif kind=='missing_manifest':meta=None
                elif kind=='tree':(folder/'unexpected.exe').write_text('fixture')
                elif kind=='hardlink':os.link(folder/'SmartRoute.exe',root/'outside.exe')
                elif kind=='unknown_version':(root/'versions'/f'v{NEXT}-ffffffffffff-12345678').mkdir()
                elif kind=='zip':asset.write_bytes(b'changed')
                with self.assertRaises((updater.UpdateError,OSError,ValueError)):updater._repair_update_plan(root,Transport(meta))
    def test_grant_uses_verified_handles_not_reopened_paths(self):
        import contextlib
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);asset,folder,meta=prepared(root);opened={};granted=[];closed=[]
            @contextlib.contextmanager
            def fake_lock(path,**kwargs):
                # Simulate object identities distinct from path names. Keep
                # the original exact handle even if path identity is swapped.
                path=pathlib.Path(path);identity=object();opened[(path,kwargs.get('write',False))]=identity
                try:yield identity
                finally:closed.append(identity)
            with patch.object(update_acl,'locked_path',fake_lock),patch.object(update_acl,'linked_token',return_value=1),patch.object(update_acl,'close'),patch.object(update_acl,'grant',side_effect=lambda h,*args:granted.append(h) or True):
                with update_acl.VerifiedHandles(root,'fixture') as verified:
                    plan=updater._repair_update_plan(root,Transport(meta),verified)
                    old=opened[(asset,True)];asset.rename(asset.with_suffix('.original'));asset.write_bytes(b'substituted')
                    # No path reopen at grant; only the held verified object is
                    # eligible, never the substituted regular file.
                    self.assertEqual(verified.grant(plan),len(plan));self.assertIn(old,granted);self.assertFalse(closed)
                    with self.assertRaises(update_acl.UpdateAccessError):verified.grant([root/'updates'/('asset-'+'f'*64+'.zip')])
                self.assertIn(old,closed)

    def test_exact_identity_and_lock_repair_only(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);portable.prepare_data_root(root,dev=True)
            with desktop.instance_lock(root):
                with self.assertRaises(desktop.StartupError):
                    with desktop.instance_lock(root,repair_update=True):pass
            # The normal startup path remains strict. Recovery-only validation
            # checks roots/lock, not opaque protected update descendants.
            (root/'updates').mkdir();target=root/'updates'/'bad'
            target.symlink_to(root/'history.sqlite3')
            with self.assertRaises(portable.PortableError):portable.validate_data_root(root)
            portable.validate_update_repair_root(root)
    def test_scope_and_rx_only(self):
        root=pathlib.Path('/fixture/data');self.assertTrue(update_acl.scoped(root,root/'updates'/('asset-'+'a'*64+'.zip')));self.assertFalse(update_acl.scoped(root,root/'updates'/'current.json'));self.assertFalse(update_acl.scoped(root,root/'settings.dpapi'));self.assertFalse(update_acl.scoped(root,root/'versions'/'unknown'/'file'))
        for mask in (update_acl.R,update_acl.RX):self.assertEqual(mask&(0x2|0x4|0x10000|0x40000|0x80000),0)
    def test_staging_scope_and_failure_before_cache_promotion(self):
        root=pathlib.Path('/fixture/data');self.assertTrue(update_acl.scoped(root,root/'updates'/'download-abcdefgh'/'asset.zip',True));self.assertTrue(update_acl.scoped(root,root/'versions'/'.live-abcdefgh'/'unpacked'/'SmartRoute'/'_internal'/'web'/'app.js',True));self.assertFalse(update_acl.scoped(root,root/'updates'/'download-abcdefgh'/'asset.zip'));self.assertFalse(update_acl.scoped(root,root/'settings.dpapi',True))
    def test_uac_child_mismatched_identity_fails_before_repair(self):
        with patch.object(elevation,'verified_executable'),patch.object(elevation,'admin',return_value=True),patch.object(elevation,'user_sid',return_value='S-1-5-21-99'),patch.object(elevation,'root_digest',return_value='f'*64):
            with self.assertRaises(elevation.ElevationError):elevation.verify_update_acl_repair_child('unused',['S-1-5-21-1','f'*64])
if __name__=='__main__':unittest.main()

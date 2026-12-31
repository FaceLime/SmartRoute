"""Windows disposable ACL and DPAPI storage regression (no actual user data).

Only new test directories under TemporaryDirectory receive a temporary LIST
DIRECTORY deny for the current test SID. The deny is removed in finally.
No system ACL, user profile, real subscription, network or UAC is changed.
"""
from pathlib import Path
import hashlib,os,subprocess,sys,tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from elevation import user_sid
from engine import Vault
from routing import initial
from portable import PortableError,validate_data_root,prepare_data_root,create_webview_session,cleanup_webview_session,load_legacy_settings

def main():
    if os.name!='nt':raise SystemExit('Windows smoke must run on Windows')
    sid='*'+user_sid();icacls=Path(os.environ['SystemRoot'])/'System32'/'icacls.exe'
    def acl(path,*args):
        subprocess.run([str(icacls),str(path),*args,'/q'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    def denied(path):
        try:
            with os.scandir(path) as scan:list(scan)
        except PermissionError:return True
        return False
    with tempfile.TemporaryDirectory(prefix='smartroute-storage-smoke-') as td:
        base=Path(td);data=base/'data';data.mkdir()
        old=data/'webview'/'locked';old.mkdir(parents=True);(old/'fixture.txt').write_text('preserve',encoding='utf-8')
        acl(old,'/deny',sid+':(RD)')
        try:
            assert denied(old),'test directory was not actually denied'
            validate_data_root(data)
            profile=create_webview_session(data)
            identity=profile.lstat();assert cleanup_webview_session(data,profile,(identity.st_dev,identity.st_ino))
        finally:acl(old,'/remove:d',sid)
        assert (old/'fixture.txt').read_text(encoding='utf-8')=='preserve'
        critical=data/'core'/'locked';critical.mkdir(parents=True)
        acl(critical,'/deny',sid+':(RD)')
        try:
            assert denied(critical),'test core directory was not actually denied'
            try:validate_data_root(data)
            except PortableError as e:assert 'ядра' in str(e) and str(base) not in str(e)
            else:raise AssertionError('unreadable sensitive directory did not fail closed')
        finally:acl(critical,'/remove:d',sid)
        # DPAPI is exercised using a completely synthetic legacy vault. New
        # portable storage must not read or copy it until explicitly requested.
        legacy=base/'old';legacy.mkdir();(legacy/'instance.lock').write_bytes(b'0')
        value=initial();value['subs']=[{'name':'Synthetic local fixture','nodes':[]}]
        vault=legacy/'settings.dpapi';Vault(vault,False).save(value);before=hashlib.sha256(vault.read_bytes()).digest()
        fresh=base/'fresh';report=prepare_data_root(fresh,legacy,False)
        assert report['status']=='new' and not (fresh/'settings.dpapi').exists()
        assert load_legacy_settings(legacy,fresh,False)['subs'][0]['name']=='Synthetic local fixture'
        assert not (fresh/'settings.dpapi').exists() and hashlib.sha256(vault.read_bytes()).digest()==before
    print('Actual Windows disposable cache ACL, sensitive-path protection, DPAPI and explicit legacy lock: PASS')
if __name__=='__main__':main()

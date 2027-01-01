"""CI only: official pinned archives, synthetic fixtures, no network system changes."""
import hashlib,io,sys,urllib.request,zipfile
from pathlib import Path
root=Path(sys.argv[1]);root.mkdir(parents=True,exist_ok=True)
assets=[('mihomo','https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-windows-amd64-v1-v1.19.36.zip','a8d1ed596cf647bcc6075a4b277c75b5a11335e4c8d894efc3d663c412f99da1'),('xray','https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip','911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d')]
for name,url,expected in assets:
    with urllib.request.urlopen(url,timeout=90) as r:raw=r.read(60_000_001)
    if len(raw)>60_000_000 or hashlib.sha256(raw).hexdigest()!=expected:raise SystemExit('Official archive verification failed')
    (root/url.rsplit('/',1)[1]).write_bytes(raw)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        files=[i for i in z.infolist() if i.filename.lower().endswith('.exe') and name in Path(i.filename).name.lower() and 0<i.file_size<150_000_000]
        if len(files)!=1:raise SystemExit('Unexpected official binary archive')
        (root/(name+'.exe')).write_bytes(z.read(files[0]))

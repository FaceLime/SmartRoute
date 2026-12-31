"""Download exact official Linux Xray for local-only automated tests."""
import hashlib,io,sys,urllib.request,zipfile
from pathlib import Path
URL='https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip'
SHA256='70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e'
path=Path(sys.argv[1]).resolve()
with urllib.request.urlopen(URL,timeout=90) as r:data=r.read(60_000_001)
if len(data)>60_000_000 or hashlib.sha256(data).hexdigest()!=SHA256:raise SystemExit('Official Xray test archive checksum does not match')
with zipfile.ZipFile(io.BytesIO(data)) as archive:
    members=[i for i in archive.infolist() if i.filename=='xray' and 0<i.file_size<150_000_000]
    if len(members)!=1:raise SystemExit('Unexpected official Xray archive structure')
    binary=archive.read(members[0])
path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(binary);path.chmod(0o700)
print(path)

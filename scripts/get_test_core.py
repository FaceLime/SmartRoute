"""Get the official pinned Linux binary for automated integration tests."""
import gzip, hashlib, os, sys, urllib.request
from pathlib import Path
URL="https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-linux-amd64-v1-v1.19.36.gz"
SHA256="5777e4707c64d3b49767509e052783345353d676df04652c50ac4795526f2f0d"
path=Path(sys.argv[1]).resolve()
with urllib.request.urlopen(URL,timeout=90) as r:
    data=r.read(60_000_001)
if len(data)>60_000_000 or hashlib.sha256(data).hexdigest()!=SHA256:
    raise SystemExit("Official test core checksum does not match")
path.parent.mkdir(parents=True,exist_ok=True)
path.write_bytes(gzip.decompress(data));path.chmod(0o700)
print(path)

"""Collect dependency licensing notices from exact Cargo.lock build, no network itself."""
import argparse, json, shutil, subprocess
from pathlib import Path

def main():
 p=argparse.ArgumentParser();p.add_argument('destination',type=Path);args=p.parse_args();dest=args.destination;dest.mkdir(parents=True,exist_ok=True)
 meta=json.loads(subprocess.check_output(['cargo','metadata','--locked','--format-version','1','--filter-platform','x86_64-pc-windows-msvc'],text=True,encoding='utf-8'))
 reachable={x['id'] for x in meta['resolve']['nodes']};lines=['Third-party package notices (Cargo dependency graph; runtime and build dependencies).','Application intentionally uses Slint under the royalty-free desktop terms with the required attribution.','The following package licenses and any provided notices retain their own terms.','']
 for pkg in sorted(meta['packages'],key=lambda x:(x['name'],x['version'])):
  if pkg['id'] not in reachable or pkg.get('source') is None:continue
  name=f"{pkg['name']}-{pkg['version']}";root=Path(pkg['manifest_path']).parent;out=dest/name
  matched=[]
  for file in root.iterdir():
   if file.is_file() and file.name.upper().startswith(('LICENSE','LICENCE','COPYING','NOTICE','COPYRIGHT','UNLICENSE')):
    matched.append(file)
  if pkg.get('license_file'):
   f=root/pkg['license_file']
   if f.is_file() and f.resolve().is_relative_to(root.resolve()) and f not in matched:matched.append(f)
  # Slint includes multiple exact terms, preserved in LICENSES.
  for folder in ('LICENSES','licenses'):
   d=root/folder
   if d.is_dir():matched.extend(x for x in d.iterdir() if x.is_file())
  if matched:
   out.mkdir(exist_ok=True)
   for file in matched:
    if file.stat().st_size<=2*1024*1024:
     shutil.copy2(file,out/(file.parent.name+'-'+file.name if file.parent!=root else file.name))
  lines.append(f"{name} : {pkg.get('license') or pkg.get('license_file') or 'See upstream license'}")
 (dest/'PACKAGES.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8')
if __name__=='__main__':main()

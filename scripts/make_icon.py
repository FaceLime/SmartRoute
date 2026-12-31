"""Deterministic SmartRoute multi-resolution Windows icon, no extra packages.

The original design is a three-node branching route on a navy rounded tile.
Renders true anti-aliased RGBA PNG frames inside a Windows ICO container.
"""
from pathlib import Path
import math, struct, zlib, argparse

SIZES=(16,20,24,32,40,48,64,128,256)

def chunk(tag,data):
    body=tag+data
    return struct.pack('>I',len(data))+body+struct.pack('>I',zlib.crc32(body)&0xffffffff)

def segment(x,y,a,b):
    ax,ay=a;bx,by=b;dx=bx-ax;dy=by-ay
    t=max(0.0,min(1.0,((x-ax)*dx+(y-ay)*dy)/(dx*dx+dy*dy)))
    return math.hypot(x-ax-t*dx,y-ay-t*dy)

def rounded_dist(x,y,cx,cy,half,r):
    qx=abs(x-cx)-(half-r);qy=abs(y-cy)-(half-r)
    return math.hypot(max(qx,0),max(qy,0))+min(max(qx,qy),0)-r

def sample(x,y):
    d=rounded_dist(x,y,128,128,119,44)
    if d>0:return (0,0,0,0)
    t=max(0,min(1,(x+y)/512))
    bg=(round(18-9*t),round(40-17*t),round(57-26*t),255)
    if d>=-3:bg=(46,89,108,255)
    # The split is deliberate: one trunk, two destination nodes.
    start=(57,193);junction=(118,132);top=(184,66);end=(200,174)
    teal=(111,240,208,255);blue=(115,177,255,255);dark=(12,28,40,255)
    color=bg
    if min(segment(x,y,junction,(160,174)),segment(x,y,(160,174),end))<=9:color=blue
    if min(segment(x,y,start,junction),segment(x,y,junction,top))<=10:color=teal
    for p,r,c in ((start,18,teal),(top,20,teal),(end,19,blue)):
        rho=math.hypot(x-p[0],y-p[1])
        if rho<r:color=c
        if rho<r*.42:color=dark
    if math.hypot(x-junction[0],y-junction[1])<=15:color=(235,255,249,255)
    if math.hypot(x-junction[0],y-junction[1])<=6:color=dark
    return color

def png_frame(size):
    # Supersampling is higher at small sizes where the taskbar icon matters most.
    ss=5 if size<=64 else 2
    scale=256/(size*ss);rows=bytearray()
    for y in range(size):
        rows.append(0)
        for x in range(size):
            accum=[0,0,0,0]
            for i in range(ss):
                for j in range(ss):
                    c=sample((x*ss+j+.5)*scale,(y*ss+i+.5)*scale)
                    accum[3]+=c[3]
                    for k in range(3):accum[k]+=c[k]*c[3]
            a=accum[3]
            rows.extend([round(accum[k]/a) if a else 0 for k in range(3)]+[round(a/(ss*ss))])
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',size,size,8,6,0,0,0))+chunk(b'IDAT',zlib.compress(rows,9))+chunk(b'IEND',b'')

def make_icon(path,preview=None):
    images=[png_frame(n) for n in SIZES];header=struct.pack('<HHH',0,1,len(images));offset=6+16*len(images)
    entries=[]
    for size,frame in zip(SIZES,images):
        dim=size if size<256 else 0
        entries.append(struct.pack('<BBBBHHII',dim,dim,0,0,1,32,len(frame),offset));offset+=len(frame)
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(header+b''.join(entries)+b''.join(images))
    if preview:Path(preview).write_bytes(images[-1])
    return path

def frames(path):
    data=Path(path).read_bytes();reserved,typ,count=struct.unpack_from('<HHH',data)
    if reserved or typ!=1 or count!=len(SIZES):raise ValueError('Invalid SmartRoute icon')
    return [data[offset:offset+length] for i in range(count) for _,_,_,_,_,_,length,offset in [struct.unpack_from('<BBBBHHII',data,6+16*i)]]

def verify_embedded(exe,icon):
    """Require every custom ICO frame in the executable's RT_ICON resources."""
    import pefile
    with pefile.PE(str(exe)) as pe:
        resources=[]
        for item in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if item.id!=3:continue # RT_ICON
            for icon_entry in item.directory.entries:
                for lang in icon_entry.directory.entries:
                    obj=lang.data.struct
                    resources.append(pe.get_data(obj.OffsetToData,obj.Size))
        if not all(frame in resources for frame in frames(icon)):
            raise RuntimeError('SmartRoute.exe missing custom icon resources')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('out');p.add_argument('--preview');a=p.parse_args();make_icon(a.out,a.preview)

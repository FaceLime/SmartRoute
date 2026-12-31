"""Windows-only proof the distributed GUI has no console and starts/exits."""
import pathlib, struct, subprocess, sys
def verify(path, expected):
    data=pathlib.Path(path).read_bytes()
    assert data[:2] == b'MZ'
    pe=struct.unpack_from('<I',data,0x3c)[0]
    assert data[pe:pe+4] == (b'PE'+bytes(2)) and struct.unpack_from('<H',data,pe+4)[0] == 0x8664
    optional=pe+24
    assert struct.unpack_from('<H',data,optional)[0] == 0x20b
    actual=struct.unpack_from('<H',data,optional+68)[0]
    assert actual==expected, f'Unexpected PE subsystem {actual}, wanted {expected}'
    print(f'{pathlib.Path(path).name}: PE subsystem {actual}',flush=True)
if __name__=='__main__':
    gui,bench=sys.argv[1:]
    verify(gui,2);verify(bench,3)
    subprocess.run([gui,'--benchmark-seconds','2'],timeout=20,check=True)
    print('GUI-only native demo opened and exited successfully.')

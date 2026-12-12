"""Build a small Linux initramfs from pinned arm64 packages. Python 3.14."""
from pathlib import Path
import gzip, hashlib, json, os, struct, subprocess, tarfile, zlib

import sys
TOOLS=Path(__file__).resolve().parent
sys.path.insert(0,str(TOOLS.parent/'src'))
from app.router import CONFIG, DIST, SRC, configs
CACHE=TOOLS/'.cache'
GUEST=TOOLS/'rootfs'
files = {}

def put(path, data=b'', mode=0o100755):
    path = str(path).strip('/')
    if '/' in path:
        parent = path.rsplit('/',1)[0]
        if parent not in files:
            put(parent,mode=0o40755)
    files[path]=(mode,data)

def archive(entries):
    buf=bytearray()
    def pad():
        buf.extend(bytes(-len(buf)%4))
    for i,(name,(mode,data)) in enumerate([*entries.items(),('TRAILER!!!',(0,b''))]):
        name=name.encode()+b'\0'
        fields=[i+1,mode,0,0,1,0,len(data),0,0,0,0,len(name),0]
        buf.extend(b'070701'+b''.join(b'%08x'%v for v in fields)+name)
        pad()
        buf.extend(data)
        pad()
    buf.extend(bytes(-len(buf)%512))
    return bytes(buf)

def kernel(t):
    boot=t.extractfile('boot/vmlinuz-virt').read()
    off,size=struct.unpack_from('<II',boot,8)
    raw=zlib.decompress(boot[off:off+size],31)
    assert raw[56:60]==b'ARM\x64'
    (DIST/'Image.gz').write_bytes(gzip.compress(raw,compresslevel=3))
    dep=next(x for x in t.getnames() if x.endswith('/modules.dep'))
    base=dep[:-11]
    paths={}
    deps={}
    for line in t.extractfile(dep).read().decode().splitlines():
        path,rest=line.split(':')
        paths[Path(path).name.split('.')[0]]=path
        deps[path]=rest.split()
    order=[]
    def include(path):
        if path in order:return
        for child in deps[path]:include(child)
        order.append(path)
    for name in ('af_packet virtio_mmio virtio_net nf_tables nft_ct nft_chain_nat '
                 'nft_masq nft_log nft_limit nf_log_syslog nft_nat nft_reject nf_conntrack nf_conntrack_netlink').split():
        if name in paths:include(paths[name])
    for path in order:
        put('mod/'+Path(path).stem,gzip.decompress(t.extractfile(base+path).read()))
    put('etc/modules',''.join('/mod/'+Path(p).stem+'\n' for p in order).encode())

def packages():
    CACHE.mkdir(exist_ok=True)
    for name,(url,digest) in json.loads((TOOLS/'packages.json').read_text()).items():
        apk=CACHE/(name+'.apk')
        if not apk.exists():
            subprocess.run(['curl','-fsSL',url,'-o',str(apk)],check=True)
        if hashlib.sha256(apk.read_bytes()).hexdigest()!=digest:raise ValueError(name)
        with tarfile.open(apk,ignore_zeros=True) as t:
            if name=='linux-virt':
                kernel(t)
                continue
            for f in t:
                n=f.name
                if name=="conntrack-tools" and not n.endswith("/conntrack"):continue
                if name == 'python3':
                    # Only the interpreter and stdlib used by the loopback list resolver.
                    if not (n == 'usr/bin/python3.12' or n.startswith('usr/lib/libpython3.12.so')
                            or n.startswith('usr/lib/python3.12/') and n.endswith(('.py', '.so'))):
                        continue
                if not (n.startswith(('bin/','sbin/','usr/bin/','usr/sbin/','lib/','usr/lib/','etc/ssl/'))):continue
                if f.issym():put(n,f.linkname.encode(),0o120777)
                elif f.isfile():put(n,t.extractfile(f).read(),0o100000|f.mode)

def overlay():
    for f in GUEST.rglob('*'):
        if not f.is_file():continue
        path=f.relative_to(GUEST)
        source=CONFIG/f.name if path.parent==Path('etc') else f
        put(path.as_posix(),source.read_bytes().replace(b'\r\n',b'\n'))
    put('sbin/dnsmasq.py', (SRC/'providers'/'dnsmasq.py').read_bytes())
    for d in 'proc sys dev run tmp var/log var/run'.split():
        put(d,mode=0o40755)
    put('bin/sh',b'busybox',0o120777)
    put('etc/passwd',b'root:x:0:0:root:/:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n')
    put('etc/group',b'root:x:0:\nnogroup:x:65534:\n')
    put('etc/resolv.conf',b'nameserver 127.0.0.1\n')

if __name__=='__main__':
    configs()
    DIST.mkdir(parents=True,exist_ok=True)
    packages()
    overlay()
    (DIST/'root.gz').write_bytes(gzip.compress(archive(files),compresslevel=3))
    for p in ['Image.gz','root.gz']: print(p,(DIST/p).stat().st_size)

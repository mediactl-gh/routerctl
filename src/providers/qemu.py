"""ARM64 guest, SLIRP uplink, and QMP port mappings."""
import json, socket, subprocess, sys
from .runtime import emulator


def ensure_images(src, dist, settings):
    build = src.parent / 'linux' / 'build.py'
    root = dist / 'root.gz'
    inputs = [build, build.with_name('packages.json'), src / 'providers' / 'dnsmasq.py',
              *settings, *(build.parent / 'rootfs').rglob('*')]
    if root.is_file() and (dist / 'Image.gz').is_file():
        built = root.stat().st_mtime_ns
        if all(not p.is_file() or p.stat().st_mtime_ns <= built for p in inputs):
            return
    subprocess.run([sys.executable, '-B', str(build)], check=True)


def connect_monitor(control):
    with control.accept()[0] as connection:
        connection.settimeout(5)
        stream = connection.makefile('rwb', buffering=0)
    control.close()
    try:
        if 'QMP' not in json.loads(stream.readline()):
            raise RuntimeError('Missing QEMU greeting')
        monitor(stream)
        return stream
    except BaseException:
        stream.close()
        raise


def listener():
    s=socket.socket()
    s.bind(('127.0.0.1',0))
    s.listen(1)
    s.settimeout(60)
    return s

def monitor(stream, command=None):
    request = dict(execute='qmp_capabilities') if command is None else dict(
        execute='human-monitor-command', arguments={'command-line': command})
    stream.write(json.dumps(request).encode()+b'\n')
    while True:
        reply = json.loads(stream.readline())
        if 'error' in reply:
            raise RuntimeError(reply['error']['desc'])
        if 'return' in reply:
            return reply['return']


def forward(stream, key, add, wan_address):
    proto, port = key.split()
    source = f'{proto}:127.0.0.1:{port}'
    command = f'hostfwd_add u {source}-{wan_address}:{port}' if add else f'hostfwd_remove u {source}'
    result = monitor(stream, command).strip()
    if result and (add or not result.endswith(' removed')):
        raise RuntimeError(result)


def launch(link, mac, *, dist, wan_address, wan_mac, feed=None, profiles=False,
           configured=False, forwards=(), responses=False, control=None):
    cmd=[str(emulator()),'-machine','virt','-cpu','cortex-a72','-m','256',
         '-nodefaults','-display','none','-serial','stdio','-kernel',str(dist/'Image.gz'),'-initrd',str(dist/'root.gz'),
         '-append','console=ttyAMA0 loglevel=3']
    if profiles:cmd[-1]+=' profiles'
    if configured:cmd[-1]+=' configured'
    if responses:cmd[-1]+=' respond'
    if feed:
        cmd[-1]+=' telemetry'
        cmd+=['-device','virtio-serial-device','-chardev',
              f'socket,id=stats,host=127.0.0.1,port={feed.getsockname()[1]},server=off',
              '-device','virtserialport,chardev=stats,name=router.state,nr=1']
    if control:
        cmd += ['-qmp', f'tcp:127.0.0.1:{control.getsockname()[1]}']
    uplink='user,id=u,ipv6=off'
    for mapping in forwards:
        proto,port=mapping.split()
        uplink+=f',hostfwd={proto}:127.0.0.1:{port}-{wan_address}:{port}'
    cmd+=['-netdev',uplink,'-device',f'virtio-net-device,netdev=u,mac={wan_mac}']
    port=link.getsockname()[1]
    cmd+=['-netdev',f'stream,id=l,server=off,addr.type=inet,addr.host=127.0.0.1,addr.port={port}',
              '-device',f'virtio-net-device,netdev=l,mac={mac}']
    return subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,stdin=subprocess.PIPE)

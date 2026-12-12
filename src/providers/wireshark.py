"""Launch TShark and stream decoded HTTP fields to the caller."""
import os
from ipaddress import IPv4Address
from pathlib import Path
import shutil
import subprocess
import threading

FIELDS = ('frame.time_epoch', 'ip.src', 'tcp.srcport', 'ip.dst', 'tcp.dstport',
          '@http', 'http2.streamid', 'http2.headers.method', 'http2.headers.path',
          'http2.headers.status', '@http2.data.data')


def executable():
    exe = Path(shutil.which('tshark') or Path(os.getenv('ProgramFiles', ''))/'Wireshark'/'tshark.exe')
    return exe if exe.is_file() else None


def start(path, accept, warning):
    exe = executable()
    if not exe:
        raise ValueError('TLS keys require TShark. Install Wireshark or omit --keys.')
    if not Path(path).is_file():
        raise ValueError('Supply an existing NSS session key log.')
    fields = [*FIELDS, 'eth.src']
    args = [exe, '-n', '-l', '-r', '-', '-o', 'tls.keylog_file:'+str(Path(path).resolve()),
            '-Y', 'tls && tcp && (http || http2)', '-T', 'fields', '-E', 'occurrence=f']
    for field in fields:
        args.extend(('-e', field))
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))

    def read():
        with proc.stdout:
            for line in proc.stdout:
                try:
                    fields = line.rstrip(b'\r\n').decode('utf8', 'replace').split('\t')
                    accept(fields)
                except ValueError:
                    warning('Skipped incomplete TLS decoder output.')
        if proc.wait():
            warning('TShark failed. Check version, capture format and key log.')

    proc.reader = threading.Thread(target=read, daemon=True)
    proc.reader.start()
    return Dissector(proc)


class Dissector:
    """Own TShark pipes, lifetime and reader synchronization."""
    def __init__(self, process):
        self.process = process

    def write(self, data):
        self.process.stdin.write(data)

    def flush(self):
        self.process.stdin.flush()

    def finish(self, timeout=None):
        try:
            self.process.stdin.close()
            self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise RuntimeError('Decoder timed out.') from None
        self.process.reader.join()

    def stop(self, *, force=False):
        if self.process.poll() is None:
            if force:
                self.process.kill()
            else:
                self.process.terminate()

    def decode_frames(self, header, frames):
        with self.process:
            try:
                self.write(header)
                self.process.stdin.writelines(frames)
                self.finish(timeout=10)
            finally:
                self.stop(force=True)


def stream_fields(fields, mac, lan, lan_address):
    stamp, src, sport, dst, port, http, sid, method, path, status, body, sender = fields
    if mac:
        up = sender.lower() == mac
    else:
        address = IPv4Address(src)
        up = address in lan and address != lan_address
    if not up:
        src, sport, dst, port = dst, port, src, sport
    key = src, 'TCP', int(sport), dst, int(port)
    return float(stamp), key, up, http, sid, method, path, status, body

"""PCAP replay, rolling device buffers and live subscriber delivery."""
from collections import Counter
from datetime import datetime
from ipaddress import IPv4Address
from heapq import merge
from io import BytesIO
from pathlib import Path
import queue
import secrets
import select
import socket
import struct
import threading
import time

from core.packet import client_mac, preview, tcp_prefix_fields, unpack
from core.quic import possible_initial
from core.tcp import SYN, RST, sequence_offset
from core.tls import PREFIX_LIMIT


PCAP = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
RECORD = struct.Struct('<IIII')


def pack_record(stamp, frame):
    return RECORD.pack(int(stamp), int(stamp%1*1e6), len(frame), len(frame))+frame


def save(directory, rows):
    if not rows:
        raise ValueError('No captured wire packets.')
    directory.mkdir(parents=True, exist_ok=True)
    path = directory/(datetime.now().strftime('%Y%m%d-%H%M%S-%f')+'.pcap')
    def timestamp(row):
        seconds, micros, *_ = RECORD.unpack_from(row)
        return seconds+micros/1e6
    rows = sorted(rows, key=timestamp)
    with path.open('xb') as out:
        out.write(PCAP)
        out.writelines(rows)
    duration = timestamp(rows[-1])-timestamp(rows[0])
    return path, len(rows), duration


def replay(path, lan, lan_address, limit=None):
    if limit is None:
        source = Path(path).open('rb')
    else:
        # Release the Windows file handle before sending a segment to a slow viewer.
        with Path(path).open('rb') as file:
            source = BytesIO(file.read(limit))
    with source as file:
        header = file.read(24)
        if header[:4] != PCAP[:4] or header[20:] != PCAP[20:]:
            raise ValueError('Expected little-endian Ethernet PCAP.')
        while raw := file.read(16):
            if len(raw) != 16:
                raise ValueError('Short PCAP header.')
            seconds, micros, size, _ = RECORD.unpack(raw)
            if not 14 <= size <= 65535:
                raise ValueError('Invalid PCAP frame size.')
            frame = file.read(size)
            if len(frame) != size:
                raise ValueError('Short PCAP frame.')
            if frame[12:14] == b'\x08\x00' and len(frame) >= 34:
                source = IPv4Address(frame[26:30])
                yield seconds+micros/1e6, not int(source) or (source in lan and source != lan_address), frame
            elif frame[12:14] == b'\x08\x06' and len(frame) >= 42:
                yield seconds+micros/1e6, IPv4Address(frame[28:32]) != lan_address, frame


def cleanup(directory):
    for path in directory.glob('admin-*.pcap'):
        try:
            path.unlink(missing_ok=True)
        except PermissionError:
            time.sleep(.1)
            path.unlink(missing_ok=True)


class Rolling(threading.Thread):
    def __init__(self, directory, settings):
        super().__init__(daemon=True)
        self.directory = directory
        self.directory.mkdir(mode=0o700, exist_ok=True)
        cleanup(directory)
        self.settings = settings
        self.limit = settings.buffer_mb << 20
        self.segment = min(self.limit, settings.segment_mb << 20)
        self.files = {}  # path -> (client, start, last, bytes)
        self.active = {}
        self.usage = Counter()
        self.total = self.dropped = 0
        self.pending = queue.Queue(4096)
        self.stop = threading.Event()
        self.start()

    def offer(self, frame, up):
        mac = client_mac(frame, up)
        if (len(frame) < 34 or frame[12:14] not in (b'\x08\x00', b'\x08\x06') or mac[0] & 1 or
                self.settings.clients and mac not in self.settings.clients):
            return
        try:
            self.pending.put_nowait((time.time(), mac, frame))
        except queue.Full:
            self.dropped += 1

    def remove(self, path):
        mac, _, _, size = self.files[path]
        if mac in self.active and self.active[mac].name == str(path):
            self.active.pop(mac).close()
        try:
            path.unlink(missing_ok=True)
        except PermissionError:
            return False  # A viewer is copying this segment. Retry on the next packet.
        del self.files[path]
        self.total -= size
        self.usage[mac] -= size
        if not self.usage[mac]:
            del self.usage[mac]
        return True

    def write(self, stamp, mac, frame):
        size = RECORD.size + len(frame)
        file = self.active.get(mac)
        if file:
            path = Path(file.name)
            _, start, _, used = self.files[path]
            if stamp-start >= self.settings.segment_seconds or used+size > self.segment:
                self.active.pop(mac).close()
        while self.total + size + len(PCAP) > self.limit or len(self.files) >= 1024:
            largest = max(self.usage, key=self.usage.get)
            if not self.remove(next(p for p, entry in self.files.items() if entry[0] == largest)):
                self.dropped += 1
                return
        if mac not in self.active:
            path = self.directory/f'admin-{mac.hex()}-{time.time_ns()}.pcap'
            file = self.active[mac] = path.open('xb')
            file.write(PCAP)
            start, used = stamp, 0
            size += len(PCAP)
        file.write(pack_record(stamp, frame))
        self.files[path] = mac, start, stamp, used+size
        self.usage[mac] += size
        self.total += size

    def run(self):
        check = 0
        try:
            while not self.stop.is_set():
                now = time.time()
                if now >= check:
                    check = now+1
                    for path, (_, _, last, _) in list(self.files.items()):
                        if now-last >= self.settings.buffer_seconds:
                            self.remove(path)
                try:
                    stamp, mac, frame = self.pending.get(timeout=.25)
                except queue.Empty:
                    continue
                if stamp is None:
                    # FIFO fence. All earlier packets are on disk, later ones are on the live tap.
                    for device, file in self.active.items():
                        if mac is None or device == mac:
                            file.flush()
                    files = {}
                    for path, (device, _, _, size) in self.files.items():
                        if mac is None or device == mac:
                            files.setdefault(device, []).append((path, size))
                    frame.put(tuple(files.values()))
                else:
                    self.write(stamp, mac, frame)
        except OSError as error:
            print(f'Admin capture stopped: {error}', flush=True)
        finally:
            for file in self.active.values():
                file.close()

    def close(self):
        self.stop.set()
        self.join()
        cleanup(self.directory)


HEADER = struct.Struct('!d?II')


class Tap(threading.Thread):
    def __init__(self, mac, lan, lan_address, attach=None):
        super().__init__(daemon=True)
        self.lan = lan
        self.lan_address = lan_address
        self.attach = attach
        self.mac = bytes.fromhex(mac.replace(':', '')) if mac is not None else None
        self.frames = queue.Queue(4096 if attach else 512)
        self.active = False
        self.dropped = 0

    def listen(self):
        self.token = secrets.token_hex(32)
        self.server = socket.socket()
        self.server.bind(('127.0.0.1', 0))
        self.server.listen(1)
        self.server.settimeout(6)
        port = self.server.getsockname()[1]
        self.start()
        return f'{port} {self.token}'

    def offer(self, frame, outbound, clients=()):
        if frame[12:14] not in (b'\x08\x00', b'\x08\x06'):
            return
        device = client_mac(frame, outbound)
        if self.mac is None:
            if device[0] & 1 or (clients and device not in clients):
                return
        elif device != self.mac:
            return
        try:
            self.frames.put_nowait((time.time(), outbound, frame))
        except queue.Full:
            self.dropped += 1

    def buffered(self, files, cutoff):
        for path, limit in files:
            try:
                for stamp, up, frame in replay(path, self.lan, self.lan_address, limit):
                    if stamp >= cutoff and (self.mac is None or client_mac(frame, up) == self.mac):
                        yield stamp, up, frame
            except (FileNotFoundError, ValueError):
                self.dropped += 1

    def run(self):
        try:
            with self.server:
                conn, _ = self.server.accept()
            with conn:
                conn.settimeout(2)
                with conn.makefile('rb') as source:
                    if not secrets.compare_digest(source.read(64), self.token.encode()):
                        return
                if self.attach:
                    groups, cutoff = self.attach(self)
                    batch = bytearray()
                    # Segments from different clients overlap in time.
                    streams = (self.buffered(files, cutoff) for files in groups)
                    for stamp, up, frame in merge(*streams, key=lambda packet: packet[0]):
                        batch.extend(HEADER.pack(stamp, up, self.dropped, len(frame)))
                        batch.extend(frame)
                        if len(batch) >= 65536:
                            conn.sendall(batch)
                            batch.clear()
                    if batch:
                        conn.sendall(batch)
                else:
                    self.active = True
                while self.active and not select.select([conn], [], [], 0)[0]:
                    try:
                        stamp, up, frame = self.frames.get(timeout=.25)
                    except queue.Empty:
                        continue
                    conn.sendall(HEADER.pack(stamp, up, self.dropped, len(frame))+frame)
        except OSError:
            pass
        finally:
            self.active = False
            self.frames = queue.Queue(512)


class Capture:
    """Hand off buffered frames to a live subscriber."""
    def __init__(self, scope):
        self.lan = scope.backend.LAN
        self.lan_address = scope.backend.LAN_ADDRESS
        self.tap = self.buffer = None
        self.gate = threading.Lock()
        self.directory = scope.out/'state'/'inspect'
        self.cleanup_due = True

    def subscriptions(self, settings):
        """A crashed admin stops renewing its lease."""
        try:
            now = time.time()
            active = self.tap is not None and self.tap.active and self.tap.mac is None
            for lease in self.directory.parent.glob('admin-*.lease'):
                if now-lease.stat().st_mtime < 10:
                    active = True
                else:
                    lease.unlink(missing_ok=True)
            if self.buffer and (not active or self.buffer.settings != settings or not self.buffer.is_alive()):
                self.stop_buffer()
            if self.cleanup_due:
                cleanup(self.directory)
                self.cleanup_due = False
            if active and settings and settings.buffer_seconds and not self.buffer:
                self.buffer = Rolling(self.directory, settings)
        except FileNotFoundError:
            pass
        except OSError as error:
            print(f'Admin capture unavailable: {error}', flush=True)

    def stop_buffer(self):
        with self.gate:
            old, self.buffer = self.buffer, None
        if old:
            try:
                old.close()
            except OSError:
                self.cleanup_due = True

    def attach(self, tap):
        reply = queue.Queue(1)
        with self.gate:
            tap.active = True
            buffer = self.buffer
            if not buffer:
                return (), 0
            try:
                tap.dropped += buffer.dropped
                buffer.pending.put_nowait((None, tap.mac, reply))
            except queue.Full:
                tap.dropped += 1
                return (), 0
        try:
            return reply.get(timeout=2), time.time()-buffer.settings.buffer_seconds
        except queue.Empty:
            tap.dropped += 1
            return (), 0

    def watch(self, mac, recent=False):
        if self.tap and self.tap.is_alive():
            self.tap.join(.35)  # Allow a viewer switching sources to detach.
            if self.tap.is_alive():
                raise ValueError('An inspector is already attached to this router.')
        self.tap = Tap(mac, self.lan, self.lan_address, self.attach if recent or mac is None else None)
        return self.tap.listen()

    def offer(self, frame, outbound, clients=()):
        if self.buffer or (self.tap and self.tap.active):
            with self.gate:
                if self.tap and self.tap.active:
                    self.tap.offer(frame, outbound, clients)
                if self.buffer:
                    self.buffer.offer(frame, outbound)

    def close(self):
        if self.tap:
            self.tap.active = False
        self.stop_buffer()


class Subscription:
    """Own the viewer socket so cancellation can interrupt a blocking read."""
    def __init__(self):
        self.socket = None

    def frames(self, port, token, stop, connected):
        with socket.create_connection(('127.0.0.1', int(port)), timeout=3) as sock:
            self.socket = sock
            sock.settimeout(None)
            sock.sendall(token.encode())
            connected()
            with sock.makefile('rb') as source:
                while not stop.is_set():
                    header = source.read(HEADER.size)
                    if len(header) != HEADER.size:
                        break
                    stamp, up, dropped, size = HEADER.unpack(header)
                    if not 14 <= size <= 1518:
                        raise ValueError('Invalid live frame.')
                    frame = source.read(size)
                    if len(frame) != size:
                        break
                    yield stamp, up, frame, dropped

    def close(self):
        if self.socket:
            try:
                self.socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def selected_protocol(port, outbound, settings):
    """Choose which header decoder the active inspection settings allow."""
    if port in settings.tls_ports and (settings.tls if outbound else 'selected' in settings.tls):
        return 'tls'
    if port == 80 and settings.connection:
        return 'http'
    if port == 80 and settings.http:
        if settings.http.intersection(('method', 'host') if outbound else ('status', 'content_type')):
            return 'http'


def wanted(frame, outbound, settings, starts):
    """Cheap selection before queueing. The worker validates the headers."""
    fields = preview(frame, outbound)
    if not fields:
        return False
    if settings.clients and client_mac(frame, outbound) not in settings.clients:
        return False
    proto, offset, target, flags = fields
    if proto == 'ARP':
        return settings.connection and not client_mac(frame, outbound)[0] & 1
    if proto == 'UDP':
        return ((settings.connection and target in (53, 67)) or
                'udp' in settings.timing or 'udp' in settings.packets or
                (settings.quic and outbound and target == 443 and possible_initial(frame, offset+8)))
    if 'tcp' in settings.packets:
        return True
    timing = 'tcp' in settings.timing and bool(flags & (SYN | RST))
    if not selected_protocol(target, outbound, settings):
        return timing or bool(outbound and flags & SYN and target == 80 and settings.http)
    # Each direction has a single writer. Ignore data beyond the first header.
    key, seq, has_data = tcp_prefix_fields(frame, offset)
    if flags & SYN:
        starts[key] = seq + 1
        starts.move_to_end(key)
        if len(starts) > settings.max_flows:
            starts.popitem(last=False)
        return True
    if flags & RST:
        starts.pop(key, None)
        return timing
    if not has_data or key not in starts:
        return False
    if not 0 <= sequence_offset(seq, starts[key]) < PREFIX_LIMIT:
        del starts[key]
        return False
    return True


def selected_packet(frame, outbound, settings):
    packet = unpack(frame, outbound)
    if not packet or not packet.payload:
        return packet
    _, proto, _, _, target = packet.key
    if proto == 'UDP':
        selected = ((settings.connection and target in (53, 67)) or
                    (settings.quic and outbound and target == 443 and packet.data_size >= 1200))
    else:
        selected = proto == 'ARP' or selected_protocol(target, outbound, settings)
    return packet if selected else packet._replace(payload=b'')


def retain_packet(key, fields, settings):
    """Exclude setup-only frames from the packet history."""
    if settings.connection:
        if key[1] == 'ARP' or (key[1] == 'UDP' and key[4] in (53,67) and
                'udp' not in settings.timing and 'udp' not in settings.packets):
            return False
    if (key[1] == 'TCP' and key[4] == 80 and not fields and not settings.http
            and 'tcp' not in settings.packets and 'tcp' not in settings.timing
            and 80 not in settings.tls_ports):
        return False
    return True

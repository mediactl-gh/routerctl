"""Decode LAN frames relative to the router client."""
import re
import socket
import struct
from typing import NamedTuple

from . import arp, dhcp


PROTOCOLS = {name[8:].lower(): getattr(socket, name) for name in dir(socket) if name.startswith('IPPROTO_')}
PROTOCOLS.update(icmp=1, tcp=6, udp=17, gre=47, esp=50, ah=51, icmpv6=58, sctp=132, udplite=136, dccp=33)
PORT_PROTOCOLS = {6, 17, 33, 132, 136}


def protocol_number(name):
    number = int(name) if re.fullmatch('[0-9]{1,3}', name) else PROTOCOLS.get(name.lower(), -1)
    if not 0 <= number <= 255:
        raise ValueError('Use a protocol name or a number from 0 to 255')
    return number


class Packet(NamedTuple):
    key: tuple[str, str, int, str, int]
    mac: str
    flags: int
    seq: int
    ack: int
    payload: bytes | memoryview
    size: int
    data_size: int


def client_mac(frame, up):
    """DHCP replies can be broadcast before the client owns an address."""
    mac = frame[6:12] if up else frame[:6]
    if not up and mac == b'\xff'*6 and len(frame) >= 42:
        if frame[12:14] == b'\x08\x06':
            return frame[32:38] if frame[20:22] == b'\0\2' else mac
        offset = 14 + 4*(frame[14] & 15)
        if (frame[12:14] == b'\x08\x00' and frame[23] == 17 and
                frame[offset:offset+4] == b'\0C\0D' and frame[offset+8:offset+11] == b'\2\1\6'
                and frame[offset+244:offset+248] == b'\x63\x82\x53\x63'):
            return frame[offset+36:offset+42]
    return mac


def unpack(frame, outbound) -> Packet | None:
    if arp.is_valid(frame):
        client, remote = socket.inet_ntoa(frame[28:32]), socket.inet_ntoa(frame[38:42])
        if not outbound:
            client, remote = remote, client
        key = (client, 'ARP', 0, remote, 0)
        return Packet(key, client_mac(frame, outbound).hex(':'), 0, 0, 0, frame[14:42], 28, 28)
    if len(frame) < 34 or frame[12:14] != b'\x08\x00' or frame[14] >> 4 != 4:
        return
    size, _, fragments = struct.unpack_from('!HHH', frame, 16)
    offset = 14 + 4 * (frame[14] & 15)
    end = 14 + size
    if offset < 34 or fragments & 0x3fff or end > len(frame) or offset + 8 > end:
        return
    mac = client_mac(frame, outbound)
    client, remote = frame[26:30], frame[30:34]
    port, target = struct.unpack_from('!HH', frame, offset)
    if not outbound:
        client, remote, port, target = remote, client, target, port
    payload = b''
    if frame[23] == 17:
        length = struct.unpack_from('!H', frame, offset+4)[0]
        if length < 8 or offset + length > end:
            return
        proto, flags, seq, ack = 'UDP', 0, 0, 0
        payload = memoryview(frame)[offset+8:offset+length]
        data_size = length - 8
    elif frame[23] == 6 and offset + 20 <= end:
        proto = 'TCP'
        seq, ack, header, flags = struct.unpack_from('!IIBB', frame, offset+4)
        start = offset + 4 * (header >> 4)
        if start < offset+20 or start > end:
            return
        data_size = end - start
        if data_size:
            payload = memoryview(frame)[start:end]
    else:
        return
    key = (socket.inet_ntoa(client), proto, port, socket.inet_ntoa(remote), target)
    return Packet(key, mac.hex(':'), flags, seq, ack, payload, size, data_size)


def preview(frame, outbound):
    """Read only transport fields needed before queueing. unpack validates the frame."""
    if len(frame) < 34:
        return
    if frame[12:14] == b'\x08\x06':
        return 'ARP', 0, 0, 0
    if frame[12:14] != b'\x08\x00':
        return
    offset = 14 + 4 * (frame[14] & 15)
    port = offset + (2 if outbound else 0)
    if frame[23] == 17 and len(frame) >= offset+8:
        return 'UDP', offset, int.from_bytes(frame[port:port+2], 'big'), 0
    if frame[23] == 6 and len(frame) >= offset+20:
        return 'TCP', offset, int.from_bytes(frame[port:port+2], 'big'), frame[offset+13]


def tcp_prefix_fields(frame, offset):
    key = frame[:12] + frame[26:34] + frame[offset:offset+4]
    seq = int.from_bytes(frame[offset+4:offset+8], 'big')
    start = offset + 4 * (frame[offset+12] >> 4)
    return key, seq, start < 14 + int.from_bytes(frame[16:18], 'big')


def address_exchange(stream, up, data, mac):
    if stream[1] == 'ARP':
        return 'ARP', arp.decode_message(data)
    if stream[1] == 'UDP' and stream[2] == 68 and stream[4] == 67:
        if decoded := dhcp.decode_message(data, up, mac):
            kind, fields = decoded
            return 'DHCP', dict(kind=kind, **fields)

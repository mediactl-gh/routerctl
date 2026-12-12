from ipaddress import IPv4Address
from socket import inet_ntoa

from .lan import lan_host, mac

ACTIONS = ('show', 'leases')
EDITS = ('reserve', 'unreserve', 'option')
OPTIONS = {'option': ('set', 'remove')}
HELP = ('dhcp reserve MAC IP | dhcp unreserve MAC  (takes effect on lease renewal)\n'
        '  dhcp option set router|dns-server|ntp-server IP [IP ...] | dhcp option remove OPTION')


def parse(words, lan, lan_address):
    match words:
        case ['dhcp', 'option', 'set', key, _, *_] | ['dhcp', 'option', 'remove', key]:
            if key not in ('router', 'dns-server', 'ntp-server'):
                raise ValueError(HELP)
            ips = [IPv4Address(ip) for ip in words[4:]]
            if key == 'router' and ips and (len(ips) != 1 or not lan[1] <= ips[0] <= lan[-2]):
                raise ValueError('Specify one gateway on the LAN')
            return 'options', key, tuple(map(str, ips))
        case ['dhcp', 'reserve', device, _] | ['dhcp', 'unreserve', device]:
            key = mac(device)
            if words[1] == 'unreserve':
                return 'dhcp', key, None
            ip = lan_host(words[3], lan, lan_address)
            return 'dhcp', key, str(ip)
    raise ValueError(HELP)


MESSAGE_TYPES = {1:'Discover', 2:'Offer', 3:'Request', 4:'Decline', 5:'ACK', 6:'NAK', 7:'Release', 8:'Inform'}


def parse_options(data):
    options = {}
    pos = 0
    while pos < len(data):
        code = data[pos]
        pos += 1
        if code == 255:
            break
        if code == 0:
            continue
        if pos >= len(data) or pos+1+data[pos] > len(data):
            return
        length = data[pos]
        pos += 1
        options[code] = bytes(data[pos:pos+length])
        pos += length
    return options


def decode_message(data, up, client_mac):
    if (len(data) < 240 or
            data[0] != (1 if up else 2) or data[1:3] != b'\1\6' or
            data[236:240] != b'\x63\x82\x53\x63' or data[28:34].hex(':') != client_mac):
        return
    options = parse_options(data[240:])
    if options is None:
        return
    kind = MESSAGE_TYPES.get(int.from_bytes(options.get(53, b''), 'big'))
    if not kind:
        return
    fields = dict(transaction=data[4:8].hex())
    for name, value in (('client', data[12:16]), ('offered', data[16:20]),
                        ('requested', options.get(50,b'')), ('server', options.get(54,b'')),
                        ('mask', options.get(1,b''))):
        if len(value) == 4 and any(value):
            fields[name] = inet_ntoa(value)
    for code, name in ((3,'gateway'), (6,'dns')):
        value = options.get(code, b'')
        if value and len(value)%4 == 0:
            fields[name] = tuple(inet_ntoa(value[i:i+4]) for i in range(0,len(value),4))
    if len(options.get(51,b'')) == 4:
        fields['lease_seconds'] = int.from_bytes(options[51], 'big')
    if 55 in options:
        fields['requested_options'] = list(options[55])
    if 12 in options:
        fields['hostname'] = ''.join(chr(c) for c in options[12][:63] if 32 < c < 127)
    return kind, fields

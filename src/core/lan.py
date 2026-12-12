from ipaddress import IPv4Address
import re

ACTIONS = ('show', 'neighbors', 'stats', 'ping')
HELP = 'lan show | neighbors | stats | ping LAN_IP'


def normalize_mac(value):
    if not isinstance(value, str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', value):
        raise ValueError('Expected a MAC address')
    return value.lower()


def mac(value):
    value = normalize_mac(value)
    if int(value[:2], 16) & 1 or value == '00:00:00:00:00:00':
        raise ValueError('Expected a unicast MAC such as 02:00:00:00:00:01')
    return value


def lan_host(value, lan, lan_address):
    ip = IPv4Address(value)
    if not lan[1] <= ip <= lan[-2] or ip == lan_address:
        raise ValueError(f'Expected a client address on {lan}')
    return ip


def validate(words, lan):
    if words[1] == 'ping':
        if len(words) != 3 or not lan[1] <= IPv4Address(words[2]) <= lan[-2]:
            raise ValueError(HELP)
    elif len(words) != 2:
        raise ValueError(HELP)


CHECK_HOSTS = frozenset((
    'connectivitycheck.gstatic.com', 'connectivitycheck.android.com',
    'clients3.google.com', 'connectivitycheck.platform.hicloud.com',
    'captive.apple.com', 'www.msftconnecttest.com', 'dns.msftncsi.com',
))
CHECK_PATHS = (b'/generate_204', b'/gen_204', b'/hotspot-detect.html', b'/connecttest.txt')


def is_connectivity_host(host):
    return host in CHECK_HOSTS


def is_connectivity_path(path):
    return path in CHECK_PATHS

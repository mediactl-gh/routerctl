import mmap
import re


def render(module, key, value):
    match module:
        case 'dhcp': return f'{key},{value}'
        case 'options': return f"option:{key}," + ','.join(value)
        case 'dns': return f'{value} {key}'
        case 'servers': return ' '.join(value)
        case 'forward': return f'/{key}/{value}'
    raise ValueError(f'Unknown dnsmasq setting {module}')


def leases(raw):
    result = {}
    for line in raw.splitlines():
        expiry, address, ip, name, *_ = line.split()
        result[ip] = dict(mac=address, name=name, expires=int(expiry))
    return result


def reservations(raw):
    return dict(line.split(',') for line in raw.splitlines())


def records(raw):
    return {name: ip for ip, name in map(str.split, raw.splitlines())}


# Sorted blocklist indexes are read by both the host and the guest resolver.
def open_index(path):
    with open(path, 'rb') as stream:
        return mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)


def _index_contains(index, target):
    lo, hi = 0, len(index)
    while lo < hi:
        mid = (lo + hi) // 2
        start = max(lo, index.rfind(b'\n', lo, mid) + 1)
        end = index.find(b'\n', mid, hi)
        if end < 0:
            return False
        value = index[start:end]
        if value == target:
            return True
        if value < target:
            lo = end + 1
        else:
            hi = start
    return False


def match(indexes, name):
    name = name.lower().rstrip(b'.')
    while b'.' in name:
        for key, index in indexes.items():
            if _index_contains(index, name):
                return key
        name = name.partition(b'.')[2]
    return None


# log-queries=extra gives every answer to a DNS request the same serial.
DNS = re.compile(
    r' dnsmasq\[(\d+)\]: (\d+) ([0-9.]+)/\d+ '
    r'(?:query\[A\] (\S+) from [0-9.]+|(?:reply|cached|config|/run/network/dns) (\S+) is ([0-9.]+))$'
)
QUERY=re.compile(r'query\[([^]]+)\] (\S+) from ([0-9.]+)')
DENIAL = re.compile(r' ([0-9.]+)/(\d+) config (\S+) is NXDOMAIN$')


def nxdomain_name(line):
    if line.endswith(' is NXDOMAIN'):
        try:
            return line.split()[-3].encode('ascii')
        except (IndexError, UnicodeEncodeError):
            pass
    return None


def list_denial(key, message):
    return f'list={key} '+message.replace(' reply ', ' config ', 1)


def denial(line):
    match = DENIAL.search(line)
    if match:
        ip, port, domain = match.groups()
        source = line.split(' @policy-dns list=', 1)[1].split()[0] if ' @policy-dns list=' in line else ''
        return ip, int(port), domain.lower().rstrip('.'), source


def query_log(line):
    match = QUERY.search(line)
    return match.groups() if match else None


def answer_log(line):
    match = DNS.search(line)
    return match.groups() if match else None

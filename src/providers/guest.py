"""Network configuration and snapshot format of the bundled guest."""
import gzip
from ipaddress import IPv4Address, IPv4Network
import threading
import time

from core import qos
from . import channel, dnsmasq, iproute2 as routing, nf_conntrack as conntrack, nftables as firewall

LAN = IPv4Network('10.73.0.0/24')
WAN = IPv4Network('10.0.2.0/24')
LAN_ADDRESS = LAN[1]
WAN_ADDRESS = WAN[15]
WAN_MAC = '52:54:00:12:34:56'
LAN_IF = 'lan0'
WAN_IF = 'eth0'
POOL = LAN[100], LAN[199]

dhcp = dns = dnsmasq


def render(module, key, value):
    match module:
        case 'firewall': return firewall.render(key, value, LAN_IF, WAN_IF, LAN_ADDRESS)
        case 'route': return routing.route(key, value)
        case 'nat': return portmap(key, value)
        case 'dhcp' | 'options': return dhcp.render(module, key, value)
        case 'dns' | 'servers' | 'forward': return dns.render(module, key, value)
    raise ValueError(f'Unsupported guest setting {module}')


def portmap(key, value):
    return f'{key} {value[0]} {value[1]}'


def state(line):
    _, link, forwarding = line.split()
    return dict(wan=link, forwarding=forwarding == '1')


def target(module):
    return 'servers' if module == 'forward' else module


def payload(entries, module='boot'):
    rows = [f'{kind} {render(kind, key, value)}\n' for kind, key, value in entries
            if kind not in qos.SETTINGS and module in ('boot', target(kind))]
    data = ''.join(rows).encode('ascii')
    if len(data) > 32768 or any(len(row) > 3900 for row in rows):
        raise ValueError('Network configuration exceeds guest limit (32 KiB total, 3900 bytes per line)')
    return data


def apply(entries, entry, add, send):
    kind, key, value = entry
    module = target(kind)
    if module in qos.SETTINGS:
        return
    if module == 'route':
        data = f"route {'add' if add else 'del'} {routing.route(key, value)}\n".encode()
    else:
        data = payload(entries, module)
    ok, output = send(module, data, (key, add)) if module == 'nat' else send(module, data)
    if not ok:
        raise RuntimeError(output or 'Guest rejected network change')


def send_settings(stream, line, *, policy, network, responses, indexes):
    if line == '@policy':
        data = channel.encode(policy)
    elif line == '@network':
        data = channel.encode(network)
    elif line == '@respond':
        data = channel.encode(responses)
    elif line.startswith('@index '):
        # The guest requests each missing content hash only once.
        path = indexes.get(line[7:])
        try:
            block = gzip.compress(path.read_bytes(), compresslevel=1) if path else b''
        except OSError:
            block = b''
        data = f'{len(block)}\n'.encode() + block
    else:
        return False
    stream.sendall(data)
    return True


def log_event(line, lookup):
    source, _, message = line.partition(' ')
    if source not in ('@activity', '@system', '@policy-dns'):
        return None
    if source == '@activity' and message.startswith('check='):
        group, _, message = message[6:].partition(' ')
        name = dnsmasq.nxdomain_name(message)
        if name and (key := lookup(group, name)):
            return dnsmasq.list_denial(key, message), '@policy-dns'
    return message, source


class Console:
    """One outstanding command on the guest serial console."""

    def __init__(self):
        self.done = threading.Event()
        self.output = None

    def receive(self, line):
        if self.output is None:
            return
        if line.startswith('@done '):
            self.ok = line == '@done 0'
            self.done.set()
        else:
            self.output.append(line)

    def request(self, vm, words):
        self.done.clear()
        self.output = []
        try:
            # Pace the emulated UART. Init has a short form for policy edits.
            command = 'P' if words == ['policy', 'reload'] else 'request ' + ' '.join(words)
            for byte in (command + '\n').encode():
                vm.stdin.write(bytes([byte]))
                vm.stdin.flush()
                time.sleep(.015)
            if not self.done.wait(180 if words == ['respond', 'reload'] else 42):
                raise RuntimeError('Guest timeout')
            return [self.ok, '\n'.join(self.output)]
        finally:
            self.output = None


def validate_kernel(raw):
    # INCOMPLETE is also a valid neighbor state. The guest emits a standalone
    # failure marker at the end of FLOWS only when conntrack fails.
    if not raw.endswith('\nEND\n') or raw.endswith('\nINCOMPLETE\nEND\n'):
        raise ValueError('Incomplete kernel sample')


def sections(raw):
    header, rest = raw.split('\nLEASES\n', 1)
    leases, rest = rest.split('NEIGHBORS\n', 1)
    return header, leases, rest


def split(raw):
    header, leases, rest = sections(raw)
    start, link, service, *interfaces = header.splitlines()
    neighbors, rest = rest.split('RULES\n', 1)
    neighbors, _, network = neighbors.partition('ROUTES\n')
    rules, flows = rest.split('FLOWS\n', 1)
    parts = dict(wan=dict(link=link, uptime=float(start.split()[1])),
                 lan=dict(neighbors=neighbors), dhcp=dict(leases=leases),
                 dns=dict(service=service.split()[1]), firewall=dict(rules=rules),
                 conntrack=dict(flows=flows.removesuffix('END\n')))
    for line in interfaces:
        label, _, address = line.partition(' ')
        if label in ('WAN_ADDR', 'LAN_ADDR'):
            parts[label[:3].lower()]['address'] = address
    if network:
        routes, rest = network.split('RESERVATIONS\n', 1)
        reservations, records = rest.split('RECORDS\n', 1)
        records, _, settings = records.partition('SERVERS\n')
        parts['route'] = dict(routes=routes)
        parts['dhcp']['reservations'] = reservations
        parts['dns']['records'] = records
        if settings:
            servers, _, options = settings.partition('OPTIONS\n')
            parts['dns']['servers'] = servers
            parts['dhcp']['options'] = options
    return parts


def snapshots(stream):
    sample = []
    for line in stream:
        if line.startswith('BEGIN '):
            sample = [line]
        elif sample:
            sample.append(line)
        if line.strip() == 'END' and sample:
            yield ''.join(sample)
            sample = []


def sample_uptime(raw):
    validate_kernel(raw)
    return float(raw.partition('\n')[0].removeprefix('BEGIN '))


def response_event(line):
    if ' RESP ' not in line:
        return
    parts = line.split()
    if len(parts) != 11 or parts[1] != 'RESP':
        return
    state, name, client, sport, remote, number, port, host, ident = parts[2:]
    if state != 'RELEASE' and not (sport.isdecimal() and port.isdecimal()):
        return
    proto = {'6':'TCP', '17':'UDP'}.get(number, number)
    return state, name, client, sport, remote, proto, port, host, ident


def sample_leases(raw, backend):
    validate_kernel(raw)
    return backend.dhcp.leases(sections(raw)[1])


def forwarded_sessions(raw, backend):
    for line in raw.splitlines():
        flow = backend.conntrack.parse(line)
        if not flow:
            continue
        address = flow.pop('wan_address')
        client = IPv4Address(flow['client'])
        if address != str(backend.WAN_ADDRESS) or client not in backend.LAN or client == backend.LAN_ADDRESS:
            continue
        flow['translated'] = f"{address}:{flow.pop('nat_port')}"
        if flow['proto'] == 'UDP':
            flow['state'] = 'REPLIED' if flow['down_packets'] else 'UNREPLIED'
        yield flow


def decode_snapshot(raw, backend, *, flows=True, parts=None):
    validate_kernel(raw)
    if parts is None:
        parts = split(raw)
    link, dns, pool = parts['wan'], parts['dns'], parts['dhcp']
    info = dict(uptime=link['uptime'], dns_dhcp=dns['service'], **backend.state(link['link']),
                **backend.firewall.state(parts['firewall']['rules']))
    info['firewall'] = all(rule == 'drop' for rule in info['firewall_policy'].values())
    counters = info['forwarded']
    if counters:
        for direction in ('up', 'down'):
            counters[direction] -= 14 * counters[direction + '_packets']
    if 'route' in parts:
        info.update(routes=parts['route']['routes'].splitlines(),
                    reservations=backend.dhcp.reservations(pool['reservations']),
                    records=backend.dns.records(dns['records']))
        if 'servers' in dns:
            info.update(dns_servers=dns['servers'].splitlines(), dhcp_options=pool['options'].splitlines())
    clients = backend.dhcp.leases(pool['leases'])
    states = backend.routing.neighbors(parts['lan']['neighbors'])
    for ip, client in clients.items():
        client['neighbor'] = states.get(ip, '-')
    sessions = list(forwarded_sessions(parts['conntrack']['flows'], backend)) if flows else []
    return info, clients, sessions

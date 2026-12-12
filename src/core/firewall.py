from ipaddress import IPv4Address, IPv4Network
from dataclasses import dataclass
import re

from .lan import mac

ACTIONS = ('show', 'reload', 'held', 'hold', 'release')
EDITS = ('rule', 'rules')
HELP = ('firewall hold IP | firewall release IP  (pause replies for 30 seconds)\n'
        '  firewall rules NAME ACTION MATCH... [; NAME ACTION MATCH...]   Replace managed rules, - clears\n'
        '  firewall rule add NAME ACTION MATCH... | firewall rule remove NAME\n'
        '  Actions  allow, drop, redirect to=53, rate-limit rate=100pps|10cps|500kB/s, mark value=42\n'
        '  dir=out|in (default out), src=IP/CIDR, dst=IP/CIDR, mac=MAC (out only),\n'
        '  proto=tcp|udp|icmp, sport=PORTS, dport=PORTS (TCP/UDP only).\n'
        '  Example  firewall rule add no-quic drop proto=udp dport=443\n'
        '  Redirects run before forwarding. Marks continue to the next rule. Base firewall still applies.')


PARAMETERS = {'redirect': 'to', 'rate-limit': 'rate', 'mark': 'value'}
MATCHES = ('dir', 'src', 'dst', 'mac', 'proto', 'sport', 'dport')


def complete(args):
    if args == ['rule']:
        return ('add', 'remove')
    if args[:2] != ['rule', 'add'] or len(args) < 3:
        return ()
    if len(args) == 3:
        return ('allow', 'drop', *PARAMETERS)
    parameter = PARAMETERS.get(args[3])
    keys = (*MATCHES, parameter) if parameter else MATCHES
    return [key + '=' for key in keys if not any(item.startswith(key + '=') for item in args[4:])]


def validate(words, pool):
    if words[1] in ('hold', 'release'):
        if len(words) != 3 or not pool[0] <= IPv4Address(words[2]) <= pool[1]:
            raise ValueError('Expected a DHCP pool address')
    elif len(words) != 2:
        raise ValueError('Unexpected arguments')


@dataclass(frozen=True)
class Rule:
    action: str
    direction: str
    matches: dict
    parameter: str


def _validate_ports(value):
    intervals = []
    for part in value.split(','):
        if not re.fullmatch(r'[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?', part):
            raise ValueError('Expected ports such as 443 or 80,8000-8080')
        ends = list(map(int, part.split('-')))
        if not ends[0] <= ends[-1] <= 65535:
            raise ValueError('Expected ascending ports within 1-65535')
        intervals.append((ends[0], ends[-1]))
    intervals.sort()
    if any(a[1] >= b[0] for a, b in zip(intervals, intervals[1:])):
        raise ValueError('Port numbers and ranges must not overlap')


def rule(action, matches):
    if action not in ('allow', 'drop') and action not in PARAMETERS:
        raise ValueError(HELP)
    opts = {}
    for match in matches:
        key, _, value = match.partition('=')
        if key not in (*MATCHES, PARAMETERS.get(action)) or key in opts or not value:
            raise ValueError(f'Invalid or repeated match {match}. Use help firewall.')
        opts[key] = value
    direction = opts.pop('dir', 'out')
    param = opts.pop(PARAMETERS.get(action), '')
    if direction not in ('out', 'in') or not opts:
        raise ValueError('Use dir=out or dir=in and at least one packet match')
    if 'mac' in opts:
        if direction != 'out':
            raise ValueError('mac matches the sending LAN device. Use dir=out.')
        opts['mac'] = mac(opts['mac'])
    for key in ('src', 'dst'):
        if key in opts:
            net = IPv4Network(opts[key])
            opts[key] = str(net.network_address if net.prefixlen == 32 else net)
    proto = opts.get('proto')
    if proto and proto not in ('tcp', 'udp', 'icmp'):
        raise ValueError('Expected proto=tcp, proto=udp or proto=icmp')
    for key in ('sport', 'dport'):
        if key in opts:
            if proto not in ('tcp', 'udp'):
                raise ValueError('Port matches require proto=tcp or proto=udp')
            _validate_ports(opts[key])
    if action == 'redirect':
        if direction != 'out' or 'dport' not in opts:
            raise ValueError('Redirect requires outbound TCP or UDP and dport')
        if not re.fullmatch('[1-9][0-9]{0,4}', param) or int(param) > 65535:
            raise ValueError('Expected a port from 1 to 65535')
    if action == 'rate-limit' and not re.fullmatch(r'[1-9][0-9]{0,7}(pps|cps|B/s|kB/s|MB/s)', param):
        raise ValueError('Use rate=100pps, 10cps, 500kB/s or 2MB/s')
    if action == 'mark' and (not re.fullmatch('[0-9]{1,5}', param) or int(param) > 65535):
        raise ValueError('Use value=0 through value=65535')
    return Rule(action, direction, opts, param)


def rule_lines(args):
    if args == ['-']:
        return []
    lines = []
    for part in ' '.join(args).split(';'):
        words = ['firewall', 'rule', 'add', *part.split()]
        if len(words) < 6:
            raise ValueError('Expected NAME ACTION MATCH... for each managed rule')
        parse(words)
        lines.append(' '.join(words))
    return lines


def parse(words):
    match words:
        case ['firewall', 'rules', *args]:
            rule_lines(args)
            return 'firewall', '', None
        case ['firewall', 'rule', 'add', name, _, *_] | ['firewall', 'rule', 'remove', name]:
            if not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}', name):
                raise ValueError('Use a rule name of 1-48 letters, digits, underscores or hyphens')
            return 'firewall', name, rule(words[4], words[5:]) if words[2] == 'add' else None
    raise ValueError(HELP)


def deny_name(mac, ip='', proto='', port=''):
    return '-'.join(filter(None, ('deny', mac.replace(':', ''), ip, proto, port))).replace('.', '_')


def denied_by(flow, rules):
    if not rules or not flow.get('mac'):
        return
    ip, proto, port = flow['remote'], flow['proto'].lower(), str(flow['target'])
    for args in ((), (ip,), ('', proto), (ip, proto), ('', proto, port), (ip, proto, port)):
        name = deny_name(flow['mac'], *args)
        if name in rules:
            return name


def offline(hours, clock):
    if not hours:
        return False
    start, end = hours.split('-')
    return start <= clock < end if start < end else clock >= start or clock < end


def device_block(mac, value):
    if not value.strip():
        raise ValueError('Enter a match or type all for all outbound traffic.')
    parts = value.split() if value.strip() != 'all' else []
    if any(part.count('=') != 1 for part in parts):
        raise ValueError('dst=IP  proto=tcp|udp|icmp  dport=PORT  or all')
    opts = dict(part.split('=', 1) for part in parts)
    if len(opts) != len(parts) or opts.keys() - {'dst','proto','dport'}:
        raise ValueError('dst=IP  proto=tcp|udp|icmp  dport=PORT  or all')
    ip, proto, port = (opts.get(k, '') for k in ('dst','proto','dport'))
    if ip:
        ip = str(IPv4Address(ip))
    if port and not port.isdecimal():
        raise ValueError('Expected one port number.')
    name = deny_name(mac, ip, proto, port)
    matches = tuple(k+'='+opts[k] for k in ('dst','proto','dport') if k in opts)
    words = ('firewall','rule','add',name,'drop','mac='+mac,*matches)
    parse(list(words))
    return words


def device_matches(rule, address, ips):
    if rule.matches.get('mac', address) != address:
        return False
    local = 'dst' if rule.direction == 'in' else 'src'
    if local not in rule.matches:
        return True
    network = IPv4Network(rule.matches[local])
    return any(ip in network for ip in ips)


def device_block_scope(words, address):
    """Recognize generated device drops without claiming similarly named custom rules."""
    if words[4:6] != ['drop', 'mac='+address]:
        return None
    matches = words[6:]
    if not all(arg.startswith(('dst=', 'proto=', 'dport=')) for arg in matches):
        return None
    suffix = '-'.join(arg.partition('=')[2] for arg in matches).replace('.', '_')
    if words[3] == deny_name(address) + ('-'+suffix if suffix else ''):
        return ' '.join(matches)
    return None

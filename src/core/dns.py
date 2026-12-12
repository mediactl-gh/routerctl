from ipaddress import IPv4Address
import re

ACTIONS = ('show', 'query', 'flush')
EDITS = ('record', 'upstream', 'forward')
OPTIONS = {'record': ('add', 'remove'), 'forward': ('add', 'remove'), 'upstream': ('set', 'reset')}
HELP = ('dns query DOMAIN | dns flush\n  dns record add NAME IP | dns record remove NAME\n'
       '  dns upstream set IP [IP ...] | dns upstream reset\n'
       '  dns forward add DOMAIN IP | dns forward remove DOMAIN')


def domain(value):
    name = value.removesuffix('.').lower()
    if len(name) > 253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                              for label in name.split('.')):
        raise ValueError('Expected a valid domain name')
    return name


def blocklist_domains(text):
    """Read DNS names from plain domain lists and hosts files."""
    result = set()
    for line in text.splitlines():
        fields = line.partition('#')[0].split()
        if not fields or fields[0].startswith('!'):
            continue
        if fields[0] in ('0.0.0.0', '127.0.0.1', '::', '::1'):
            fields = fields[1:]
        elif len(fields) != 1:
            continue
        for raw in fields:
            try:
                name = domain(raw)
            except ValueError:
                continue
            if '.' in name and not name.rsplit('.', 1)[1].isdecimal() and name != 'localhost.localdomain':
                result.add(name)
    return result


def validate(words):
    if words[1] == 'query':
        if len(words) != 3 or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}', words[2]):
            raise ValueError('Use dns query DOMAIN')
    elif len(words) != 2:
        raise ValueError('Unexpected arguments')


def server(value, local_addresses):
    ip = IPv4Address(value)
    if ip.is_multicast or ip.is_loopback or ip.is_unspecified or ip in local_addresses:
        raise ValueError('Use a remote DNS server address')
    return str(ip)


def parse(words, local_addresses):
    match words:
        case ['dns', 'upstream', 'set', first, *more]:
            return 'servers', 'default', tuple(server(v, local_addresses) for v in [first, *more])
        case ['dns', 'upstream', 'reset']:
            return 'servers', 'default', None
        case ['dns', 'forward', 'add', name, _] | ['dns', 'forward', 'remove', name]:
            key = domain(name)
            return 'forward', key, server(words[4], local_addresses) if words[2] == 'add' else None
        case ['dns', 'record', 'add', host, _] | ['dns', 'record', 'remove', host]:
            key = domain(host)
            if key == "router.home.arpa" or key.split(".")[-1].isdigit():
                raise ValueError('Expected a local hostname such as printer.home.arpa. router.home.arpa is reserved.')
            return 'dns', key, str(IPv4Address(words[4])) if words[2] == 'add' else None
    raise ValueError(HELP)


def parse_question(data):
    """Read a single uncompressed question without loading a packet library."""
    if len(data) < 17 or data[4:6] != b'\0\1':
        return
    labels = []
    pos = 12
    while pos < len(data) and pos < 267:
        size = data[pos]
        pos += 1
        if size == 0:
            if pos + 4 <= len(data):
                return '.'.join(labels), int.from_bytes(data[pos:pos+2], 'big')
            return
        label = bytes(data[pos:pos+size])
        if size > 63 or not label.isascii() or b'.' in label:
            return
        labels.append(label.decode('ascii').lower())
        pos += size


def qtype_name(code, fallback=None):
    return {1:'A', 28:'AAAA', 65:'HTTPS'}.get(code, fallback or code)


def rcode_name(code):
    return {0:'NOERROR', 2:'SERVFAIL', 3:'NXDOMAIN', 5:'REFUSED'}.get(code, f'rcode {code}')


def resolve_answers(name, records):
    """Yield address and alias records in wire order along the question's alias chain."""
    aliases = {name}
    for kind, owner, value, ttl in records:
        if kind not in (1, 5, 28) or owner.lower().rstrip('.') not in aliases:
            continue
        if kind == 5:
            value = value.lower().rstrip('.')
            aliases.add(value)
        yield kind, value, ttl


def question_details(data):
    question = parse_question(data)
    if question:
        name, kind = question
        code = data[3] & 15 if data[2] & 128 else None
        return name, kind, code, int.from_bytes(data[6:8], 'big'), data[:2].hex()


def answer_summary(name, records, response, ttl_limit):
    records = tuple(resolve_answers(name, records))
    addresses = tuple((value, min(ttl_limit, ttl)) for kind, value, ttl in records
                      if response and kind == 1)
    return records, addresses


def blocking_domain(domain, patterns):
    def matches(p):
        if p.startswith('*'):
            return domain.endswith(p[1:])
        return domain == p or domain.endswith('.'+p)
    return max(filter(matches, patterns), key=lambda p: len(p.lstrip('*')), default=None)

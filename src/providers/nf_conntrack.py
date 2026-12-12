import re

TUPLE = re.compile(r'src=(\S+) dst=(\S+) sport=(\d+) dport=(\d+) packets=(\d+) bytes=(\d+)')


def parse(line):
    fields = line.split(maxsplit=4)
    if not fields or fields[0] not in ('tcp', 'udp'):
        return
    pairs = TUPLE.findall(line)
    if len(pairs) != 2:
        raise ValueError('Missing conntrack accounting fields')
    client, remote, port, target, up_packets, up = pairs[0]
    _, translated, _, nat_port, down_packets, down = pairs[1]
    proto = fields[0]
    state = fields[3] if proto == 'tcp' else None
    return dict(client=client, remote=remote, port=int(port), target=int(target), proto=proto.upper(),
                wan_address=translated, nat_port=int(nat_port), state=state, up=int(up), down=int(down),
                up_packets=int(up_packets), down_packets=int(down_packets))

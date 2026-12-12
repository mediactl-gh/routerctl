from ipaddress import IPv4Address, IPv4Network

ACTIONS = ('show', 'get')
EDITS = ('add', 'remove')
HELP = 'route get IP | route add CIDR via GATEWAY | route remove CIDR'


def validate(words):
    if words[1] == 'get' and len(words) == 3:
        IPv4Address(words[2])
    elif words != ['route', 'show']:
        raise ValueError(HELP)


def parse(words, lan, wan, lan_address, wan_address):
    match words:
        case ['route', 'add', cidr, 'via', _] | ['route', 'remove', cidr]:
            net = IPv4Network(cidr)
            if not net.prefixlen or net.overlaps(lan) or net.overlaps(wan):
                raise ValueError('Choose a destination outside the directly connected LAN and WAN')
            if words[1] == 'remove':
                return 'route', str(net), None
            gateway = IPv4Address(words[4])
            if not (lan[1] <= gateway <= lan[-2] and gateway != lan_address or
                    wan[1] <= gateway <= wan[-2] and gateway != wan_address):
                raise ValueError(f'Gateway must be another host on {lan} or {wan}')
            return 'route', str(net), str(gateway)
    raise ValueError(HELP)


def complete(args):
    return ('via',) if len(args) == 2 and args[0] == 'add' else ()

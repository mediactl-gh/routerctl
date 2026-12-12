import re

from .lan import lan_host

ACTIONS = ('show',)
EDITS = ('forward',)
OPTIONS = {'forward': ('add', 'remove')}
HELP = 'nat forward add tcp|udp HOST_PORT LAN_IP PORT | nat forward remove tcp|udp HOST_PORT'


def parse(words, lan, lan_address):
    match words:
        case ['nat', 'forward', 'add', proto, public, _, _] | ['nat', 'forward', 'remove', proto, public]:
            if proto not in ('tcp', 'udp'):
                raise ValueError(HELP)
            for value in words[4::2]:
                if not re.fullmatch('[1-9][0-9]{0,4}', value) or int(value) > 65535:
                    raise ValueError('Expected a port from 1 to 65535')
            key = f'{proto} {public}'
            if words[2] == 'remove':
                return 'nat', key, None
            target = lan_host(words[5], lan, lan_address)
            return 'nat', key, (str(target), words[6])
    raise ValueError(HELP)

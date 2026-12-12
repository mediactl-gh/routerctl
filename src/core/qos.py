import re

from .lan import mac

ACTIONS = ('show',)
EDITS = ('limit', 'priority', 'latency', 'loss', 'reset')
SETTINGS = ('bandwidth', 'priority', 'latency', 'loss')
PRIORITIES = {'high': 0, 'normal': 1, 'low': 2}
HELP = ('qos limit wan|MAC up=10M down=50M | qos limit wan|MAC off  (K/M/G bits per second)\n'
        '  qos priority MAC high|normal|low\n'
        '  qos latency MAC 1ms..5000ms|off (added round trip)\n'
        '  qos loss MAC 0.01%..100%|off (per packet, each direction)\n'
        '  qos reset MAC')


def complete(args):
    if args == ['limit']:
        return ('wan',)
    if len(args) == 2 and args[0] == 'priority':
        return PRIORITIES
    return ()


def limit(device, args):
    if args == ['off']:
        return 'bandwidth', device, None
    rates = {}
    for arg in args:
        match = re.fullmatch(r'(up|down)=([1-9][0-9]{0,5})([KMG])', arg)
        if not match or match[1] in rates:
            raise ValueError('Use up=10M down=50M or off')
        rates[match[1]] = int(match[2]) * {'K':1000, 'M':1000000, 'G':1000000000}[match[3]] // 8
    if len(rates) != 2:
        raise ValueError('Specify both up and down')
    return 'bandwidth', device, rates


def parse(words):
    match words:
        case ['qos', 'limit', device, *args]:
            return limit('wan' if device == 'wan' else mac(device), args)
        case ['qos', 'priority', device, level] if level in PRIORITIES:
            return 'priority', mac(device), '' if level == 'normal' else level
        case ['qos', 'reset', device]:
            return 'reset', mac(device), None
        case ['qos', ('latency' | 'loss') as kind, device, value]:
            if value == 'off':
                return kind, mac(device), None
            if kind == 'latency' and re.fullmatch('[1-9][0-9]{0,3}ms', value) and int(value[:-2]) <= 5000:
                return kind, mac(device), value
            if kind == 'loss' and re.fullmatch(r'[0-9]{1,3}(?:\.[0-9]{1,2})?%', value) and 0 < float(value[:-1]) <= 100:
                return kind, mac(device), value
    raise ValueError(HELP)


def settings(values):
    return {
        'bytes_per_second': values('bandwidth'),
        'priority': values('priority'),
        'latency_ms': {key:int(v[:-2]) for key,v in values('latency').items()},
        'loss_percent': {key:float(v[:-1]) for key,v in values('loss').items()},
    }

from ipaddress import IPv4Address
import re

from .lan import lan_host

ACTIONS = ('show', 'kill')
HELP = ('conntrack show | conntrack kill CLIENT tcp|udp SOURCE_PORT REMOTE TARGET_PORT\n'
        '  Delete one tracking entry. The device can reconnect.')
ENDPOINTS = ('client', 'proto', 'port', 'remote', 'target')


def key(row):
    return tuple(row[field] for field in ENDPOINTS)


def validate(words, lan, lan_address):
    if words == ['conntrack', 'show']:
        return
    if len(words) != 7 or words[1] != 'kill' or words[3] not in ('tcp', 'udp'):
        raise ValueError(HELP)
    lan_host(words[2], lan, lan_address)
    for value in (words[4], words[6]):
        if not re.fullmatch('[1-9][0-9]{0,4}', value) or int(value) > 65535:
            raise ValueError('Expected a port from 1 to 65535')
    IPv4Address(words[5])

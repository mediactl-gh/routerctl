"""Explicit operator probes. One latest report per tool and router."""
from datetime import datetime
from ipaddress import IPv4Address
import json
import os
import re
from pathlib import Path
import socket
import subprocess
import time
from urllib.error import HTTPError
from urllib.request import urlopen

from core.dns import domain
from core.lan import mac
from . import blocklists, policy

TOOLS = ('ping', 'trace', 'tcp', 'dns', 'ptr', 'whois', 'route', 'neighbors', 'interfaces', 'lease', 'policy')
HELP = """diagnostics ping HOST | trace HOST | tcp HOST PORT
  diagnostics dns DOMAIN [host|router|SERVER_IP] | ptr IP | whois HOST
  diagnostics route IP | neighbors [IP] | interfaces | lease MAC
  diagnostics policy MAC DOMAIN | last TOOL
  LAN ping, routes, neighbors, leases and interfaces use the router.
  Other probes use Windows unless DNS is set to router. Policy checks use saved settings."""


def report_path(scope, tool):
    if tool not in TOOLS:
        raise ValueError(HELP)
    return scope.out/'diagnostics'/(tool+'.txt')


def windows(program, *args):
    path = Path(os.environ['SystemRoot'])/'System32'/(program+'.exe')
    try:
        proc = subprocess.run([path, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=25, creationflags=subprocess.CREATE_NO_WINDOW)
    except subprocess.TimeoutExpired as error:
        output = (error.stdout or b'').decode('oem', 'replace')
        raise RuntimeError(output+'\nTimed out after 25s.') from error
    text = proc.stdout.decode('oem', 'replace').strip()
    if proc.returncode:
        raise RuntimeError(text or program+' failed')
    return text


def resolve(name):
    rows = socket.getaddrinfo(domain(name)+'.', None, type=socket.SOCK_STREAM)
    return '\n'.join(dict.fromkeys(row[4][0] for row in rows))


def whois(target):
    try:
        ip = IPv4Address(target)
    except ValueError:
        from publicsuffixlist import PublicSuffixList
        name = PublicSuffixList(only_icann=True, accept_unknown=False).privatesuffix(domain(target))
        if not name:
            raise ValueError('No public registration domain.')
        path, label = 'domain/'+name, 'Registered domain  '+name
    else:
        if not ip.is_global or ip.is_multicast:
            raise ValueError('Expected a public unicast IP.')
        path, label = 'ip/'+str(ip), 'IP  '+str(ip)

    try:
        with urlopen('https://rdap.org/'+path, timeout=5) as response:
            record = json.loads(response.read(512*1024))
    except HTTPError as error:
        if error.code == 404:
            return 'No registry record for '+path.split('/')[1]
        raise

    if not isinstance(record, dict):
        raise ValueError('Unexpected registry response.')
    fields = {}
    if record.get('startAddress'):
        fields['Network'] = record.get('name')
        fields['Range'] = record['startAddress']+' – '+record.get('endAddress', '')
        fields['Registry country'] = record.get('country')
    for entity in record.get('entities', []):
        roles = entity.get('roles', [])
        registrar = 'registrar' in roles
        if registrar or 'registrant' in roles:
            card = entity.get('vcardArray')
            if not card or len(card) != 2:
                continue
            for field in card[1]:
                if len(field) >= 4 and (field[0] == 'org' or (registrar and field[0] == 'fn')):
                    fields['Registrar' if registrar else 'Organization'] = field[3]
    for event in record.get('events', []):
        action = event.get('eventAction')
        if action in ('registration', 'expiration'):
            fields[action.capitalize()] = event.get('eventDate', '')[:10]
    fields['Nameservers'] = '  '.join(ns.get('ldhName', '') for ns in record.get('nameservers', [])[:4])
    lines = [label]
    for key, value in fields.items():
        if value:
            clean = ''.join(c for c in str(value) if c.isprintable())[:160]
            lines.append(f'{key:<18}{clean}')
    return '\n'.join(lines)


def probe(scope, args, origin, request):
    def query_router(*words):
        if scope.archive:
            raise ValueError('No live router for this recording.')
        return request(list(words), scope=scope)

    match args:
        case ['policy', address, name]:
            denial = policy.dns_denial(scope, mac(address), domain(name), blocklists.lookup)
            if not denial:
                return 'No matching DNS block.'
            kind, reason = denial
            label = 'DNS rule' if kind == 'rule' else 'blacklist'
            return f'Blocked by {label} · {reason}'
        case ['neighbors', *rest] if len(rest) <= 1:
            ip = str(IPv4Address(rest[0])) if rest else None
            rows = query_router('lan', 'neighbors').splitlines()
            return '\n'.join(row for row in rows if not ip or row.split()[:1] == [ip]) or 'No neighbor entry.'
        case ['lease', address]:
            device = mac(address)
            rows = query_router('dhcp', 'leases').splitlines()
            return next((row for row in rows if row.lower().split()[1:2] == [device]), 'No lease.')
        case ['interfaces']:
            return query_router('lan', 'stats')
        case ['route', ip]:
            return query_router('route', 'get', str(IPv4Address(ip)))
        case ['ping', target]:
            if origin == 'Router':
                return query_router('lan', 'ping', target)
            return windows('ping', '-4', '-n', '3', '-w', '1500', domain(target))
        case ['trace', target]:
            return windows('tracert', '-4', '-d', '-h', '20', '-w', '350', domain(target))
        case ['tcp', target, number]:
            host = domain(target)
            if not re.fullmatch('[1-9][0-9]{0,4}', number) or int(number) > 65535:
                raise ValueError('Expected a port from 1 to 65535')
            endpoint = host, int(number)
            start = time.monotonic()
            with socket.create_connection(endpoint, timeout=4) as sock:
                return f'Connected to {sock.getpeername()[0]}:{number} in {(time.monotonic()-start)*1000:.0f} ms'
        case ['dns', name, 'router']:
            return query_router('dns', 'query', domain(name))
        case ['dns', name] | ['dns', name, 'host']:
            return resolve(name)
        case ['dns', name, server]:
            return windows('nslookup', '-timeout=3', '-retry=1', domain(name)+'.', str(IPv4Address(server)))
        case ['ptr', ip]:
            return socket.gethostbyaddr(str(IPv4Address(ip)))[0]
        case ['whois', target]:
            return whois(target)
    raise ValueError(HELP)


def execute(scope, args, request):
    if len(args) == 2 and args[0] == 'last':
        path = report_path(scope, args[1])
        if not path.is_file():
            raise ValueError('No saved result for '+args[1])
        return path.read_text(encoding='utf8'), 0
    if not args or any(not word.isprintable() for word in args):
        raise ValueError(HELP)
    tool = args[0]
    path = report_path(scope, tool)
    origin = 'Windows'
    if tool in ('neighbors', 'interfaces', 'lease', 'route') or (tool == 'dns' and args[2:] == ['router']):
        origin = 'Router'
    elif tool == 'policy':
        origin = 'Saved DNS policy'
    elif tool == 'ping' and len(args) == 2:
        try:
            if IPv4Address(args[1]) in scope.backend.LAN:
                origin = 'Router'
        except ValueError:
            pass
    failed = False
    try:
        output = probe(scope, args, origin, request)
    except (OSError, RuntimeError, ImportError) as error:
        output, failed = 'Error  '+str(error), True
    header = f"{datetime.now():%Y-%m-%d %H:%M:%S} · {origin} · {tool} {' '.join(args[1:])}"
    path.parent.mkdir(parents=True, exist_ok=True)
    text = header.rstrip()+'\n'+output.strip()+'\n'
    scope.replace(path, text)
    return text, int(failed)


def reverse_name(address):
    try:
        name = domain(socket.gethostbyaddr(address)[0])
        return name if name != address else ''
    except (OSError, ValueError):
        return ''

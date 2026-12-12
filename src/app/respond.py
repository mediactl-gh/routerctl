"""Manage static response rules and held responses."""
import argparse
import base64
import hmac
import json
import re
import secrets
import shlex
import socket
import socketserver
import time
from contextlib import contextmanager
from ipaddress import ip_address
from pathlib import Path
from threading import BoundedSemaphore, Event, Thread

from core import http, packet
from providers import channel, guest

OPS = ('show', 'add', 'remove')
HELP = ('policy respond show | policy respond remove NAME\n'
        '  policy respond add NAME --address IP --protocol NAME [--port PORT]\n'
        '      (--hold | --file FILE | --body TEXT | --hex HEX)\n'
        '  policy respond add NAME HTTP_URL [--address IP] [--method METHOD]\n'
        '      [--status CODE] [--type MIME]\n'
        '      [--header "Name: Value"] [--hold | --file HTTP_RESPONSE_FILE | --body TEXT | --hex HEX]\n'
        '  policy respond HTTP_URL [--method METHOD] [--address IP] FILE\n'
        '  policy respond HTTP_URL --status CODE [--header HEADER] [--body TEXT]\n'
        '  Protocol names and IP protocol numbers are accepted.')
CONTENT_TYPE = 'text/plain; charset=utf-8'


class RuleParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


ADD = RuleParser(prog='policy respond add', add_help=False, allow_abbrev=False)
ADD.add_argument('name')
ADD.add_argument('url', nargs='?')
ADD.add_argument('--address', type=ip_address)
ADD.add_argument('--protocol', '--proto')
ADD.add_argument('--port', type=int)
ADD.add_argument('--method')
ADD.add_argument('--status', type=int)
ADD.add_argument('--type', dest='content_type')
ADD.add_argument('--header', action='append', default=[])
BODY = ADD.add_mutually_exclusive_group()
BODY.add_argument('--file', type=Path)
BODY.add_argument('--body')
BODY.add_argument('--hex')
BODY.add_argument('--hold', '--pause', dest='pause', action='store_true')


def parse(words):
    rule = ADD.parse_args(words)
    if not re.fullmatch('[a-zA-Z0-9_-]{1,48}', rule.name):
        raise ValueError('Use a rule name of 1-48 letters, digits, underscores or hyphens')
    if rule.protocol is None:
        if not rule.url:
            raise ValueError('Use --protocol for a raw response')
        rule.protocol = 6
    else:
        rule.protocol = packet.protocol_number(rule.protocol)

    rule.http = None
    if rule.url:
        if rule.protocol != 6:
            raise ValueError('Expected an HTTP URL over TCP')
        host, port, target = http.request_target(rule.url, rule.method)
        if rule.address is None:
            try:
                rule.address = ip_address(host)
            except ValueError:
                pass  # Resolve when building the payload.
        if rule.port is not None and rule.port != port:
            raise ValueError('Use the same port in --port and the URL')
        rule.port = port
        rule.http = (host, target, rule.method)
        if rule.file is not None and (rule.status is not None or rule.content_type is not None or rule.header):
            raise ValueError('Supply the status and headers in the response file')
    elif any((rule.method, rule.status is not None, rule.content_type is not None, rule.header)):
        raise ValueError('Supply an HTTP URL to use HTTP response parameters')
    elif rule.file is None and rule.body is None and rule.hex is None and not rule.pause:
        raise ValueError('Supply a response with --hold, --file, --body or --hex')

    if (rule.address is None and not rule.http) or getattr(rule.address, 'scope_id', None):
        raise ValueError('Use --address with an IPv4 or IPv6 address on the LAN link')
    if rule.port is not None and (rule.protocol not in packet.PORT_PROTOCOLS or not 1 <= rule.port <= 65535):
        raise ValueError('Use a port from 1 to 65535 with a protocol that has ports')
    if rule.protocol in (6, 17) and rule.port is None:
        raise ValueError('Supply --port for a TCP or UDP rule')
    group = rule.address and (rule.address.is_multicast or str(rule.address) in (str(guest.LAN.broadcast_address), '255.255.255.255'))
    if rule.protocol == 6 and group:
        raise ValueError('TCP requires a unicast destination')
    if rule.pause and (rule.protocol not in (6, 17) or group):
        raise ValueError('Hold requires a unicast TCP or UDP destination')
    if rule.pause and (rule.status is not None or rule.content_type is not None or rule.header):
        raise ValueError('Set response parameters when saving a static response')
    return rule


def response(rule, config):
    if rule.http is None:
        limit = 65536 if rule.protocol == 6 else 1232
        if rule.file is not None:
            with (config / rule.file).open('rb') as stream:
                body = stream.read(limit + 1)
        elif rule.hex is not None:
            body = bytes.fromhex(rule.hex)
        else:
            body = rule.body.encode('utf-8')
        if len(body) > limit:
            raise ValueError(f'Response exceeds {limit} bytes')
        return base64.b64encode(body).decode('ascii')
    if rule.file is None:
        status = 200 if rule.status is None else rule.status
        headers = list(rule.header)
        if rule.content_type is not None or (rule.body and not any(
                header.partition(':')[0].lower() == 'content-type' for header in headers)):
            headers.append('Content-Type: ' + (CONTENT_TYPE if rule.content_type is None else rule.content_type))
        body = bytes.fromhex(rule.hex) if rule.hex is not None else (rule.body or '').encode('utf-8')
    else:
        with (config / rule.file).open('rb') as stream:
            raw = stream.read(73729)
        if len(raw) > 73728:
            raise ValueError('Response file exceeds 72 KiB')
        return http_response(*http.parse_response(raw, header_limit=8192))
    return http_response(status, headers, body)


def http_response(status, headers, body):
    if len(body) > 65536:
        raise ValueError('Response body exceeds 64 KiB')
    fields = http.response_headers(status, headers, body)
    return [status, fields, base64.b64encode(body).decode('ascii')]


def load(lines):
    rules = {}
    for index, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        try:
            words = shlex.split(line)
            if words[:2] != ['respond', 'add']:
                raise ValueError('Expected a respond add rule')
            rule = parse(words[2:])
            if rule.name in rules:
                raise ValueError(f'{rule.name} already exists')
            rules[rule.name] = (index, rule)
        except ValueError as exc:
            raise ValueError(f'respond.conf line {index + 1}: {exc}') from exc
    return rules


def read(file):
    try:
        text = file.read_text(encoding='utf-8-sig')
        return text.removesuffix('\n').split('\n') if text else []
    except FileNotFoundError:
        return []


def add_policy(scope, apply, action, *args):
    words = list(args)
    if action == 'hold':
        words.append('--hold')
    elif words and not words[0].startswith('--'):
        # A positional file can follow the URL or its match options.
        index = 1
        while index < len(words) and words[index].startswith('--'):
            index += 1 if '=' in words[index] else 2
        if index < len(words):
            words.insert(index, '--file')
    if not args:
        raise ValueError('Supply a URL or destination options.')
    return execute(scope, apply, ['add', 'reply-' + secrets.token_hex(4), *words])


def execute(scope, apply, args):
    path = scope.config / 'respond.conf'
    if args in ([], ['show']):
        return '\n'.join(read(path)) or 'No response rules.'
    if args[:1] == ['add']:
        rule = parse(args[1:])
        name = rule.name
        saved = ['respond', 'add', name]
        if rule.url:
            saved.append(rule.url)
        if rule.address:
            saved.append(f'--address={rule.address}')
        saved.append(f'--protocol={rule.protocol}')
        if rule.port is not None:
            saved.append(f'--port={rule.port}')
        if rule.method is not None:
            saved.append('--method=' + rule.method)
        if rule.status is not None:
            saved.append(f'--status={rule.status}')
        if rule.content_type is not None:
            saved.append('--type=' + rule.content_type)
        saved.extend('--header=' + header for header in rule.header)
        if rule.file is not None:
            file = rule.file.resolve(strict=True)
            saved.append('--file=' + (file.relative_to(scope.config) if file.is_relative_to(scope.config) else file).as_posix())
        if rule.body is not None:
            saved.append('--body=' + rule.body)
        if rule.hex is not None:
            saved.append('--hex=' + ''.join(rule.hex.split()))
        if rule.pause:
            saved.append('--hold')
        if any('\n' in word or '\r' in word for word in saved):
            raise ValueError('Use --file for a multiline response')
    elif len(args) == 2 and args[0] == 'remove':
        name = args[1]
        saved = None
    else:
        raise ValueError(HELP)
    import msvcrt
    path.parent.mkdir(parents=True, exist_ok=True)
    with (scope.config / '.respond.lock').open('a+b') as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        lines = read(path)
        original = lines.copy()
        rules = load(lines)
        if saved is not None:
            if name in rules:
                raise ValueError(f'{name} already exists')
            lines.append(shlex.join(saved))
        elif name in rules:
            lines.pop(rules[name][0])
        else:
            raise ValueError(f'No response rule named {name}')
        if saved is not None:
            payload(load(lines), scope.config)
        scope.replace(path, ''.join(line + '\n' for line in lines))
        try:
            message = apply('respond', scope)
        except (OSError, RuntimeError, ValueError):
            scope.replace(path, ''.join(line + '\n' for line in original))
            raise
    return f'{name}. {message}'


def payload(rules, config, bridge=None):
    if not rules:
        return b'', {}
    rows = []
    addresses = {}
    size = 0
    formats = {}
    for _, rule in rules.values():
        try:
            address = str(rule.address) if rule.address else socket.gethostbyname(rule.http[0])
        except socket.gaierror as exc:
            raise ValueError(f'{rule.name}: cannot resolve {rule.http[0]} to IPv4') from exc
        addresses[rule.name] = address
        endpoint = (address, rule.protocol, rule.port)
        is_http = rule.http is not None
        if formats.setdefault(endpoint, is_http) != is_http:
            raise ValueError(f'{rule.name}: use one response format per address, protocol and port')
        try:
            data = None if rule.pause else response(rule, config)
        except (OSError, ValueError) as exc:
            raise ValueError(f'{rule.name}: {exc}') from exc
        row = json.dumps((address, rule.protocol, rule.port, rule.http, data, rule.name))
        size += len(row) + 1
        if size > 256 * 1024:
            raise ValueError('Static response configuration exceeds 256 KiB')
        rows.append(row)
    return base64.encodebytes('\n'.join([json.dumps(bridge), *rows]).encode('ascii')), addresses


def pending(scope):
    entries = []
    directory = scope.out / 'pending'
    try:
        session = (directory / '.session').read_text(encoding='ascii')
    except OSError:
        return entries
    for folder in directory.glob('*'):
        if not re.fullmatch('[0-9a-f]{16}', folder.name):
            continue
        try:
            info = json.loads((folder / 'request').read_text(encoding='utf8'))
            if info['session'] != session:
                continue
            result = folder / 'result'
            if result.exists() and json.loads(result.read_text(encoding='utf8'))['done']:
                continue
        except (OSError, ValueError, KeyError):
            continue
        entries.append((folder.name, folder, info))
    return sorted(entries, key=lambda entry: entry[2]['time'])


def forward(scope, ident, action='forward', edited=None):
    folder = next((path for key, path, _ in pending(scope) if key == ident), None)
    if folder is None:
        raise ValueError('Response is no longer held.')
    import msvcrt
    with (folder / '.lock').open('a+b') as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        if (folder / 'action').exists():
            raise ValueError('An action has already been submitted.')
        result_file = folder / 'result'
        if result_file.exists() and json.loads(result_file.read_text(encoding='utf8'))['done']:
            raise ValueError('Response is no longer held.')
        result_file.unlink(missing_ok=True)
        if edited is not None:
            scope.replace(folder / 'response', edited)
        if action == 'edit':
            return 'Response file saved.'
        scope.replace(folder / 'action', action + '\n')
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            result = json.loads((folder / 'result').read_text(encoding='utf8'))
        except FileNotFoundError:
            time.sleep(.05)
            continue
        if not result['ok']:
            raise ValueError(result['message'])
        return result['message']
    raise RuntimeError('Action submitted. The responder has not confirmed it yet.')


def edited_response(rule, raw):
    if rule.http is None:
        limit = 65536 if rule.protocol == 6 else 1232
        if len(raw) > limit:
            raise ValueError(f'Response exceeds {limit} bytes')
        return base64.b64encode(raw).decode('ascii')
    return http_response(*http.parse_response(raw, header_limit=8192))


def save_paused(scope, rule, raw, path):
    import msvcrt
    data = edited_response(rule, raw)
    saved = scope.out / 'responses' / (path.parent.name + '.bin')
    with (scope.config / '.respond.lock').open('a+b') as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        lines = read(scope.config / 'respond.conf')
        entry = load(lines).get(rule.name)
        if entry is None or entry[1] != rule:
            raise ValueError('The hold rule changed. Reopen it before saving.')
        index = entry[0]
        words = shlex.split(lines[index])
        words.remove('--hold' if '--hold' in words else '--pause')
        lines[index] = shlex.join([*words, '--file=' + saved.as_posix()])
        saved.parent.mkdir(parents=True, exist_ok=True)
        scope.replace(saved, raw)
        try:
            payload(load(lines), scope.config)
            scope.replace(scope.config / 'respond.conf', ''.join(line + '\n' for line in lines))
        except (OSError, ValueError):
            saved.unlink(missing_ok=True)
            raise
    return data


class PausedResponse(socketserver.StreamRequestHandler):
    def handle(self):
        server = self.server
        self.request.settimeout(20)
        try:
            token, name, client, port = channel.read_json(self.rfile, 512)
            if not isinstance(token, str) or not hmac.compare_digest(token, server.token) or name not in server.rules:
                return
            if name in server.saved:
                channel.write_json(self.wfile, ['static', server.saved[name]])
                return
            if not server.slots.acquire(False):
                channel.write_json(self.wfile, ['drop', None])
                return
            try:
                self.pause(server.rules[name], str(ip_address(client)), int(port))
            finally:
                server.slots.release()
        except (OSError, ValueError, TypeError, KeyError):
            pass

    def pause(self, rule, client, source_port):
        channel.write_json(self.wfile, ['pause', None])
        data = channel.read_json(self.rfile, 160000)
        if rule.http is None:
            raw = base64.b64decode(data, validate=True)
        else:
            status, headers, body = data
            raw = http.format_response(status, headers, base64.b64decode(body, validate=True))
        folder = self.server.directory / secrets.token_hex(8)
        folder.mkdir(parents=True)
        (folder / 'response').write_bytes(raw)
        address = self.server.addresses[rule.name]
        info = {'rule': rule.name, 'address': address, 'protocol': rule.protocol, 'port': rule.port,
                'http': rule.http, 'client': client, 'source_port': source_port,
                'time': time.time(), 'session': self.server.session}
        self.server.scope.replace(folder / 'request', json.dumps(info))
        event = f'{rule.name} {client} {source_port} {address} {rule.protocol} {rule.port} {rule.http[0] if rule.http else "-"} {folder.name}'
        self.server.record('RESP HOLD ' + event, '@activity')
        action_file, result_file = folder / 'action', folder / 'result'
        while not self.server.stopping.wait(.1):
            try:
                command = action_file.read_text(encoding='utf8').strip()
            except FileNotFoundError:
                continue
            try:
                if command in ('forward', 'save'):
                    with (folder / 'response').open('rb') as source:
                        raw = source.read(73729)
                    if command == 'save':
                        data = self.server.saved[rule.name] = save_paused(self.server.scope, rule, raw, folder / 'response')
                    else:
                        data = edited_response(rule, raw)
                elif command != 'drop':
                    raise ValueError('Expected forward, drop or save.')
            except (OSError, ValueError, TypeError) as error:
                self.server.scope.replace(result_file, json.dumps({'ok': False, 'done': False, 'message': str(error)}))
                action_file.unlink(missing_ok=True)
                continue
            message = {'forward': 'Forwarded.', 'drop': 'Dropped.', 'save': 'Saved as a static response.'}[command]
            try:
                channel.write_json(self.wfile, ['drop', None] if command == 'drop' else ['static' if command == 'save' else 'reply', data])
            except OSError:
                message += ' The waiting connection closed.'
            self.server.scope.replace(result_file, json.dumps({'ok': True, 'done': True, 'message': message}))
            self.server.record('RESP RELEASE ' + event, '@activity')
            action_file.unlink(missing_ok=True)
            (folder / 'response').unlink(missing_ok=True)
            return
        self.server.record('RESP RELEASE ' + event, '@activity')
        self.server.scope.replace(result_file, json.dumps({'ok': False, 'done': True, 'message': 'Router stopped.'}))


class ResponseServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


def configure(server):
    entries = load(read(server.scope.config / 'respond.conf'))
    rules = {name: rule for name, (_, rule) in entries.items() if rule.pause}
    bridge = [server.server_address[1], server.token] if rules else None
    server.data, server.addresses = payload(entries, server.scope.config, bridge)
    server.rules = rules
    server.saved = {}


def reload_rules(server, apply):
    """Restore the running rules if the guest rejects the new configuration."""
    previous = server.rules, server.addresses, server.saved, server.data
    try:
        configure(server)
        ok, message = apply()
        if not ok:
            raise RuntimeError(message or 'Response reload failed.')
    except (RuntimeError, OSError, ValueError):
        server.rules, server.addresses, server.saved, server.data = previous
        raise
    return [True, message]


@contextmanager
def runtime(scope, record):
    directory = scope.out / 'pending'
    marker = directory / '.session'
    with ResponseServer(('127.0.0.1', 0), PausedResponse) as server:
        server.scope = scope
        server.record = record
        server.token = secrets.token_hex(24)
        server.slots = BoundedSemaphore(16)
        server.directory = directory
        server.session = secrets.token_hex(12)
        server.stopping = Event()
        configure(server)
        directory.mkdir(parents=True, exist_ok=True)
        scope.replace(marker, server.session)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            marker.unlink(missing_ok=True)
            server.stopping.set()
            server.shutdown()
            thread.join()

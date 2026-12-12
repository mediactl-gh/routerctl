"""Router selection, saved network settings and live operation."""
import contextlib, json, os, re, secrets, subprocess, sys, threading, time
from collections import deque
from functools import partial
from ipaddress import IPv4Address
from pathlib import Path
from uuid import UUID, uuid4

from core import wan, lan, wifi, dhcp, dns, route, nat, firewall, conntrack, qos
from traffic import collection, config, store
from providers import guest, qemu
from . import blocklists, policy, respond


# Router and archive selection

SRC = Path(__file__).resolve().parents[1]
PROJECT = SRC.parent
DEFAULTS = PROJECT / 'linux' / 'rootfs' / 'etc'


def live_provider(provider):
    return provider in ('windows', 'adapter')


def legacy_archive(path):
    return path.read_text(encoding='utf-8-sig').strip() == 'recording'


class Scope:
    """A router or an offline collection of recordings, selected by stable ID."""

    backend = guest

    @staticmethod
    def manages_wifi(provider):
        return provider == 'windows'

    def __init__(self, name, archive=False):
        if not re.fullmatch('[a-z0-9][a-z0-9_-]{0,30}', name) or re.fullmatch('con|prn|aux|nul|com[0-9]|lpt[0-9]', name):
            raise ValueError('Use a lowercase ID (letters, numbers, - or _).')
        self.id = name
        self.archive = archive
        self.selector = '--archive' if archive else '--router'
        suffix = Path('archives' if archive else 'routers') / name
        if not archive and name == 'default':
            suffix = Path()
        else:
            # Existing profiles keep their config, recordings and controller locks.
            legacy = PROJECT/'.config'/'hotspots'/name/'provider.conf'
            if legacy.is_file() and legacy_archive(legacy) == archive:
                suffix = Path('hotspots') / name
        self.config = PROJECT/'.config'/suffix
        self.out = PROJECT/'.out'/suffix
        self.dist = PROJECT/'dist'/suffix
        self.file = self.config/'provider.conf'

    @staticmethod
    def replace(path, text):
        """Publish a complete file, retrying transient Windows sharing conflicts."""
        temp = path.with_name(f'.{path.name}.{uuid4().hex}.tmp')
        try:
            if isinstance(text, bytes):
                temp.write_bytes(text)
            else:
                temp.write_text(text, encoding='utf8', newline='\n')
            for attempt in range(4):
                try:
                    temp.replace(path)
                    return
                except PermissionError:
                    if attempt == 3:
                        raise
                    time.sleep(.02)
        finally:
            temp.unlink(missing_ok=True)

    def create(self, link):
        if self.id == 'default':
            raise ValueError('The ID default is reserved.')
        if self.archive:
            self.out.mkdir(parents=True)
            return
        provider, guid = binding(link or ['windows'])
        self.config.mkdir(parents=True)
        self.file.write_text(' '.join(filter(None, (provider, guid)))+'\n', encoding='utf8')
        self.out.mkdir(parents=True, exist_ok=True)

    @property
    def binding(self):
        if self.archive:
            if not self.out.is_dir():
                raise ValueError(f'Unknown archive {self.id}. Use recording archive list.')
            return None, ''
        if self.id == 'default' and not self.file.exists():
            return ('windows', '')
        if not self.file.is_file():
            raise ValueError(f'Unknown router {self.id}. Use router list.')
        return binding(self.file.read_text(encoding='utf-8-sig').split())

    @property
    def provider(self):
        return self.binding[0]

    # Wi-Fi credentials and device names

    @property
    def wifi_file(self):
        return self.config/'wifi.conf'

    @property
    def default_ssid(self):
        return 'Router-Lab' if self.id == 'default' else self.id

    def wifi_settings(self):
        values = {}
        for line in self.wifi_file.read_text(encoding='utf-8-sig').splitlines():
            key, sep, value = line.partition('=')
            if sep:
                values.setdefault(key.strip(), value)
        return values

    def saved_ssid(self):
        if not self.wifi_file.exists():
            return self.default_ssid
        return self.wifi_settings().get('ssid', self.default_ssid)

    def load_wifi(self):
        if not self.wifi_file.exists():
            self.save_wifi(self.default_ssid, wifi.generate_password(), overwrite=False)
        values = self.wifi_settings()
        return wifi.ssid(values.get('ssid', self.default_ssid)), wifi.password(values.get('password', ''))

    def change_password(self, password, confirmation):
        if not self.manages_wifi(self.provider):
            raise ValueError('This router does not manage Wi-Fi credentials.')
        if password != confirmation:
            raise ValueError('Passwords do not match.')
        self.save_wifi(self.saved_ssid(), wifi.password(password))

    def save_wifi(self, ssid, password, overwrite=True):
        from providers.icacls import restrict
        wifi.ssid(ssid)
        self.config.mkdir(exist_ok=True)
        path = self.wifi_file
        tmp = self.config / f'wifi-{secrets.token_hex(8)}.tmp'
        tmp.touch(exist_ok=False)
        try:
            restrict(tmp)
            tmp.write_text(f'ssid={ssid}\npassword={password}\n', encoding='utf-8')
            if overwrite:
                tmp.replace(path)
                return
            try:
                tmp.rename(path)
            except FileExistsError:
                pass
        finally:
            tmp.unlink(missing_ok=True)

    def report_aliases(self):
        try:
            return self.device_names()
        except (OSError, ValueError):
            return {}  # Allow live reports while the alias file is being edited.

    def device_names(self):
        try:
            data = json.loads((self.config/'devices.json').read_text(encoding='utf-8-sig'))
        except FileNotFoundError:
            return {}
        if not isinstance(data, dict) or not all(isinstance(v, str) and v.isprintable() for v in data.values()):
            raise ValueError('Expected a MAC to name mapping in devices.json')
        return {lan.mac(k): v for k, v in data.items()}

    def rename_device(self, address, name):
        key = lan.mac(address)
        if not name or not name.isprintable() or len(name) > 48:
            raise ValueError('Use 1–48 printable characters.')
        aliases = self.device_names()
        if name == '-':
            aliases.pop(key, None)
        else:
            aliases[key] = name
        self.config.mkdir(exist_ok=True)
        self.replace(self.config/'devices.json', json.dumps(aliases, indent=2, ensure_ascii=False) + '\n')
        return 'Display name saved.'


def binding(words):
    if words == ['windows']:
        return 'windows', ''
    if len(words) == 2 and words[0] == 'adapter':
        return 'adapter', str(UUID(words[1]))
    raise ValueError('Expected windows or adapter GUID.')


def scopes(archive=False):
    if archive:
        names = {p.name for p in (PROJECT/'.out'/'archives').glob('*') if p.is_dir()}
    else:
        yield Scope('default')
        names = {p.parent.name for p in (PROJECT/'.config'/'routers').glob('*/provider.conf')}
    for path in (PROJECT/'.config'/'hotspots').glob('*/provider.conf'):
        if legacy_archive(path) == archive:
            names.add(path.parent.name)
    for name in sorted(names - {'default'}):
        try:
            yield Scope(name, archive)
        except ValueError:
            continue


SELECTED = 'ROUTERCTL_ROUTER' in os.environ or 'ROUTERCTL_ARCHIVE' in os.environ
CURRENT = (Scope(os.environ['ROUTERCTL_ARCHIVE'], archive=True) if 'ROUTERCTL_ARCHIVE' in os.environ
           else Scope(os.environ.get('ROUTERCTL_ROUTER', 'default')))
OUT, CONFIG, DIST = CURRENT.out, CURRENT.config, CURRENT.dist

# Guest images

GUEST_CONFIGS = ('dhcp.conf', 'dns.conf', 'router.nft')


def configs(directory=CONFIG):
    """Seed missing guest settings without overwriting user changes."""
    directory.mkdir(parents=True, exist_ok=True)
    for name in GUEST_CONFIGS:
        dest = directory / name
        if not dest.exists():
            data = (DEFAULTS / name).read_bytes()
            try:
                with dest.open('xb') as stream:
                    stream.write(data)
            except FileExistsError:
                pass
        if not dest.is_file():
            raise ValueError(f'Expected file {dest}')


def ensure_images():
    configs()
    qemu.ensure_images(SRC, DIST, (CONFIG / name for name in GUEST_CONFIGS))


# Network command contracts and saved settings

INSPECTION_OPS = ('enable', 'disable', 'reload')
MODULES = {module.__name__.rpartition('.')[2]: module
           for module in (wan, lan, wifi, dhcp, dns, route, nat, firewall, conntrack, qos)}
NETWORK_OPS = {name: (*module.ACTIONS, *getattr(module, 'EDITS', ()))
               for name, module in MODULES.items()}
NETWORK_HELP = {name: module.HELP for name, module in MODULES.items() if hasattr(module, 'HELP')}
NETWORK_HELP['nat'] += '\n  Binds to 127.0.0.1 on the host.'
OPS = {**NETWORK_OPS, 'policy': ('show', 'reload')}
NETWORK_FILE = CONFIG / 'network.conf'


def parse_edit(words, backend=guest):
    """Return (module, key, value) for a validated network edit."""
    if len(words) < 2 or words[1] not in getattr(MODULES.get(words[0]), 'EDITS', ()):
        raise ValueError('Unknown network edit')
    if any(not token.isascii() or not token.isprintable() or ' ' in token for token in words):
        raise ValueError(NETWORK_HELP[words[0]])
    module = MODULES[words[0]]
    if module in (dhcp, nat):
        return module.parse(words, backend.LAN, backend.LAN_ADDRESS)
    if module is dns:
        return dns.parse(words, (backend.LAN_ADDRESS, backend.WAN_ADDRESS))
    if module is route:
        return route.parse(words, backend.LAN, backend.WAN, backend.LAN_ADDRESS, backend.WAN_ADDRESS)
    return module.parse(words)


def validate(words, backend=guest):
    if words in (['respond', 'reload'], ['wifi', 'reload'], ['watch', 'all']):
        return
    if words[:1] == ['tls-proxy']:
        if len(words) != 5 or words[1] not in ('setup', 'active', 'off'):
            raise ValueError('Invalid TLS proxy request')
        if (str(lan.lan_host(words[2], backend.LAN, backend.LAN_ADDRESS)) != words[2]
                or lan.mac(words[3]) != words[3]
                or not re.fullmatch('[0-9]{5}', words[4]) or not 10240 <= int(words[4]) <= 65535):
            raise ValueError('Invalid TLS proxy endpoint')
        return
    if len(words) >= 2 and words[0] == 'watch' and words[2:] in ([], ['recent']):
        lan.mac(words[1])
        return
    if words in (['stop'], ['policy'], ['policy', 'show'], ['policy', 'reload'], ['blocklists', 'reload']):
        return
    if len(words) == 2 and words[0] == 'inspection' and words[1] in (*INSPECTION_OPS, 'retention'):
        return
    if len(words) < 2 or words[1] not in NETWORK_OPS.get(words[0], ()):
        raise ValueError('Unknown operation')
    module = MODULES[words[0]]
    if words[1] not in module.ACTIONS:
        return parse_edit(words, backend)
    if module is lan:
        lan.validate(words, backend.LAN)
    elif module is conntrack:
        conntrack.validate(words, backend.LAN, backend.LAN_ADDRESS)
    elif module is firewall:
        firewall.validate(words, backend.POOL)
    elif hasattr(module, 'validate'):
        module.validate(words)
    elif len(words) != 2:
        raise ValueError('Unexpected arguments')


def migrate(words):
    if words[:2] == ['wan', 'limit']:
        return ['qos', 'limit', 'wan', *words[2:]]
    if words[:2] in (['lan', 'limit'], ['lan', 'priority']):
        return ['qos', *words[1:]]
    return words


class Network:
    """One add command per line. File order defines firewall precedence."""
    def __init__(self, text='', backend=guest, path=NETWORK_FILE):
        self.backend, self.path = backend, path
        self.lines = text.splitlines()
        self.entries = {}
        addresses = set()
        for i, line in enumerate(self.lines):
            words = migrate(line.partition('#')[0].split())
            if not words:
                continue
            try:
                module, key, value = parse_edit(words, backend)
                if not value:
                    raise ValueError('Expected a command that defines a network setting')
                if (module, key) in self.entries:
                    raise ValueError(f'{key} already exists')
                if module == 'dhcp':
                    if value in addresses:
                        raise ValueError(f'{value} is already reserved')
                    addresses.add(value)
                self.entries[module, key] = i, value
            except ValueError as exc:
                raise ValueError(f'network.conf line {i+1}: {exc}') from exc
        self.boot = backend.payload(self.settings())
        self.shaping = qos.settings(self.values)

    @classmethod
    def load(cls, path=NETWORK_FILE, backend=guest):
        try:
            text = path.read_text(encoding='utf-8-sig')
        except FileNotFoundError:
            text = ''
        return cls(text, backend, path)

    def settings(self):
        return ((module, key, value) for (module, key), (_, value) in self.entries.items())

    def values(self, module):
        return {key: value for kind, key, value in self.settings() if kind == module}

    def saved_lines(self, command):
        return [line for line in self.lines if migrate(line.partition('#')[0].split())[:1] == [command]]

    def saved_words(self, module, key):
        entry = self.entries.get((module, key))
        return migrate(self.lines[entry[0]].partition('#')[0].split()) if entry else []

    def device_settings(self, address, client):
        reservation = self.values('dhcp').get(address)
        ips = {IPv4Address(ip) for ip in (client, reservation) if ip}
        for module, key, value in self.settings():
            if (module == 'firewall' and firewall.device_matches(value, address, ips)
                    or module in qos.SETTINGS and key in (address, 'wan')
                    or module == 'dhcp' and key == address
                    or module == 'nat' and IPv4Address(value[0]) in ips):
                yield module, key, self.saved_words(module, key)

    def device_blocks(self, address):
        rules = {}
        for key in self.values('firewall'):
            scope = firewall.device_block_scope(self.saved_words('firewall', key), address)
            if scope is not None:
                rules[key] = scope
        return rules

    def forwards(self):
        return [self.backend.portmap(key, value) for key, value in self.values('nat').items()]

    def apply(self, entry, add, send):
        self.backend.apply(self.settings(), entry, add, send)

    def edit(self, words, edit, send=None):
        lines = self.lines.copy()
        module, key, value = edit
        previous = self.entries.get((module, key))
        if words[:2] == ['qos', 'reset']:
            for (kind, device), (i, _) in self.entries.items():
                if device == key and kind in qos.SETTINGS:
                    comment = lines[i].partition('#')[2]
                    lines[i] = '#'+comment if comment else None
            lines = [line for line in lines if line is not None]
        elif words[:2] == ['firewall', 'rules']:
            replacement = firewall.rule_lines(words[2:])
            indices = [i for (kind, _), (i, _) in self.entries.items() if kind == 'firewall']
            for i in reversed(indices):
                comment = lines[i].partition('#')[2]
                lines[i:i+1] = ['#'+comment] if comment else []
            start = indices[0] if indices else len(lines)
            lines[start:start] = replacement
        elif value:
            if previous and module in ('options', 'servers', *qos.SETTINGS):
                lines[previous[0]] = ' '.join(words)
            else:
                lines.append(' '.join(words))
        elif previous:
            del lines[previous[0]]
        else:
            raise ValueError(f'No managed {module} entry for {key}')
        text = ''.join(line + '\n' for line in lines)
        candidate = Network(text, self.backend, self.path)
        if send and Network.load(self.path, self.backend).lines != self.lines:
            raise ValueError('network.conf changed outside the CLI. Restart to load it before editing.')
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix('.conf.tmp')
        try:
            temp.write_text(text, encoding='utf8')
            entry = (module, key, previous[1]) if previous and not value else edit
            if send and module != 'reset':
                candidate.apply(entry, bool(value), send)
            try:
                temp.replace(self.path)
            except OSError:
                if send and module != 'reset':
                    self.apply(entry, not value, send)
                raise
        finally:
            temp.unlink(missing_ok=True)
        self.lines, self.entries = candidate.lines, candidate.entries
        self.shaping = candidate.shaping
        self.boot = candidate.boot


# Operations shared by the CLI and TUI

def action_revision(scope, run):
    paths = [scope.config/name for name in ('devices.json', 'network.conf', 'policy.conf', 'blocklists.json',
                                                'wifi.conf', 'provider.conf', 'inspection.conf', 'traffic.conf',
                                                'respond.conf')]
    paths.append(scope.out/'state'/'controller')
    if run:
        paths.append(store.source(scope.out, run, 'note.txt'))
    stamps = []
    for path in paths:
        try:
            stamps.append(path.stat().st_mtime_ns)
        except FileNotFoundError:
            stamps.append(None)
    return tuple(stamps)


def validate_action(scope, words, selected, version, *, binding, run, data):
    """Reject stale settings, leases and sessions before applying a selected action."""
    lifecycle = words[0] in ('start', 'stop')
    meta = None if lifecycle else store.runtime(scope.out)
    if scope.binding != binding or (meta is not None and meta.get('run') != run):
        raise ValueError('Router session changed. Refresh and retry.')
    if action_revision(scope, run) != version:
        raise ValueError('Settings changed. Refresh and retry.')
    if words[0] == 'stop' and not writer_busy(scope):
        raise ValueError('The router is already stopped.')
    if (words[0] in ('wan', 'inspection') and words[:2] != ('inspection','retention')
            and store.state_label(meta) != 'RUNNING'):
        raise ValueError('The router is no longer live.')
    if words[0] == 'conntrack' or words[:2] in (('firewall', 'hold'), ('firewall', 'release'), ('dhcp', 'reserve')):
        if 'client' not in selected:
            raise ValueError('Select a device for this action.')
        if store.state_label(meta) != 'RUNNING' or meta.get('sample') != data.get('sample'):
            raise ValueError('Refresh the live sample and retry.')
        if words[0] == 'conntrack':
            if not any(r['id'] == selected['id'] for r in data['sessions']):
                raise ValueError('This connection has ended.')
        elif not any(r['client'] == selected['client'] and r['mac'] == selected['mac']
                     and r['expires'] is not None for r in data['clients']):
            raise ValueError('The device lease changed.')


def execute_action(scope, words, selected, version, *, binding, run, data):
    words = tuple(words)
    validate_action(scope, words, selected, version, binding=binding, run=run, data=data)
    if words[0] == 'policy' and len(words) > 1 and words[1] in policy.EDITS:
        return edit_policy(words[1:], scope)
    return run_command(scope, words)


def cli_command(words):
    return [sys.executable, '-B', '-u', '-X', 'utf8', str(SRC/'routerctl.py'), *words]


def run_command(scope, words):
    result = subprocess.run(cli_command((scope.selector, scope.id, *words)),
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            encoding='utf8', errors='replace', creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    if result.returncode:
        raise RuntimeError(result.stdout.strip() or 'Command failed.')
    return result.stdout.strip() or 'Applied.'


def can_start(provider):
    return live_provider(provider) and os.name == 'nt'


def start(progress):
    if not can_start(CURRENT.provider):
        raise ValueError('Live providers require Windows and a configured network link.')
    if writer_busy():
        current = store.runtime(OUT)
        if current.get('status') != 'running':
            raise RuntimeError('Router is busy. Check status before retrying.')
        return 'Router already running.'
    blocklists.effective(CURRENT)
    Network.load()
    ensure_images()
    progress('Starting router ...')
    proc = subprocess.Popen(
        [sys.executable, '-B', '-u', '-m', 'app.router'], cwd=SRC,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        creationflags=subprocess.CREATE_NO_WINDOW, text=True, errors='replace')
    for line in proc.stdout:
        if line.strip() == '@ready':
            return 'Ready.'
        progress(line.rstrip())
    raise RuntimeError('Startup failed. Check .out/logs/system.log.')


def status(*, live=False):
    from traffic.replay import summary

    data = store.runtime(OUT)
    if CURRENT.archive:
        return dict(data, archive_id=CURRENT.id, status='archive')
    data.update(router_id=CURRENT.id, provider=CURRENT.provider)
    if store.state_label(data) != 'RUNNING' or not data.get('run'):
        return data
    rows = store.recent_samples(OUT, data['run'])
    if not rows:
        return data
    data.update(summary(CURRENT, rows))
    if live and OWNER.exists():
        for name in ('wan', 'lan', 'route'):
            if name not in data:
                data[name] = request([name, 'show'], optional=True)
    return data


def edit_policy(args, scope=CURRENT):
    if not live_provider(scope.provider):
        raise ValueError('Archives have no live controller.')

    def reload_policy():
        request(['policy','reload'], scope=scope)

    return policy.edit(args, reload_policy if writer_busy(scope) else None, scope)


def edit_blocklists(args, scope=CURRENT):
    apply = partial(request, ['blocklists', 'reload'], scope=scope)
    return blocklists.execute(scope, args, apply if writer_busy(scope) else None)


def edit_wifi(scope, *passwords, ssid=None):
    previous = scope.load_wifi() if scope.wifi_file.exists() else None
    if ssid is None:
        scope.change_password(*passwords)
    else:
        scope.save_wifi(ssid, previous[1] if previous else wifi.generate_password())
    try:
        return reload_saved('wifi', scope)
    except (OSError, RuntimeError, ValueError):
        if previous:
            scope.save_wifi(*previous)
        raise


# Command exchange with the running router

STATE = OUT / 'state'
OWNER = STATE / 'controller'


def writer_busy(scope=CURRENT):
    """Check the same Windows byte lock as run_vm before opening a radio."""
    import msvcrt
    try:
        with (scope.out/'state'/'.writer').open('r+b') as writer:
            try:
                msvcrt.locking(writer.fileno(), msvcrt.LK_NBLCK, 1)
            except PermissionError:
                return True
    except FileNotFoundError:
        pass
    return False


def reload_saved(module, scope=CURRENT):
    if not writer_busy(scope):
        return 'Saved for the next start.'
    request([module, 'reload'], scope=scope)
    return 'Applied and saved.'


def request(words, *, scope=CURRENT, optional=False):
    """Return the reply text. Only optional status fields may omit a failed reply."""
    edit = validate(words, scope.backend)
    state = scope.out / 'state'
    owner_file = state / 'controller'
    if words == ['wifi', 'show'] and not writer_busy(scope):
        if scope.wifi_file.exists():
            return f'Saved ssid={scope.load_wifi()[0]}'
        return f'Default ssid={scope.default_ssid}'
    if words == ['qos', 'show'] and not writer_busy(scope):
        return json.dumps(Network.load(scope.config / 'network.conf', scope.backend).shaping, indent=2)
    if edit and not writer_busy(scope):
        # Serialize offline edits with startup and other CLI processes.
        import msvcrt
        state.mkdir(parents=True,exist_ok=True)
        with (state/'.writer').open('a+b') as writer:
            writer.seek(0)
            msvcrt.locking(writer.fileno(),msvcrt.LK_NBLCK,1)
            Network.load(scope.config / 'network.conf', scope.backend).edit(words, edit)
        return 'Saved. Takes effect at next start.'
    try:
        owner = owner_file.read_text().strip()
    except FileNotFoundError:
        raise RuntimeError('No managed router. Use start.') from None
    if not re.fullmatch('[0-9a-f]{16}', owner):
        raise RuntimeError('Invalid controller state')
    path = state / f'{owner}-{secrets.token_hex(6)}.cmd'
    reply = path.with_suffix('.reply')
    scope.replace(path, ' '.join(words))
    try:
        # Cold Python imports in the emulated responder can outlast a normal guest request.
        for _ in range(2000 if words == ['respond', 'reload'] else 500):
            if words == ['stop'] and (not owner_file.exists() or owner_file.read_text() != owner):
                return 'Router stopped.'
            if reply.exists():
                ok, output = json.loads(reply.read_text(encoding='utf8'))
                if ok:
                    return output.strip()
                if optional:
                    return ''
                raise RuntimeError(output.strip() or f"{' '.join(words)} failed.")
            time.sleep(.1)
        raise RuntimeError('Controller timed out. Inspect status before retrying.')
    finally:
        path.unlink(missing_ok=True)
        reply.unlink(missing_ok=True)


# Live command handling

class Manager:
    """Serialize live operations against one guest and its saved settings."""

    def __init__(self, log):
        self.log = log
        self.link_events = deque()
        self.profiles, self.payload, self.lists = blocklists.effective(CURRENT)
        self.token = secrets.token_hex(8)
        self.console = guest.Console()
        self.sample_seconds = 2
        self.retain_mb = config.load_traffic(CURRENT, create=True)['retain_mb']

    def shaping(self):
        drops = {q.direction:q.counters() for q in getattr(self, 'queues', {}).values()}
        return dict(self.network.shaping, drops=drops)

    def settings(self):
        return dict(profiles=self.profiles, shaping=self.shaping(),
                    sample_seconds=self.sample_seconds, retain_mb=self.retain_mb)

    def ready(self, vm, publisher):
        self.publisher = publisher
        STATE.mkdir(exist_ok=True)
        CURRENT.replace(OWNER, self.token)
        threading.Thread(target=self.loop,args=(vm,),daemon=True).start()
        threading.Thread(target=blocklists.maintain,
                         args=(CURRENT, self.log, partial(request, ['blocklists', 'reload'])), daemon=True).start()
        print('@ready',file=sys.__stdout__,flush=True)

    def execute(self, vm, words, edit):
        if edit:
            return self.edit_network(vm, words, edit)
        if words[0] == 'watch':
            target = None if words[1] == 'all' else words[1]
            return [True, self.publisher.inspection.capture.watch(target, len(words) == 3)]
        if words[0] == 'inspection':
            return [True, self.publisher.configure_inspection(words[1])]
        if words == ['qos', 'show']:
            return [True, json.dumps(self.shaping(), indent=2)]
        if words == ['respond', 'reload']:
            return respond.reload_rules(self.responses, partial(self.console.request, vm, words))
        if words == ['wifi', 'reload']:
            if not CURRENT.manages_wifi(CURRENT.provider):
                raise ValueError('This router does not manage Wi-Fi credentials.')
            self.reload_wifi(vm)
            return [True, 'Applied and saved.']
        if words == ['wifi', 'show']:
            return [True, 'ssid=' + (self.publisher.host['wifi']['ssid'] or '')]
        if words in (['policy'], ['policy', 'show']):
            return [True, policy.describe(self.profiles)]
        if words in (['policy', 'reload'], ['blocklists', 'reload']):
            return self.reload_policy(vm)
        return self.console.request(vm, words)

    def reload_policy(self, vm):
        # The guest requests the new payload and indexes during the reload.
        previous = self.payload, self.lists
        candidate, self.payload, self.lists = blocklists.effective(CURRENT, create=False)
        try:
            result = self.console.request(vm, ['policy', 'reload'])
        except (RuntimeError, OSError):
            self.payload, self.lists = previous
            raise
        if result[0]:
            self.profiles = candidate
        else:
            self.payload, self.lists = previous
        return result

    def edit_network(self, vm, words, edit):
        def apply(module, data, mapping=None):
            self.network_payload = data
            if mapping:
                self.forward(*mapping)
            ok = False
            try:
                ok, message = self.console.request(vm, ['network', module])
                return ok, message
            finally:
                if mapping and not ok:
                    self.forward(mapping[0], not mapping[1])

        self.network.edit(words, edit, apply)
        if words[0] == 'nat':
            self.publisher.host['nat']['forwards'] = self.network.forwards()
        message = 'Applied and saved.'
        if words[0] == 'dhcp':
            message += ' Clients pick up changes on lease renewal.'
        return [True, message]

    def refresh_sampling(self, vm):
        settings = config.load_traffic(CURRENT)
        self.retain_mb = settings['retain_mb']
        self.log.limit = settings['log_mb'] << 20
        seconds = settings['sample']
        if seconds != self.sample_seconds:
            ok, message = self.console.request(vm, ['sampling', str(seconds)])
            if not ok:
                raise ValueError(message)
            self.sample_seconds = seconds

    def loop(self, vm):
        check = leases = 0
        while vm.poll() is None:
            if time.monotonic() >= leases:
                leases = time.monotonic()+.5
                self.publisher.inspection.subscriptions()
            if time.monotonic() >= check:
                check = time.monotonic()+2
                try:
                    self.refresh_sampling(vm)
                except (ValueError, OSError, RuntimeError) as exc:
                    self.log('Traffic settings: '+str(exc))
                    check += 30
            for path in STATE.glob(self.token+'-*.cmd'):
                words = []
                try:
                    words = path.read_text(encoding='utf8').split()
                    edit = validate(words)
                    if words == ['stop']:
                        vm.terminate()
                        return
                    result = self.execute(vm, words, edit)
                except (OSError, ValueError, RuntimeError) as exc:
                    result = [False, str(exc)]
                if words == ['policy', 'reload']:
                    message=f'applied ({len(self.profiles)} profiles)' if result[0] else 'failed: '+result[1]
                    self.log('Policy reload '+message)
                if len(words) == 2 and words[0] == 'inspection':
                    self.log(f'Inspection {words[1]} '+('applied' if result[0] else 'failed'))
                if path.exists():
                    CURRENT.replace(path.with_suffix('.reply'), json.dumps(result))
                    path.unlink(missing_ok=True)
            time.sleep(.12)


# Worker lifecycle, network link and virtual machine

def worker():
    import msvcrt
    provider, guid = CURRENT.binding
    if not live_provider(provider):
        raise ValueError('This provider does not own a network link.')
    locks = PROJECT/'.out'/'state'
    locks.mkdir(parents=True, exist_ok=True)
    # Routers may share hardware, but each link can serve only one guest.
    with (locks/('.link-'+(guid or provider))).open('a+b') as link:
        link.seek(0)
        try:
            msvcrt.locking(link.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise SystemExit('Another router owns this network link.')
        return serve(provider, guid)


def display_log(line, source, activity):
    if not (source == '@system' and line.startswith('<')) and (not activity or 'DHCPACK' in line or 'DENY ' in line):
        print(line, flush=True)

def serve(provider, guid):
    from traffic.logs import EventLog
    manager = Manager(EventLog(OUT / 'logs', display_log))
    try:
        with open(os.devnull,'w') as quiet,contextlib.redirect_stdout(quiet):
            rc = run_link(manager, provider, guid)
        if rc:print('Router unavailable or already running.',file=sys.__stdout__)
        return rc
    finally:
        if OWNER.exists() and OWNER.read_text()==manager.token:OWNER.unlink()


def lan_adapter(provider, guid, log, emit, credentials):
    if Scope.manages_wifi(provider):
        from providers.wifi_direct import access_point
        return access_point(log, emit, credentials)
    if provider == 'adapter':
        from providers.npcap import dedicated
        return contextlib.nullcontext((dedicated(guid), None))
    raise ValueError('This provider does not own a network link.')


def run_link(manager, provider, guid):
    from providers.npcap import capture_link
    credentials = CURRENT.load_wifi() if CURRENT.manages_wifi(provider) else None
    with contextlib.ExitStack() as ap, contextlib.ExitStack() as capture:
        def start(settings):
            return ap.enter_context(lan_adapter(provider, guid, manager.log, manager.link_events.append, settings))

        adapter, ssid = start(credentials)
        link = capture_link(adapter, guest.LAN)
        capture.callback(link.close)
        if '--probe' in sys.argv:
            return
        info = dict(ssid=ssid, router_id=CURRENT.id, provider=provider, adapter=guid)

        def reload_wifi(vm):
            nonlocal credentials
            candidate = CURRENT.load_wifi()
            if candidate == credentials:
                return
            with link.read_lock, link.write_lock:
                def reconnect(settings):
                    link.close_adapter()
                    ap.close()
                    time.sleep(1)
                    adapter, name = start(settings)
                    link.open(adapter)
                    ok, message = manager.console.request(vm, ['wifi', 'mac', link.mac.hex(':')])
                    if not ok:
                        raise RuntimeError(message or 'Failed to update LAN address')
                    info['ssid'] = name

                try:
                    reconnect(candidate)
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                    try:
                        reconnect(credentials)
                    except Exception as recovery:
                        vm.terminate()
                        raise RuntimeError(f'Wi-Fi recovery failed: {recovery}') from error
                    raise RuntimeError(f'Wi-Fi change failed: {error}') from error
                credentials = candidate

        manager.reload_wifi = reload_wifi
        return run_vm(manager, link, info)


def run_vm(manager, radio, link_info):
    # Windows releases the byte-range lock on normal exit or process failure.
    import msvcrt
    (OUT/'state').mkdir(parents=True,exist_ok=True)
    with (OUT/'state'/'.writer').open('a+b') as lockfile:
        lockfile.seek(0)
        try:msvcrt.locking(lockfile.fileno(),msvcrt.LK_NBLCK,1)
        except OSError:
            print('RouterCTL is already running. Use routerctl.cmd status to inspect it.')
            return 1
        return serve_vm(manager, radio, link_info)


def serve_vm(manager, radio, link_info):
    from traffic.flows import TrafficState
    from .diagnostics import reverse_name
    record = manager.log
    active = None
    with (qemu.listener() as sock, qemu.listener() as feed, qemu.listener() as control,
          respond.runtime(CURRENT, record) as responses):
        manager.responses = responses
        profiles=bool(manager.payload)
        manager.network=Network.load()
        manager.network_payload = manager.network.boot
        host = dict(wifi=link_info, nat=dict(forwards=manager.network.forwards()))
        ensure_images()
        vm = qemu.launch(sock, radio.mac.hex(':'), dist=DIST, feed=feed, control=control,
                         wan_address=guest.WAN_ADDRESS, wan_mac=guest.WAN_MAC, profiles=profiles,
                         configured=bool(manager.network_payload), forwards=manager.network.values('nat'),
                         responses=bool(responses.data))
        timer=threading.Timer(240 if responses.data else 110, vm.kill)
        timer.start()
        started=False
        stream = None
        try:
            stream = qemu.connect_monitor(control)
            manager.forward = lambda key, add: qemu.forward(stream, key, add, guest.WAN_ADDRESS)
            flows = TrafficState('connection', CURRENT.backend)
            active = collection.Publisher(CURRENT, record.drain, manager.settings, host,
                                         manager.link_events, flows.ptr_candidates, reverse_name)
            telemetry, _ = feed.accept()
            active.start(telemetry)
            radio.connect(sock.accept()[0], vm, lambda: manager.network.shaping, active.inspection.offer, record)
            manager.queues = radio.queues
            for raw in vm.stdout:
                line=raw.decode(errors='replace').strip()
                if not line:continue
                if line.startswith('@'):
                    if guest.send_settings(telemetry, line, policy=manager.payload, network=manager.network_payload,
                                           responses=responses.data, indexes=manager.lists.files):
                        continue
                    if event := guest.log_event(line, manager.lists.match):
                        record(*event)
                        continue
                manager.console.receive(line)
                if line.startswith('@done '):continue
                record(line)
                if line=='BOOT FAILED':break
                if line=='ROUTER READY':
                    record(f'Policy loaded ({len(manager.profiles)} profiles)')
                    timer.cancel()
                    started=True
                    manager.ready(vm,active)
        finally:
            timer.cancel()
            if vm.poll() is None:vm.terminate()
            vm.wait()
            if stream:stream.close()
            if active:active.finish()
        return 0 if started else 1


if __name__ == '__main__':
    sys.exit(worker())

"""Traffic sampling, recording limits and packet inspection settings."""
from dataclasses import dataclass, replace
from pathlib import Path
import re
from contextlib import contextmanager
import tomllib

from core.lan import normalize_mac


LIMITS = {  # default, minimum, maximum
    'sample': (2, 1, 30), 'refresh': (1, 1, 30), 'window': (60, 10, 600),
    'retain_mb': (512, 32, 65536),
    'log_mb': (4, 1, 1024),
}


def validate_traffic(values):
    result = {k: v[0] for k, v in LIMITS.items()}
    for key, value in values.items():
        if key not in LIMITS:
            raise ValueError(f'Unknown traffic setting {key}')
        _, lo, hi = LIMITS[key]
        if type(value) is not int or not lo <= value <= hi:
            raise ValueError(f'{key} must be an integer from {lo} to {hi}.')
        result[key] = value
    return result


def load_traffic(scope, *, create=False):
    path = scope.config/'traffic.conf'
    if create and not path.exists():
        scope.config.mkdir(parents=True, exist_ok=True)
        try:
            with path.open('x', encoding='utf8') as stream:
                stream.write(serialize_traffic(validate_traffic({})))
        except FileExistsError:
            pass
    try:
        values = tomllib.loads(path.read_text(encoding='utf-8-sig'))
        values.pop('lookback', None)  # Legacy files used a separate idle cutoff.
        return validate_traffic(values)
    except FileNotFoundError:
        return validate_traffic({})


def serialize_traffic(values):
    text = '# Seconds except retain_mb (recordings) and log_mb (per log file), in MiB.\n'
    return text+''.join(f'{k} = {v}\n' for k,v in values.items())


def save_traffic(scope, values):
    scope.config.mkdir(parents=True, exist_ok=True)
    scope.replace(scope.config/'traffic.conf', serialize_traffic(validate_traffic(values)))


DEFAULT_CONFIG = Path(__file__).with_name("inspection.conf")


@dataclass(frozen=True)
class Settings:
    timing: frozenset
    tls: frozenset
    clients: frozenset
    tls_ports: frozenset
    max_flows: int
    packets: frozenset = frozenset()
    http: frozenset = frozenset()
    quic: bool = False
    history: bool = False
    connection: bool = False
    buffer_seconds: int = 120
    buffer_mb: int = 128
    segment_seconds: int = 30
    segment_mb: int = 32

    @property
    def enabled(self):
        return any((self.timing, self.tls, self.packets, self.http, self.quic, self.connection))


def defaults(settings):
    protocols = frozenset(('tcp', 'udp'))
    return replace(settings, timing=protocols, packets=protocols)


def load_inspection(path, *, create=True):
    if create and not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with path.open('xb') as f:
                f.write(DEFAULT_CONFIG.read_bytes())
        except FileExistsError:
            pass
    return parse_inspection(path.read_text(encoding='utf-8-sig'))


RETENTION = ('buffer_seconds', 'buffer_mb', 'segment_seconds', 'segment_mb', 'max_flows', 'history')


def retention(scope):
    path = scope.config/'inspection.conf'
    settings = load_inspection(path if path.exists() else DEFAULT_CONFIG, create=False)
    return {key: getattr(settings, key) for key in RETENTION}


@contextmanager
def update_retention(scope, changes):
    path = scope.config/'inspection.conf'
    before = path.read_bytes() if path.exists() else None
    text = (before if before is not None else DEFAULT_CONFIG.read_bytes()).decode('utf-8-sig')
    original = tomllib.loads(text)
    expected = dict(original)
    for key, number in changes.items():
        if key not in RETENTION or type(number) not in (int, bool):
            raise ValueError('Invalid inspection retention setting')
        value = str(number).lower()
        expected[key] = number
        pattern = rf'(?m)^([ \t]*{key}[ \t]*=[ \t]*)[^#\s]+'
        text, found = re.subn(pattern, lambda m: m[1]+value, text)
        if not found:
            text += f'\n{key} = {value}\n'
    parse_inspection(text)
    if tomllib.loads(text) != expected or (path.read_bytes() if path.exists() else None) != before:
        raise ValueError('Inspection settings changed. Reopen the menu.')
    path.parent.mkdir(parents=True, exist_ok=True)
    scope.replace(path, text)
    try:
        yield
    except (RuntimeError, ValueError, OSError):
        if path.read_bytes() == text.encode():
            if before is None:
                path.unlink(missing_ok=True)
            else:
                scope.replace(path, before.decode('utf-8'))
        raise


def parse_inspection(text):
    values = tomllib.loads(text)
    if values.keys() - Settings.__annotations__.keys():
        raise ValueError('Unknown inspection setting')

    def options(name, valid, default=()):
        items = values.get(name, list(default))
        if not isinstance(items, list) or not all(valid(x) for x in items):
            raise ValueError(f'Invalid {name}')
        return items

    timing = options('timing', lambda x: x in ('tcp', 'udp'))
    packets = options('packets', lambda x: x in ('tcp', 'udp'))
    tls = options('tls', lambda x: x in ('sni', 'alpn', 'versions', 'fingerprints', 'selected'))
    http = options('http', lambda x: x in ('method', 'host', 'status', 'content_type'))
    quic, history = values.get('quic', False), values.get('history', False)
    connection = values.get('connection', False)
    if type(connection) is not bool:
        raise ValueError('connection must be a boolean')
    if type(quic) is not bool or type(history) is not bool:
        raise ValueError('quic and history must be booleans')
    macs = options('clients', lambda x: isinstance(x, str))
    ports = options('tls_ports', lambda x: type(x) is int and 1 <= x <= 65535, [443, 5228])
    limit = values.get('max_flows', 256)
    if type(limit) is not int or not 16 <= limit <= 1024 or (tls and not ports):
        raise ValueError('Invalid max_flows or tls_ports')
    if http and tls and 80 in ports:
        raise ValueError('TCP 80 cannot be selected for both HTTP and TLS')
    limits = {}
    for key, maximum in (('buffer_seconds', 600), ('buffer_mb', 1024), ('segment_seconds', 120), ('segment_mb', 128)):
        value = values.get(key, getattr(Settings, key))
        if type(value) is not int or not (0 if key == 'buffer_seconds' else 1) <= value <= maximum:
            raise ValueError(f'Invalid {key}')
        limits[key] = value
    return Settings(**limits, timing=frozenset(timing), tls=frozenset(tls),
                    clients=frozenset(bytes.fromhex(normalize_mac(m).replace(':', '')) for m in macs),
                    tls_ports=frozenset(ports), max_flows=limit, packets=frozenset(packets),
                    http=frozenset(http), quic=quic, history=history, connection=connection)

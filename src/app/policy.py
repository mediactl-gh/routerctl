from datetime import datetime
import json
import re
import tomllib

from core.dns import blocking_domain, domain as normalize_domain
from core.lan import mac, normalize_mac

EDITS = ('block', 'unblock', 'schedule')
HELP = ('policy block|unblock MAC DOMAIN   example.org includes children, *.example.org only children\n'
        '  A leading * matches a suffix, for example *-mtalk.google.com\n'
        '  policy schedule MAC HH:MM-HH:MM|off   Daily offline hours, local time\n'
        '  policy hold URL [--method METHOD] [--address IP]\n'
        '  policy respond URL [--method METHOD] [--address IP] FILE\n'
        '  policy respond URL [--method METHOD] [--address IP] --status CODE [--header HEADER] [--body TEXT]\n'
        '  policy forward ID   Release the held response from its file')


EXAMPLE = """# One section per profile. Use MAC addresses from dhcp leases.
# [kids]
# devices = ["02:00:00:00:00:01"]
# block = ["example.org"]       # domain and subdomains
# offline = "21:00-07:00"      # local time, every day
"""


def load(scope, *, create=True):
    path = scope.config / 'policy.conf'
    if create and not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with path.open('x', encoding='utf8') as f:
                f.write(EXAMPLE)
        except FileExistsError:
            pass
    return parse(path.read_text(encoding='utf-8-sig'))


def dns_denial(scope, address, name, lookup):
    profiles = load(scope, create=False) if (scope.config / 'policy.conf').exists() else {}
    profile = profiles.get(profile_for(profiles, address), {})
    if pattern := blocking_domain(name, profile.get('block', ())):
        return 'rule', pattern
    if key := lookup(scope, address, name):
        return 'list', key
    return None


def pattern(value):
    prefix = '*.' if value.startswith('*.') else '*' if value.startswith('*') else ''
    # A wildcard can supply the beginning of a label, as in *-mtalk.google.com.
    name = normalize_domain(('x' if prefix == '*' else '') + value[len(prefix):])
    if '.' not in name or name.split('.')[-1].isdigit():
        raise ValueError('Expected a domain such as example.org')
    return prefix + (name[1:] if prefix == '*' else name)


def parse(text):
    profiles = tomllib.loads(text)
    owners = {}
    for name, profile in profiles.items():
        if not re.fullmatch(r'[\w-]{1,64}', name) or not isinstance(profile, dict):
            raise ValueError('Expected a [profile-name] section in policy.conf')
        if profile.keys() - {'devices', 'block', 'offline'}:
            raise ValueError(f'{name} accepts only devices, block and offline')
        devices = profile.get('devices')
        if not isinstance(devices, list) or not devices:
            raise ValueError(f'{name} needs a list of device MAC addresses')
        for i, mac in enumerate(devices):
            mac = devices[i] = normalize_mac(mac)
            if mac in owners:
                raise ValueError(f'{mac} already belongs to {owners[mac]}')
            owners[mac] = name
        domains = profile.setdefault('block', [])
        if not isinstance(domains, list):
            raise ValueError(f'{name} needs a list of domains for block')
        for i, domain in enumerate(domains):
            if not isinstance(domain, str):
                raise ValueError(f'Invalid domain in {name}')
            domains[i] = pattern(domain)
        if 'offline' in profile:
            hours = profile['offline']
            clock = r'(?:[01]\d|2[0-3]):[0-5]\d'
            if (not isinstance(hours, str) or not re.fullmatch(f'{clock}-{clock}', hours, re.ASCII)
                    or hours[:5] == hours[6:]):
                raise ValueError(f'{name} needs distinct offline times such as "21:00-07:00"')
    return profiles


def profile_for(profiles, address):
    return next((name for name, p in profiles.items() if address in p['devices']), None)


def edit(args, apply, scope):
    """Change one key in a single-device profile without rewriting unrelated TOML."""
    if len(args) != 3 or args[0] not in EDITS:
        raise ValueError(HELP)
    path = scope.config / 'policy.conf'
    action, address, value = args
    address = mac(address)
    original = path.read_bytes() if path.exists() else b''
    text = original.decode('utf-8-sig') or EXAMPLE
    profiles = parse(text)
    name = profile_for(profiles, address)
    if not name:
        name = 'device-' + address.replace(':', '')
        if name in profiles:
            raise ValueError('Profile name already used. Edit policy.conf directly.')
        text += f'\n[{name}]\ndevices = ["{address}"]\n'
        profiles = parse(text)
    profile = profiles[name]
    if len(profile['devices']) != 1:
        raise ValueError(f'{name} is shared. Edit policy.conf to change the whole profile.')
    if action == 'schedule':
        key = 'offline'
        if value == 'off':
            if key not in profile:
                raise ValueError('No offline schedule to remove.')
            del profile[key]
        else:
            profile[key] = value
    else:
        key = 'block'
        domain = pattern(value)
        blocks = profile[key]
        if action == 'block' and domain not in blocks:
            blocks.append(domain)
        elif action == 'unblock' and domain in blocks:
            blocks.remove(domain)
        else:
            raise ValueError('No change to DNS blocks.')

    # Only patch ordinary one-line assignments. Verify the complete result before saving.
    lines = text.splitlines(keepends=True)
    start = next((i+1 for i, line in enumerate(lines)
                  if line.partition('#')[0].strip() == f'[{name}]'), None)
    if start is None:
        raise ValueError('Edit this profile directly in policy.conf.')
    end = next((i for i in range(start, len(lines)) if lines[i].lstrip().startswith('[')), len(lines))
    index = next((i for i in range(start, end) if lines[i].partition('=')[0].strip() == key), None)
    line = f'{key} = {json.dumps(profile[key])}\n' if key in profile else ''
    if index is None:
        lines.insert(start, line)
    else:
        if '#' in lines[index]:
            line = line.rstrip() + '  #' + lines[index].partition('#')[2]
        lines[index] = line
    candidate = ''.join(lines)
    if parse(candidate) != profiles:
        raise ValueError('Cannot safely edit this profile. Edit policy.conf directly.')
    encode(profiles)
    path.parent.mkdir(exist_ok=True)
    if (path.read_bytes() if path.exists() else b'') != original:
        raise ValueError('Policy changed. Reopen the menu and retry.')
    scope.replace(path, candidate)
    try:
        if apply and apply():
            raise RuntimeError('Policy reload failed.')
    except (RuntimeError, OSError):
        if path.read_bytes() == candidate.encode():
            scope.replace(path, original.decode('utf-8'))
        raise
    return 'Policy applied and saved.' if apply else 'Saved for the next start.'


def describe(profiles):
    lines = []
    for name, p in profiles.items():
        lines.append(f"[{name}]  {', '.join(p['devices'])}")
        if p['block']:
            lines.append("  Block    " + ', '.join(p['block']))
        if p.get('lists'):
            lines.append("  Lists    " + ', '.join(p['lists']))
        if 'offline' in p:
            lines.append("  Offline  " + p['offline'])
    return '\n'.join(lines) or 'No profiles configured.'


def encode(profiles):
    # The guest clock uses UTC. Convert both endpoints at load time.
    offset = int(datetime.now().astimezone().utcoffset().total_seconds() / 60)
    def utc(clock):
        hour, minute = map(int, clock.split(':'))
        h, m = divmod((60 * hour + minute - offset) % 1440, 60)
        return f'{h:02}:{m:02}'
    rows = []
    for p in profiles.values():
        hours = ' '.join(map(utc, p['offline'].split('-'))) if 'offline' in p else '- -'
        links = ['+'+p['group'], *('='+digest for digest in p['indexes'])] if 'group' in p else []
        rows.append(' '.join([','.join(p['devices']), hours, *links, *p['block']]) + '\n')
    data = ''.join(rows).encode('ascii')
    if len(rows) > 64 or len(data) > 32768 or any(len(row) > 3900 for row in rows):
        raise ValueError('Policy exceeds the guest console limit (64 profiles, 3900 bytes each, 32 KiB total)')
    return data

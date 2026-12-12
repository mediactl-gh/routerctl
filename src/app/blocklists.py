"""Opt-in DNS subscriptions. Only validated hostnames ever reach dnsmasq."""
from contextlib import ExitStack, contextmanager
from datetime import datetime
from hashlib import sha256
from http.client import HTTPException
import json
import re
import time
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request

from core.dns import blocklist_domains
from core.lan import mac
from . import policy

# One representative hosts/domain list per project. Popularity comes from GitHub.
PROJECTS = {
    'StevenBlack/hosts': ('Unified ads + malware', 'stevenblack', 'master/hosts'),
    'hagezi/dns-blocklists': ('Light ads + tracking', 'hagezi-light', ''),
    'blocklistproject/Lists': ('Ads', 'blp-ads', 'main/alt-version/ads-nl.txt'),
    'anudeepND/blacklist': ('Ad servers', 'anudeep-ads', 'master/adservers.txt'),
    'bigdargon/hostsVN': ('Vietnam ads + tracking', 'hostsvn', 'master/hosts'),
    'AdAway/adaway.github.io': ('Mobile ads', 'ads', ''),
}
CATALOG = {
    'ads': 'https://adaway.org/hosts.txt',
    'tracking': 'https://v.firebog.net/hosts/Easyprivacy.txt',
    'crypto': 'https://v.firebog.net/hosts/Prigent-Crypto.txt',
    'easylist': 'https://v.firebog.net/hosts/Easylist.txt',
    'prigent-ads': 'https://v.firebog.net/hosts/Prigent-Ads.txt',
    'hagezi-light': 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists-legacy@latest/domains/light.txt',
    'adguard': 'https://v.firebog.net/hosts/AdguardDNS.txt',
}
HELP = """policy lists show [MAC] | search [TEXT] | update [ID]
  policy lists add MAC ID [https://host/path] | remove MAC ID
  Use a catalog ID or a new ID and HTTPS URL. Hosts or domains, refreshed daily."""
MAX_BYTES = 64 << 20


def check_url(url):
    parts = urlsplit(url)
    if (parts.scheme != 'https' or not parts.hostname or parts.username is not None
            or parts.fragment or not url.isascii() or any(ord(c) <= 32 for c in url)):
        raise ValueError('Use a public HTTPS list URL without credentials or a fragment.')
    return url


class SecureRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, check_url(newurl))


def fetch(url, limit=MAX_BYTES):
    request = Request(check_url(url), headers={'User-Agent': 'routerctl/1 DNS lists'})
    try:
        with build_opener(SecureRedirect).open(request, timeout=15) as response:
            if response.status != 200:
                raise ValueError(f'Unexpected list response {response.status}')
            data = response.read(limit+1)
            if len(data) > limit:
                raise ValueError(f'Download exceeds {limit >> 20} MiB')
            if response.length:
                raise ValueError('Incomplete blocklist download')
    except (HTTPException, OSError) as error:
        raise ValueError(f'Cannot download list: {error}') from error
    return data


def download(url):
    return parse(fetch(url))


def ranked_projects():
    query = '+'.join('repo:'+repo for repo in PROJECTS)
    index = json.loads(fetch('https://api.github.com/search/repositories?sort=stars&q='+query, 1 << 20))
    projects = {name.lower(): name for name in PROJECTS}
    for item in index['items']:
        repo = projects.get(item['full_name'].lower())
        if repo:
            label, key, path = PROJECTS[repo]
            url = CATALOG.get(key) or f'https://raw.githubusercontent.com/{repo}/{path}'
            yield f"{item['stargazers_count']:,} ★ {repo}", label, key, url, 0


def list_id(label):
    if len(label) <= 32:
        return label
    return label[:23]+'-'+sha256(label.encode()).hexdigest()[:8]


def firebog(title, kind):
    data = fetch('https://v.firebog.net/hosts/lists.php?type='+kind, 1 << 20)
    presets = {url:key for key,url in CATALOG.items()}
    for url in data.decode('utf-8-sig').splitlines():
        try:
            check_url(url)
        except ValueError:
            continue
        parts = urlsplit(url)
        label = parts.path.strip('/') if parts.hostname == 'raw.githubusercontent.com' else parts.hostname+parts.path
        slug = re.sub('[^a-z0-9]+', '-', label.lower()).strip('-')
        key = presets.get(url, slug[:21]+'-'+sha256(url.encode()).hexdigest()[:10])
        yield title, label, key, url, 0


def stevenblack():
    repo = 'StevenBlack/hosts'
    directory = json.loads(fetch(f'https://api.github.com/repos/{repo}/contents/alternates', 1 << 20))
    for entry in directory:
        name = entry['name']
        if entry['type'] == 'dir' and re.fullmatch('[a-z0-9-]+', name):
            url = f'https://raw.githubusercontent.com/{repo}/master/alternates/{name}/hosts'
            yield 'StevenBlack', name, list_id('sb-'+name), url, 0


def online_catalog(provider, query):
    """Refresh registry metadata per search. Keep tokens and device identity local."""
    _, lookup, *args = provider
    entries = lookup(*args)
    terms = query.casefold().split()
    results = []
    for entry in entries:
        text = ' '.join(entry[:4]).casefold()
        if all(term in text for term in terms):
            results.append(entry)
    return results


def directory_catalog(title, prefix, repo, directory, suffix):
    index = fetch(f'https://api.github.com/repos/{repo}/contents/{directory}', 1 << 20)
    entries = json.loads(index)
    if not isinstance(entries, list):
        raise ValueError('Unexpected catalog format')
    for entry in entries:
        if not isinstance(entry, dict) or entry.get('type') != 'file':
            continue
        name, size = entry.get('name'), entry.get('size')
        if (not isinstance(name, str) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]*', name)
                or not name.endswith(suffix) or name.startswith(('whitelist', 'allowlist'))
                or type(size) is not int or size <= 0):
            continue
        label = name.removesuffix(suffix).replace('.', '-')
        key = list_id(prefix+'-'+label)
        url = f'https://raw.githubusercontent.com/{repo}/main/{directory}/{name}'
        if key == 'hagezi-light':
            url = CATALOG[key]
        yield title, label, key, url, size


PROVIDERS = (
    ('GitHub stars', ranked_projects),
    ('Firebog recommended', firebog, 'Firebog recommended', 'tick'),
    ('Firebog', firebog, 'Firebog', 'all'),
    ('HaGeZi', directory_catalog, 'HaGeZi', 'hagezi', 'hagezi/dns-blocklists-legacy', 'domains', '.txt'),
    ('Block List Project', directory_catalog, 'Block List Project', 'blp', 'blocklistproject/Lists', 'alt-version', '-nl.txt'),
    ('StevenBlack', stevenblack),
)


def parse(data):
    if len(data) > MAX_BYTES:
        raise ValueError(f'List exceeds {MAX_BYTES >> 20} MiB')
    result = blocklist_domains(data.decode('utf-8-sig'))
    if not result:
        raise ValueError('No valid domains. Use a plain domains or hosts file.')
    return result


def load(scope):
    path = scope.config/'blocklists.json'
    if not path.exists():
        return {}
    sources = json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(sources, dict):
        raise ValueError('Invalid blocklists.json')
    for key, entry in sources.items():
        if not isinstance(entry, dict) or not re.fullmatch('[a-z0-9_-]{1,32}', key) or not (
                isinstance(entry.get('url'), str) and check_url(entry['url'])
                and isinstance(entry.get('hash'), str) and re.fullmatch('[0-9a-f]{64}', entry['hash'])
                and isinstance(entry.get('devices'), list) and entry['devices']
                and all(mac(m) == m for m in entry['devices'])
                and type(entry.get('updated')) is int and type(entry.get('count')) is int):
            raise ValueError('Invalid subscription in blocklists.json')
    return sources


def assigned(sources, address):
    return sorted(key for key, source in sources.items() if address in source['devices'])


def cache(scope, digest):
    return scope.out/'blocklists'/(digest+'.txt')


def lookup(scope, address, name):
    """Return the first assigned list blocking this device's DNS query."""
    sources = load(scope)
    dns = scope.backend.dns
    with ExitStack() as stack:
        indexes = {key: stack.enter_context(dns.open_index(cache(scope, sources[key]['hash'])))
                   for key in assigned(sources, address)}
        return dns.match(indexes, name.encode('ascii'))


def refresh(scope, entry):
    names = download(entry['url'])
    text = ''.join(n+'\n' for n in sorted(names))
    digest = sha256(text.encode()).hexdigest()
    path = cache(scope, digest)
    path.parent.mkdir(parents=True, exist_ok=True)
    if entry.get('hash') != digest or not path.exists() or sha256(path.read_bytes()).hexdigest() != digest:
        scope.replace(path, text)
    entry.update(hash=digest, count=len(names), updated=int(time.time()))


class Registry:
    """Link devices to immutable sorted indexes, never to expanded domain rules."""
    def __init__(self, scope, sources):
        self.dns = scope.backend.dns
        self.files = {}
        self.groups = {}
        self.maps = {}
        for key, entry in sources.items():
            digest = entry['hash']
            path = cache(scope, digest)
            if not path.is_file():
                raise ValueError(f'Missing {key} cache. Run policy lists update {key}.')
            self.files[digest] = path
        if sum(path.stat().st_size for path in self.files.values()) > 48 << 20:
            raise ValueError('Unique DNS indexes exceed the 48 MiB guest storage budget.')

    def match(self, group, name):
        """Find the assigned list responsible for a forwarding group denial."""
        if group not in self.groups:
            return None
        try:
            indexes = {}
            for key, digest in self.groups[group].items():
                if digest not in self.maps:
                    self.maps[digest] = self.dns.open_index(self.files[digest])
                indexes[key] = self.maps[digest]
            return self.dns.match(indexes, name)
        except (OSError, ValueError):
            return None


def effective(scope, *, create=True):
    return prepare(policy.load(scope, create=create), load(scope), scope)


def prepare(profiles, sources, scope):
    """Send profile references only. Cache contents are read on a guest cache miss."""
    registry = Registry(scope, sources)
    if not sources:
        return profiles, policy.encode(profiles), registry
    base = dict(profiles)
    extra = {m for e in sources.values() for m in e['devices']} - {m for p in profiles.values() for m in p['devices']}
    if extra:
        base['@dns'] = dict(devices=sorted(extra), block=[])
    effective = {}
    for name, profile in base.items():
        groups = {}
        for address in profile['devices']:
            groups.setdefault(tuple(assigned(sources, address)), []).append(address)
        for i, (keys, devices) in enumerate(groups.items()):
            label = name if not i else f'{name}@{i}'
            item = effective[label] = dict(profile, devices=devices)
            if keys:
                group = str(len(registry.groups))
                links = registry.groups[group] = {key:sources[key]['hash'] for key in keys}
                item.update(lists=list(keys), group=group, indexes=list(dict.fromkeys(links.values())))
    payload = policy.encode(effective)
    for profile in effective.values():
        profile.pop('group', None)
        profile.pop('indexes', None)
    return effective, payload, registry


@contextmanager
def locked(scope):
    import msvcrt
    scope.config.mkdir(parents=True, exist_ok=True)
    with (scope.config/'.blocklists.lock').open('a+b') as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise ValueError('Blocklists are being updated. Retry shortly.') from None
        yield


def change(args, apply, scope):
    with locked(scope):
        sources = load(scope)
        path = scope.config/'blocklists.json'
        before = path.read_bytes() if path.exists() else None
        old = {key:e['hash'] for key,e in sources.items()}
        match args:
            case ['add', address, key, *url] if len(url) <= 1:
                address = mac(address)
                if not re.fullmatch('[a-z0-9_-]{1,32}', key):
                    raise ValueError('Use a lowercase list ID of 1–32 letters, digits, - or _.')
                if key not in sources:
                    if url and key in CATALOG:
                        raise ValueError('Use a new ID for a custom URL.')
                    if not url and key not in CATALOG:
                        raise ValueError('Unknown ID. Search the catalog or specify an HTTPS URL.')
                    entry = sources[key] = dict(url=check_url(url[0] if url else CATALOG[key]), devices=[])
                    refresh(scope, entry)
                elif url:
                    raise ValueError('That ID already has a source.')
                if address in sources[key]['devices']:
                    raise ValueError('Already assigned.')
                sources[key]['devices'].append(address)
            case ['remove', address, key]:
                address = mac(address)
                if key not in assigned(sources, address):
                    raise ValueError('List is not assigned to this device.')
                sources[key]['devices'].remove(address)
                if not sources[key]['devices']:
                    del sources[key]
            case ['update', *ids] if len(ids) <= 1:
                for key in ids or sources:
                    if key not in sources:
                        raise ValueError('Unknown subscription.')
                    refresh(scope, sources[key])
            case _:
                raise ValueError(HELP)
        current = {key:e['hash'] for key,e in sources.items()}
        if args[0] == 'update' and old == current:
            # Only the check time changed. Leave DNS listeners and caches intact.
            scope.replace(path, json.dumps(sources, indent=2)+'\n')
            return 'Lists are up to date.'
        policy_file = scope.config/'policy.conf'
        prepare(policy.load(scope, create=False) if policy_file.exists() else {}, sources, scope)
        scope.replace(path, json.dumps(sources, indent=2)+'\n')
        try:
            if apply:
                apply()
        except (OSError, ValueError, RuntimeError):
            if before is None:
                path.unlink(missing_ok=True)
            else:
                scope.replace(path, before.decode('utf-8'))
            raise
        for digest in set(old.values()) - set(current.values()):
            try:
                cache(scope, digest).unlink(missing_ok=True)
            except OSError:
                pass
        return 'Applied and saved.' if apply else 'Saved for the next start.'


def execute(scope, args, apply):
    sources = load(scope)
    if args[:1] == ['search']:
        needle = ' '.join(args[1:]).casefold()
        catalog = {**CATALOG, **{k:v['url'] for k,v in sources.items()}}
        return ('\n'.join(f'{k:<14} {url}' for k,url in catalog.items() if needle in (k+' '+url).casefold())
              or 'No matches. Use policy lists add MAC ID HTTPS_URL.')
    elif not args or (args[0] == 'show' and len(args) <= 2):
        keys = assigned(sources, mac(args[1])) if len(args) == 2 else sources
        lines = []
        for key in keys:
            entry = sources[key]
            stamp = datetime.fromtimestamp(entry['updated']).isoformat(timespec='minutes')
            lines.append(f"{key}  {entry['count']:,} domains  updated {stamp}  {', '.join(entry['devices'])}\n  {entry['url']}")
        return '\n'.join(lines) or 'No DNS lists assigned.'
    elif scope.archive:
        raise ValueError('Archives have no live controller.')
    else:
        return change(args, apply, scope)


def maintain(scope, log, apply):
    while True:
        try:
            for key, entry in load(scope).items():
                if time.time()-entry['updated'] >= 86400:
                    try:
                        change(['update', key], apply, scope)
                        log(f'DNS list refreshed: {key}')
                    except (OSError, ValueError, RuntimeError) as error:
                        log(f'DNS list {key} update failed: {error}')
        except (ValueError, OSError) as error:
            log(f'DNS subscription check failed: {error}')
        time.sleep(3600)

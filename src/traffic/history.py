"""Derived MAC summaries for retained recordings."""
from hashlib import sha256
import json

from .correlation import hostname, site
from .flows import TrafficState
from . import store


def observe(summary, data):
    now = data['timestamp']
    for row in data['clients']:
        address = row['mac']
        if address != '-':
            item = summary.setdefault(address, dict(first=now, sites=set()))
            item['last'] = now
    for flow in data['sessions']:
        address = flow.get('mac')
        if address in summary and (name := hostname(flow)):
            summary[address]['sites'].add(sha256(site(name).encode()).hexdigest()[:24])


def connections(summary, record):
    """Keep frequent neighbor refreshes from displacing the DHCP exchange."""
    for event in record.get('connections', ()):
        stamp = event['timestamp']
        item = summary.setdefault(event['mac'], dict(first=stamp, sites=set()))
        item['first'] = min(item['first'], stamp)
        item['last'] = max(item.get('last', stamp), stamp)
        kind = event['protocol']
        bucket = kind if kind in ('ARP', 'DHCP', 'Wi-Fi') else 'checks'
        rows = item.setdefault(bucket, [])
        rows.append(event)
        del rows[:-(6 if bucket == 'ARP' else 16)]
    for packet in record['packets']:
        tls = packet[-1].get('tls')
        if not tls:
            continue
        item = summary.get(packet[3])
        if item is None:
            continue
        if packet[1] and 'ja4' in tls:
            item['hello'] = dict(stream=packet[2], **tls)
        elif not packet[1] and item.get('hello', {}).get('stream') == packet[2]:
            item['hello'].update(tls)


def cached(scope, run, index, *, rebuild=False):
    cache = scope.out/'aggregate'/'devices'/f'{run}.json'
    stat = index.stat()
    version = [2, stat.st_size, stat.st_mtime_ns]
    try:
        data = json.loads(cache.read_text(encoding='utf8'))
        # Older summaries predate connection capture but still have valid device totals.
        if data['version'] in (version, version[1:]):
            return data['devices']
    except (FileNotFoundError, ValueError, KeyError, TypeError):
        pass
    if not rebuild:
        return None
    replay = TrafficState('tree', scope.backend, retain=False)
    summary = {}
    for _, row in store.samples(scope.out, run):
        replay.apply(row)
        if row['kernel']:
            observe(summary, replay.data)
        connections(summary, row)
    for item in summary.values():
        item['sites'] = sorted(item['sites'])
    cache.parent.mkdir(parents=True, exist_ok=True)
    scope.replace(cache, json.dumps(dict(version=version, devices=summary)))
    return summary


def load_retained(scope, current):
    """Read closed runs once, newest first. Never replay on the UI thread."""
    retained, missing = {}, []
    for run, index in store.runs(scope.out):
        if run == current:
            continue
        try:
            retained[run] = cached(scope, run, index)
        except OSError:
            retained[run] = None
        if retained[run] is None:
            missing.append((run, index))
    return retained, missing


def device_summary(address, active, retained):
    current = active.get(address, {})
    records = [items[address] for items in retained.values() if items and address in items]
    skipped = sum(items is None for items in retained.values())
    if current:
        records.insert(0, current)
    result = dict(current=current, skipped=skipped, count=len(records))
    if records:
        latest = next((r for r in records if any(k in r for k in ('Wi-Fi','DHCP','ARP','checks','hello'))), records[0])
        result.update(first=min(r['first'] for r in records), last=max(r['last'] for r in records),
                      sites=len(set().union(*(r['sites'] for r in records))), latest=latest)
    return result

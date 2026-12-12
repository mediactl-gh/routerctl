from collections import defaultdict
from itertools import chain

from .correlation import hostname, index, link, site
from .policy_events import denial_trend

TRAFFIC={'device':'clients','destination':'groups','connection':'sessions','conversation':'conversations'}
_TREE_ENDED_LIMIT = 10


def destinations(rows):
    groups = defaultdict(list)
    for row in rows:
        key = row['client'], row['service'], row['target'], row['evidence']
        groups[key].append(row)
    result = []
    for (client, service, target, evidence), flows in groups.items():
        result.append(dict(client=client, service=service, target=target, evidence=evidence,
                           protocols=list(dict.fromkeys(row['proto'] for row in flows)),
                           observed_s=max(row['observed_s'] for row in flows), **usage(flows)))
    return sorted(result, key=rank, reverse=True)


def apply_names(data, aliases):
    for row in data.get('clients', ()):
        original = row.pop('lease_name', row.get('name', '-'))
        row['name'] = original
        if alias := aliases.get((row.get('mac') or '').lower()):
            row.update(lease_name=original, name=alias)


def project(data, view, aliases):
    if data.get('clients'):
        apply_names(data, aliases)
    if view in ('destination', 'all'):
        data['groups'] = destinations(data['sessions'])
    if view not in ('all', 'tree', 'connection', 'conversation'):
        return
    rows = data['sessions'] = sorted(map(dict, data['sessions']), key=rank, reverse=True)
    for row in rows:
        if answer := link(row):
            row['conversation'] = answer['query']
    if view in ('all', 'conversation'):
        links = data['correlations'] = index(data)
        sessions = {row['id']: row for row in rows}
        data['conversations'] = []
        for group in links['conversations']:
            flows = [sessions[i] for i in group['sessions']]
            data['conversations'].append(dict(group, **usage(flows),
                                              peers=sorted({row['remote'] for row in flows})))


def selected(data,page,ip=None,find='',moving=False):
    rows=[r for r in data.get(page,[]) if (not ip or r['client']==ip)
          and (not moving or r['up_Bps']+r['down_Bps'])
          and find.casefold() in ' '.join(map(str,r.values())).casefold()]
    return sorted(rows,key=lambda r:(r['down_Bps'],r['down']+r['up']),reverse=True)

def tree_owner(row):
    mac = row.get('mac')
    return ('mac', mac.lower()) if mac and mac != '-' else ('ip', row['client'])


def usage(rows, count='flows'):
    counters = {key: sum(row.get(key, 0) for row in rows)
                for key in ('up', 'down', 'up_Bps', 'down_Bps')}
    counters[count] = len(rows)
    counters['moving'] = sum(bool(row.get('up_Bps') or row.get('down_Bps')) for row in rows)
    return counters


def rank(counters):
    return counters['up_Bps'] + counters['down_Bps'], counters['up'] + counters['down']


def tree_rows(data, ended, *, client, find, moving, group, limit):
    """Group a traffic sample by opening lease and destination."""
    devices = {tree_owner(row): row for row in data['clients']}
    find = find.casefold()
    tracked = defaultdict(list)
    recent = defaultdict(list)

    def contains(row):
        return (find in ' '.join(map(str, row.values())).casefold()
                or ('remote' in row and find in f"{row['remote']}:{row['target']}"))

    def matches(row, key):
        return ((not client or row['client'] == client)
                and (not find or contains(row) or contains(devices.get(key, {}))))

    if not moving:
        for key, row in devices.items():
            if matches(row, key):
                tracked.setdefault(key, [])

    for row in data['sessions']:
        key = tree_owner(row)
        if matches(row, key) and (not moving or row['up_Bps'] or row['down_Bps']):
            tracked[key].append(row)

    if not moving:
        for row in reversed(ended):
            key = tree_owner(row)
            if len(recent.get(key, ())) < _TREE_ENDED_LIMIT and matches(row, key):
                recent[key].append(row)

    result = []
    for key in dict.fromkeys((*tracked, *recent)):
        buckets = {}
        active, closed = tracked[key], recent[key]
        for kind, rows in (('sessions', active), ('ended', closed)):
            for row in rows:
                endpoint = row['remote']
                if group != 'ip' and hostname(row):
                    endpoint = hostname(row)
                    if group == 'site':
                        endpoint = site(endpoint)
                remote = buckets.setdefault(endpoint, dict(remote=endpoint, sessions=[], ended=[]))
                remote[kind].append(row)
        destinations = list(buckets.values())
        for remote in destinations:
            remote['usage'] = usage(remote['sessions'], 'tracked')
        destinations.sort(key=lambda remote: (bool(remote['sessions']), rank(remote['usage'])), reverse=True)
        device = devices.get(key)
        addresses = {row['client'] for row in (*active, *closed)}
        if device and (not client or device['client'] == client):
            addresses.add(device['client'])
        result.append(dict(mac=key[1] if key[0] == 'mac' else None, addresses=sorted(addresses),
                           device=device, usage=usage(active, 'tracked'), recent_ended=len(closed),
                           destination_count=len(destinations), destinations=destinations[:limit]))
    result.sort(key=lambda device: rank(device['usage']), reverse=True)
    return result


def destination(flow):
    if flow['proto'] == 'DNS':
        return site(flow['service']), (flow['service'], 'DNS')
    host = hostname(flow)
    if host:
        return site(host), (host, flow['remote'])
    return f"{flow['proto']}/{flow['target']}", ('', flow['remote'])


def result(view, data, history, *, client=None, find='', moving=False, group='domain', limit=None):
    if view == 'all':
        return dict(data, sites=history['sites'], ended=history['ended'], policy_events=history['policy'])
    if view == 'tree':
        return tree_rows(data, history['ended'], client=client, find=find, moving=moving, group=group, limit=limit)
    if view in TRAFFIC:
        return selected(data, TRAFFIC[view], client, find, moving)[:limit]
    rows = history[view]
    if client or find:
        rows = [row for row in rows if (not client or row.get('client') == client)
                and find.casefold() in str(row).casefold()]
    return rows[-limit:] if limit else rows


def branch_totals(flows, device, depth, include_device):
    """Aggregate flow, policy and response counts for a device or destination."""
    active = [f for f in flows if 'ended' not in f and 'attempts' not in f]
    if include_device:
        totals = dict(device)
        totals['flows'] = len(active)
    else:
        totals = dict(device, **usage(active))
    totals['ended_count'] = sum('ended' in f for f in flows)
    totals['denied_count'] = sum(bool(f.get('blocked')) for f in flows)
    replies = [f for f in flows if f.get('response_rule')]
    if replies:
        totals['had_hold'] = any(f.get('had_hold') for f in replies)
        if depth == 3:
            totals['hold_id'] = next((f['hold_id'] for f in replies if f.get('hold_id')), '')
            totals['static_rules'] = sorted({n for f in replies for n in f.get('static_rules', ())})
    totals['denied_trend'] = denial_trend(flows)
    if flows and totals['denied_count'] == len(flows):
        reasons = {f['blocked'] for f in flows}
        totals['blocked'] = next(iter(reasons)) if len(reasons) == 1 else 'multiple'
    if depth > 1 and flows and totals['ended_count'] == len(flows):
        totals['state'] = 'ENDED'
    return totals


def router_totals(data, rates, mode):
    counters = data.get('router', {}).get('forwarded') or {}
    up, down = rates
    row = dict(devices=len(data['clients']) or len(data['denials']), flows=len(data['sessions']),
                ended_count=len(data['recent']), up=counters.get('up'), down=counters.get('down'),
                up_Bps=up, down_Bps=down,
                trend=[max((u+d for (u,d), _ in bucket if u is not None), default=None) for bucket in data['trends']])
    if mode != 'Allowed':
        row['denied_trend'] = denial_trend(data['denials'])
    if mode == 'Blocked':
        row['trend'] = []
    return row


def expanded_tree(data, expanded, query, positions, mode='All'):
    """Keep existing siblings in place and append new ones below them."""
    devices = {tree_owner(row): row for row in data['clients']}
    groups = defaultdict(list)
    query = query.casefold()

    def trend(flows):
        return [max((sum(sample.get(f['id'], 0) for f in flows) for _,sample in bucket), default=None)
                for bucket in data['trends']]

    def matches(row, fields):
        return any(query in str(row.get(field) or '').casefold() for field in fields)

    matched = set()
    for owner, device in devices.items():
        if not query or matches(device, ('client', 'name', 'mac', 'profile')):
            matched.add(owner)
            if mode == 'All':
                groups[owner] = []
    for flow in chain(data['sessions'], data.get('recent', ()), data.get('denials', ())):
        if mode != 'All' and (mode == 'Blocked') != bool(flow.get('blocked')):
            continue
        owner = tree_owner(flow)
        if query and owner not in matched:
            endpoint = f"{flow['remote']}:{flow['target']} {flow['proto']}/{flow['target']}"
            if (query not in endpoint.casefold()
                    and not matches(flow, ('client', 'port', 'service', 'state', 'translated', 'dns', 'blocked'))):
                continue
        groups[owner].append(flow)

    def walk(branches, path):
        def order(key):
            return positions.get((*path, key), len(positions))

        for key in sorted(branches, key=order):
            child = (*path, key)
            if len(child) == 4:
                flow = branches[key]
                yield child, dict(flow, trend=trend((flow,)))
                continue
            flows = branches[key]
            device = devices.get(key, {}) if not path else {}
            totals = branch_totals(flows, device, len(child), not path and key in matched and mode == 'All')
            totals['trend'] = trend(flows)
            yield child, totals
            if not flows or (not query and child not in expanded):
                continue
            if len(child) == 3:
                yield from walk({flow['id']: flow for flow in flows}, child)
            else:
                children = defaultdict(list)
                for flow in flows:
                    children[destination(flow)[len(path)]].append(flow)
                yield from walk(children, child)

    yield from walk(groups, ())


def filtered_totals(children):
    devices = [row for path, row in children if len(path) == 1]
    return dict(devices=len(devices), flows=sum(row['flows'] for row in devices), ended_count=0)

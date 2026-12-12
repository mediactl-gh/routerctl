"""Match DNS and flow logs to network destinations."""
from collections import defaultdict, OrderedDict
from dataclasses import replace
from datetime import datetime
from functools import cache
from itertools import chain

from core.dns import blocking_domain
from providers import dnsmasq, nftables

WINDOW = 300


class Answers:
    def __init__(self):
        self.recent = defaultdict(dict)
        self.queries = {}
        self.macs = {}

    def update(self, macs, now):
        changed = {ip for ip, mac in self.macs.items() if macs.get(ip) != mac}
        self.prune(now, changed)
        self.macs = macs

    def observe(self, line, now):
        match = dnsmasq.answer_log(line)
        if not match:
            return False
        pid, serial, client, requested, name, address = match
        query = f'{pid}:{serial}'
        if requested:
            self.queries[client, query] = requested.rstrip('.').lower(), now
            return False  # The sites view also consumes query events.
        canonical = name.rstrip('.').lower()
        original, start = self.queries.get((client, query), (canonical, now))
        name = original if 0 <= now-start <= WINDOW else canonical
        answer = dict(name=name, query=query, at=now)
        if name != canonical:
            answer['canonical'] = canonical
        self.recent[client, address][name] = answer
        return True

    def prune(self, now, changed=()):
        for key, (_, start) in list(self.queries.items()):
            if key[0] in changed or now-start > WINDOW:
                del self.queries[key]
        for key, names in list(self.recent.items()):
            if key[0] in changed:
                del self.recent[key]
                continue
            for name, answer in list(names.items()):
                if now - answer['at'] > WINDOW:
                    del names[name]
            if not names:
                del self.recent[key]

    def match(self, client, address, now):
        names = self.recent.get((client, address), {})
        return [names[n] for n in sorted(names) if 0 <= now - names[n]['at'] <= WINDOW]


def identify(row):
    """Prefer names observed on this connection. Preserve them across packet eviction."""
    facts = row.get('inspection', {})
    tls = facts.get('tls', {})
    host = facts.get('http', {}).get('host')
    if host:
        row.update(service=host.partition(':')[0].lower().rstrip('.'), evidence='HTTP Host')
    elif tls.get('sni') and not tls.get('ech_extension'):
        row.update(service=tls['sni'].lower().rstrip('.'), evidence='TLS SNI')
    elif 'evidence' not in row:
        answers = row.get('dns', ())
        if len(answers) == 1:
            row.update(service=answers[0]['name'], evidence='DNS')
        else:
            row.update(service=row['remote'], evidence='shared DNS' if answers else 'IP only')


def hostname(row):
    return row['service'] if row.get('evidence') in ('DNS', 'TLS SNI', 'HTTP Host', 'PTR') else ''


def link(row):
    answers = row.get('dns', ())
    if row.get('mac') and len(answers) == 1:
        answer = answers[0]
        if hostname(row) in (answer['name'], answer.get('canonical')):
            return answer
    return None


def index(snapshot):
    """Derive both indexes from the sessions in a single replayed snapshot."""
    devices = defaultdict(list)
    conversations = {}
    for session in snapshot.get('sessions', ()):
        mac = session.get('mac')
        if not mac:
            continue
        devices[mac].append(session['id'])
        answer = link(session)
        if not answer:
            continue
        client = session['client']
        query = answer['query']
        name = answer['name']
        key = mac, client, query, name
        if key not in conversations:
            conversations[key] = dict(mac=mac, client=client, query=query, name=name, sessions=[])
        conversations[key]['sessions'].append(session['id'])
    return dict(timestamp=snapshot['timestamp'], status=snapshot['status'],
                devices=dict(devices), conversations=list(conversations.values()))


class SiteEvents:
    def __init__(self, answers):
        self.answers = answers
        self.seen={}
        self.last=0

    def parse(self, line, stamp):
        now = stamp.timestamp()
        if now-self.last>60:
            self.answers.prune(now)
            self.seen={k:t for k,t in self.seen.items() if t>now-5}
            self.last=now
        query = dnsmasq.query_log(line)
        if query:
            family,name,src=query
            return dict(timestamp=stamp.isoformat(),client=src,event='DNS',name=name,family=family)
        event = nftables.flow_event(line)
        if not event:
            return
        kind, peer = event
        src,proto,sport,dst,dport=peer
        key=(kind,peer)
        if now-self.seen.get(key,0)<5:return
        self.seen[key]=now
        names=[a['name'] for a in self.answers.match(src,dst,now)]
        return dict(timestamp=stamp.isoformat(),client=src,event=kind,port=sport,
                    remote=dst,target=dport,proto=proto,names=names)


def observe(line, answers, parser, openings=None):
    try:
        stamp = datetime.fromisoformat(line.split()[0])
        now = stamp.timestamp()
    except (IndexError, ValueError, OverflowError, OSError):
        return
    if openings is not None and ' FLOW IN=' in line:
        if peer := nftables.endpoints(line, 'FLOW'):
            openings.setdefault(peer, now)
    if not answers.observe(line, now) and parser:
        return parser.parse(line, stamp)


class StreamNames:
    """Bind observed names to a connection, using unambiguous DNS only as a hint."""
    def __init__(self, target, rows):
        self.flows = OrderedDict()
        self.dns = OrderedDict()
        for r in rows:
            if target is None or r.get('mac') == target:
                key = r['client'], r['proto'], r['port'], r['remote'], r['target']
                self.flows[key] = r['service'], r['evidence']

    def forget(self, stream):
        self.flows.pop(stream, None)

    def lookup(self, stream, stamp):
        if stream[:5] in self.flows:
            return self.flows[stream[:5]]
        names = self.dns.get((stream[0], stream[3]), {})
        recent = [name for name, expiry in names.items() if expiry > stamp]
        if len(recent) == 1:
            return recent[0], 'DNS'
        return '', 'Ambiguous DNS' if recent else ''

    def identify(self, event):
        if event.setup:
            return event
        stream = event.stream[:5]
        if event.protocol == 'DNS':
            for ip, ttl in event.answers:
                answers = self.dns.setdefault((stream[0], ip), OrderedDict())
                answers[event.host] = event.stamp+ttl
                if len(answers) > 32:
                    answers.popitem(last=False)
                if len(self.dns) > 512:
                    self.dns.popitem(last=False)
        elif event.host and event.source == 'Wire':
            self.flows[stream] = event.host, event.via
            self.flows.move_to_end(stream)
            if len(self.flows) > 1024:
                self.flows.popitem(last=False)
        elif not event.host:
            name, via = self.lookup(stream, event.stamp)
            return replace(event, host=name, via=via)
        return event


@cache
def _suffixes():
    from publicsuffixlist import PublicSuffixList
    return PublicSuffixList()


def site(domain):
    return _suffixes().privatesuffix(domain) or domain


def investigate(target, flows, profiles, timestamp):
    """Correlate local evidence only. A shared address never implies a hostname."""
    target = target.lower().rstrip('.')
    rows = {}
    for flow in flows:
        names = {a['name'] for a in flow.get('dns', ())}
        if name := hostname(flow):
            names.add(name)
        if flow['proto'] == 'DNS':
            names.add(flow['service'])
        if target != flow['remote'] and not any(n == target or n.endswith('.'+target) for n in names):
            continue
        mac = flow.get('mac')
        blocks = next((p['block'] for p in profiles.values() if mac in p['devices']), ())
        for name in names or {''}:
            evidence = flow.get('evidence', 'denied') if name == flow['service'] else 'DNS candidate' if name else 'IP only'
            key = (flow['client'], mac, flow['remote'], name, evidence, flow['proto'], flow['target'])
            stamp = flow.get('last_activity', flow.get('last_seen', timestamp))
            if key not in rows or stamp > rows[key]['seen']:
                rows[key] = dict(seen=stamp, client=flow['client'], mac=mac, remote=flow['remote'],
                                 host=name, evidence=evidence, proto=flow['proto'], port=flow['target'],
                                 policy=blocking_domain(name, blocks), blocked=flow.get('blocked'))
    return sorted(rows.values(), key=lambda r:r['seen'], reverse=True)[:60]


def unresolved_addresses(sessions, ended):
    return [row['remote'] for row in chain(sessions, ended)
            if row['evidence'] in ('IP only', 'shared DNS')]

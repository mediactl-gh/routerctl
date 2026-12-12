"""Track flow lifetimes, per-device usage and packet statistics across samples."""
from collections import defaultdict, OrderedDict, deque
from dataclasses import dataclass, field
from itertools import count
from datetime import datetime, timedelta, timezone

from providers import guest
from . import correlation
from .policy_events import Activity

from core.conntrack import key as session_key
from core.firewall import denied_by
from core.tcp import ACK, FIN, RST, SYN
from .correlation import identify


class Devices:
    def __init__(self):
        self.bytes = defaultdict(lambda: [0, 0])

    def begin(self, macs, leases):
        self.current = {mac: dict(client=ip, **leases[ip], up_Bps=0, down_Bps=0, flows=0, moving=0)
                        for ip, mac in macs.items()}

    def add(self, flow, up, down):
        ip = flow['client']
        owner = flow['mac'] or ip
        if owner not in self.current:
            self.current[owner] = dict(client=ip, mac=flow['mac'] or '-', name='-', neighbor='-',
                                       expires=None, up_Bps=0, down_Bps=0, flows=0, moving=0)
        row = self.current[owner]
        self.bytes[owner][0] += up
        self.bytes[owner][1] += down
        row['up_Bps'] += flow['up_Bps']
        row['down_Bps'] += flow['down_Bps']
        row['flows'] += 1
        row['moving'] += bool(flow['up_Bps'] or flow['down_Bps'])

    def rows(self, held):
        for owner, row in self.current.items():
            row['up'], row['down'] = self.bytes[owner]
            row['held'] = row['client'] in held
        return list(self.current.values())


class Tracker:
    def __init__(self, answers, *, devices):
        self.answers = answers
        self.devices = Devices() if devices else None
        self.previous = {}
        self.openings = {}
        self.ids = count(1)
        self.last = None

    def update(self, info, leases, flows, macs, now):
        uptime = info['uptime']
        interval = uptime - self.last if self.last is not None else 0
        if self.last is not None and interval <= 0:
            raise ValueError('Out-of-order sample')
        if self.answers:
            self.answers.update(macs, now)
        if self.devices:
            self.devices.begin(macs, leases)
        current = {}
        for flow in flows:
            endpoint = session_key(flow)
            old = self.previous.get(endpoint)
            if old and any(flow[k] < old[k] for k in ('up', 'down')):
                old = None
            ip = flow['client']
            flow['id'] = old['id'] if old else next(self.ids)
            flow['since'] = old['since'] if old else uptime
            flow['observed_s'] = int(uptime - flow['since'])
            flow['mac'] = old['mac'] if old else macs.get(ip)
            if self.answers:
                if old:
                    flow.update(dns=old['dns'], service=old['service'], evidence=old['evidence'])
                else:
                    # A later lookup in the same sample cannot explain this opening.
                    opened = self.openings.get(endpoint, now)
                    flow['dns'] = self.answers.match(ip, flow['remote'], opened)
                    identify(flow)
            up = flow['up'] - (old['up'] if old else 0)
            down = flow['down'] - (old['down'] if old else 0)
            observed = up, down
            # Conntrack accounts before forwarding. Keep the raw counters for
            # the next delta, but don't graph rejected uploads or close retries.
            if rule := denied_by(flow, info['deny_rules']):
                flow['blocked'] = rule
                up = 0
            neighbor = leases.get(ip, {}).get('neighbor')
            if neighbor in ('FAILED', 'INCOMPLETE') or (old and old['state'] in ('TIME_WAIT', 'CLOSE')
                                                       and flow['state'] in ('TIME_WAIT', 'CLOSE')):
                up = down = 0
            flow['up_Bps'] = round(up / interval, 1) if interval else 0
            flow['down_Bps'] = round(down / interval, 1) if interval else 0
            flow['last_activity'] = now if not old or up or down else old['last_activity']
            if self.devices:
                self.devices.add(flow, *observed)
            current[endpoint] = flow
        ended = [row for k, row in self.previous.items()
                 if k not in current or current[k]['id'] != row['id']]
        self.previous = current
        self.openings.clear()
        self.last = uptime
        clients = self.devices.rows(info['held']) if self.devices else []
        return dict(timestamp=now, interval=round(interval, 2), status='running',
                    router=info, clients=clients, sessions=flows), ended


@dataclass
class Flow:
    mac: str
    start: float
    seq: int
    session: int | None = None
    facts: dict = field(default_factory=dict)
    recent: dict = field(default_factory=dict)
    trace: deque = field(default_factory=lambda: deque(maxlen=12))

    def count(self, outbound, size, flags, seq, data_size, tcp):
        direction = 'up' if outbound else 'down'
        packets = self.facts.setdefault('packets', {})
        row = packets.setdefault(direction, dict(count=0, min_bytes=size, max_bytes=size))
        row['count'] += 1
        row['min_bytes'] = min(row['min_bytes'], size)
        row['max_bytes'] = max(row['max_bytes'], size)
        if not tcp:
            return
        for bit, name in ((SYN,'syn'), (ACK,'ack'), (FIN,'fin'), (RST,'rst')):
            if flags & bit:
                row[name] = row.get(name, 0) + 1
        if data_size:
            # A repeated sequence range is evidence, not proof of packet loss.
            if outbound not in self.recent:
                self.recent[outbound] = deque(maxlen=32)
            recent = self.recent[outbound]
            span = ((seq + bool(flags & SYN)) & 0xffffffff, data_size)
            if span in recent:
                row['repeated_ranges'] = row.get('repeated_ranges', 0) + 1
            recent.append(span)


class Packets:
    trace = False

    def __init__(self):
        self.epoch = None
        self.flows = OrderedDict()

    def update(self, report, packets, sessions, ended):
        if report.get('epoch') != self.epoch:
            self.epoch = report.get('epoch')
            self.flows.clear()
        for now, outbound, endpoints, mac, flags, seq, ack, size, length, fields in packets:
            key = tuple(endpoints)
            flow = self.flows.get(key)
            proto = key[1].lower()
            tcp = proto == 'tcp'
            opening = outbound and (not tcp or (flags & SYN and not flags & ACK))
            if opening and (not flow or flow.mac != mac or flow.seq != seq):
                if key not in self.flows and len(self.flows) >= report['max_flows']:
                    self.flows.popitem(last=False)
                flow = self.flows[key] = Flow(mac, now, seq)
                self.flows.move_to_end(key)
            if not flow or flow.mac != mac or now < flow.start:
                continue
            if self.trace:
                flow.trace.append((round((now-flow.start)*1000, 1), outbound, size, length, flags))
            if proto in report['packets']:
                flow.count(outbound, size, flags, seq, length, tcp)
            if proto in report['timing']:
                elapsed = round((now-flow.start)*1000, 2)
                if not tcp and not outbound:
                    flow.facts.setdefault('udp_first_reply_ms', elapsed)
                if tcp and not outbound and flags & SYN and flags & ACK and ack == (flow.seq+1) % 2**32:
                    flow.facts.setdefault('tcp_syn_ack_ms', elapsed)
                if tcp and flags & RST:
                    flow.facts.setdefault('tcp_reset_from', 'client' if outbound else 'peer')
            for name, value in fields.items():
                if isinstance(value, dict):
                    flow.facts.setdefault(name, {}).update(value)
                else:
                    flow.facts.setdefault(name, value)

        for row in ended:
            row.pop('inspection', None)
            if not report.get('history'):
                row.pop('packet_trace', None)
        for row in sessions:
            row.pop('inspection', None)
        closed = {row['id'] for row in ended}
        for row in (ended if report.get('history') else []) + sessions:
            key = session_key(row)
            flow = self.flows.get(key)
            if not flow or flow.mac != row['mac']:
                continue
            if flow.session is None and row['id'] not in closed:
                flow.session = row['id']
            if flow.session == row['id'] and self.trace:
                row['packet_trace'] = list(flow.trace)
            if flow.session == row['id'] and flow.facts:
                row['inspection'] = flow.facts
        for row in ended:
            key = session_key(row)
            flow = self.flows.get(key)
            if flow and flow.session == row['id']:
                del self.flows[key]


def forwarding_rates(before, router):
    interval = router['uptime'] - before['uptime']
    previous, current = before.get('forwarded'), router.get('forwarded')
    if interval > 0 and previous and current and all(current[k] >= previous[k] for k in ('up','down')):
        return [(current[k]-previous[k])/interval for k in ('up','down')]


HISTORY_VIEWS = {'all': ('sites', 'ended', 'policy'), 'tree': ('ended',),
                 'ended': ('ended',), 'sites': ('sites',), 'policy': ('policy',)}


def owners(leases, now):
    return {ip: lease['mac'] for ip, lease in leases.items()
            if not lease['expires'] or lease['expires'] > now}


class TrafficState:
    """Apply one sample at a time, independent of where samples come from."""
    def __init__(self, view, backend, *, retain=True, trace=False):
        self.backend = backend
        self.sample = 0
        devices = view in ('device', 'policy', 'tree', 'all')
        self.history_views = HISTORY_VIEWS.get(view, ()) if retain else ()
        self.answers = correlation.Answers() if view not in ('device', 'policy') else None
        self.site_parser = correlation.SiteEvents(self.answers) if 'sites' in self.history_views else None
        self.tracker = Tracker(self.answers, devices=devices) if view != 'sites' else None
        self.packets = Packets() if self.tracker and self.answers else None
        if self.packets:
            self.packets.trace = trace
        self.activity = Activity() if devices else None
        self.data = dict(clients=[], groups=[], sessions=[], conversations=[])
        self.history = dict(sites=[], ended=[], policy=[])
        self.view = view

    def apply(self, record):
        stamp = record['timestamp']
        for line in record['activity']:
            if self.activity and ' @policy-dns ' in line:
                self.activity.observe(line)
            if self.answers:
                row = correlation.observe(line, self.answers, self.site_parser, self.tracker.openings if self.tracker else None)
                if row:
                    self.history['sites'].append(row)
        ended = []
        if record['kernel']:
            if self.tracker:
                info, leases, flows = guest.decode_snapshot(record['kernel'], self.backend)
                self.data, ended = self.tracker.update(info, leases, flows, owners(leases, stamp), stamp)
            else:
                leases = guest.sample_leases(record['kernel'], self.backend)
                self.answers.update(owners(leases, stamp), stamp)
        for key in ('run','sample','timestamp','status','mode','inspection'):
            self.data[key] = record[key]
        if self.packets:
            self.packets.update(record['inspection'], record['packets'], self.data['sessions'], ended)
            names = record.get('ptr', {})
            for row in self.data['sessions'] + ended:
                if row.get('inspection'):
                    correlation.identify(row)
                if row['evidence'] in ('IP only', 'shared DNS', 'PTR') and row['remote'] in names:
                    row.update(service=names[row['remote']], evidence='PTR')

        def emit(message):
            if 'policy' in self.history_views:
                self.history['policy'].append(dict(timestamp=stamp, message=message))

        if self.activity:
            zone = timezone(timedelta(seconds=record['offset']))
            self.activity.update(self.data, record['profiles'], emit, zone)
        if 'ended' in self.history_views:
            for row in ended:
                row['ended'] = datetime.fromtimestamp(stamp, timezone.utc).isoformat()
                self.history['ended'].append(row)
        self.sample = record['sample']
        return ended

    def ptr_candidates(self, record):
        ended = self.apply(record)
        return correlation.unresolved_addresses(self.data['sessions'], ended)

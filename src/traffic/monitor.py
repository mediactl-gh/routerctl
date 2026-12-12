"""Full-run traffic attribution with a bounded bandwidth graph."""
from collections import deque
from itertools import chain

from . import config, history, reports
from .policy_events import PolicyEvents
from .correlation import investigate
from .replay import Replay, monitor_source, monitor_settings, recorded_ssid
from .flows import forwarding_rates

TREND = 12


class Monitor:
    def __init__(self, run, scope):
        self.scope = scope
        self.run = run
        self.replay = Replay(run, 'tree', scope, retain=False, trace=True)
        self.settings = config.validate_traffic({})
        self.history_points = deque(maxlen=config.LIMITS['window'][2]+1)
        self.inventory = {}
        self.retained = None
        self.recent = deque(maxlen=4096)
        self.profiles = {}
        self.sample_seconds = 2
        self.policy_events = PolicyEvents(config.LIMITS['window'][2])
        self.stamp = None
        self.wifi_sample = None
        self.ssid = None
        try:
            self.provider, self.adapter = scope.binding
        except (ValueError, OSError):
            self.provider, self.adapter = 'unavailable', ''
        self.state, self.error = 'OFFLINE', ''

    @property
    def data(self):
        return self.replay.data

    @property
    def sample(self):
        return self.replay.sample

    def observe(self, before, ended):
        router = self.data.get('router', {})
        self.stamp = self.data['timestamp']
        history.observe(self.inventory, self.data)
        rates = forwarding_rates(before, router) if before and router else None
        self.rate = rates or (None, None)
        # Session IDs survive hostname changes and collapsed branches.
        sample = {f['id']: f['down_Bps'] + f['up_Bps'] for f in self.data['sessions']
                  if f['down_Bps'] or f['up_Bps']}
        self.history_points.append((self.stamp, self.rate, sample))
        # Use sample time so pausing and replaying preserve the same view.
        while self.recent and self.stamp - self.recent[0]['ended'] >= config.LIMITS['window'][2]:
            self.recent.popleft()
        for row in ended:
            self.recent.append(dict(row, ended=self.stamp, state='ENDED', up_Bps=0, down_Bps=0))

    def visible(self):
        """Time-filter the tree without changing the recording or the live session table."""
        now = self.stamp or 0
        since = now-self.settings['window']
        current = [r for r in self.data['sessions'] if r.get('last_activity', now) > since]
        recent = [r for r in self.recent if r['ended'] > since]
        for reply in self.policy_events.responses.values():
            if reply.get('hold_id'):
                current.append(reply)
            elif reply['ended'] > since:
                recent.append(reply)
        denials = self.policy_events.visible_denials(now, self.settings['window'], TREND)
        clients = visible_devices(self.data['clients'], self.inventory, since, self.setup_cutoff())
        return dict(self.data, clients=clients, sessions=current, recent=recent, denials=denials, trends=self.buckets(TREND))

    def setup_cutoff(self):
        span = self.data.get('inspection', {}).get('buffer_seconds') or self.settings['window']
        return (self.stamp or 0) - span

    def setup_events(self, mac):
        cutoff = self.setup_cutoff()
        if mac is not None:
            return setup_events(self.inventory, mac, cutoff)
        return [event for device in self.inventory for event in setup_events(self.inventory, device, cutoff)]

    def buckets(self, width):
        span = self.settings['window']
        bins = [[] for _ in range(width)]
        for stamp, rates, flows in reversed(self.history_points):
            age = self.stamp-stamp
            if age >= span:
                break
            bins[width-1-int(max(0, age)*width/span)].append((rates, flows))
        return bins

    def on_sample(self, record, before, ended):
        self.profiles = record['profiles']
        self.policy_events.update(record, self.data['clients'], self.scope.backend.LAN_IF)
        if record['kernel']:
            self.wifi_sample = {'run': self.run, 'sample': record['sample']}
            self.observe(before, ended)
        history.connections(self.inventory, record)

    def recent_drops(self):
        since = (self.stamp or 0) - self.settings['window']
        return (drop for drop in self.policy_events.drops if drop[1] >= since)

    def advance(self, target=None):
        before = self.data
        changed = self.replay.advance(target, on_sample=self.on_sample)
        if changed:
            reports.project(self.data, 'tree', self.scope.report_aliases())
        if changed and self.run is None:
            active = {row['id'] for row in self.data['sessions']}
            self.observe(before.get('router'), (row for row in before['sessions'] if row['id'] not in active))
        return changed

    def refresh(self):
        """Advance one batch, replacing this monitor if the run or adapter changed."""
        scope = self.scope
        run, meta = monitor_source(scope)
        changed = run != self.run or scope.binding != (self.provider, self.adapter)
        feed = Monitor(run, scope) if changed else self
        feed.settings, feed.state = monitor_settings(scope, meta)
        feed.sample_seconds = meta.get('sample_seconds', 2)
        feed.error = ''
        missing, progress = (), None
        if run or meta.get('recording'):
            if feed.retained is None:
                feed.retained, missing = history.load_retained(scope, run)
            progress = feed.follow(meta.get('sample'))
        elif feed.stamp:
            feed = Monitor(None, scope)
        return feed, missing, progress

    def follow(self, target):
        # Yield between batches so long recordings don't block keyboard input.
        if self.run is None:
            self.advance()
        elif self.sample < target:
            self.advance(min(target, self.sample + 128))
            if self.sample < target:
                return self.sample, target
        if self.wifi_sample:
            self.ssid = recorded_ssid(self.scope, self.wifi_sample, self.ssid)

    def investigate(self, target):
        flows = chain(self.data['sessions'], reversed(self.recent), reversed(self.policy_events.denials.values()))
        return investigate(target, flows, self.profiles, self.stamp)

    def bandwidth(self, direction, width):
        """Average rates over the part of each sampling interval inside each time bucket."""
        totals, durations = [0.0]*width, [0.0]*width
        scale = width/self.settings['window']
        end = width
        rate = None
        for stamp, rates, _ in reversed(self.history_points):
            start = max(0, width-(self.stamp-stamp)*scale)
            if rate is not None:
                for x in range(int(start), min(width, int(end)+1)):
                    overlap = min(end, x+1)-max(start, x)
                    totals[x] += rate*overlap
                    durations[x] += overlap
            if not start:
                break
            end, rate = start, rates[direction]
        return [total/d if d else None for total, d in zip(totals, durations)]


def setup_events(inventory, mac, cutoff, protocols=('Wi-Fi', 'DHCP', 'ARP')):
    item = inventory.get(mac, {})
    events = (event for protocol in protocols for event in item.get(protocol, ()))
    return sorted((e for e in events if e['timestamp'] >= cutoff), key=lambda e: e['timestamp'])


def visible_devices(rows, inventory, since, cutoff):
    # Keep a single selectable MAC row as the lease and traffic arrive.
    clients = [dict(row) for row in rows]
    known = {r.get('mac'): r for r in clients}
    for mac in dict.fromkeys(chain(known, inventory)):
        links = inventory.get(mac, {}).get('Wi-Fi', ())
        last_link = links[-1] if links else None
        recent_link = last_link and last_link['timestamp'] > since
        events = setup_events(inventory, mac, cutoff, ('DHCP', 'ARP'))
        row = known.get(mac)
        if row is None:
            if not events and not recent_link:
                continue
            row = dict(mac=mac, up=None, down=None, up_Bps=None, down_Bps=None)
            clients.append(row)
        if last_link and not last_link['up']:
            row['state'] = 'Disconnected'
            continue
        if any(not e['up'] and e['timestamp'] > since for e in links):
            row['state'] = 'Reconnected'
            continue
        state = 'Lease assigned' if row.get('expires') is not None else ''
        if recent_link:
            state = 'Associated'
        for event in events:
            if last_link and event['timestamp'] < last_link['timestamp']:
                continue
            if event['protocol'] == 'DHCP':
                kind = event.get('kind') or event['message'].partition(' ')[0]
                state = {'Offer': 'Offered '+event.get('offered', 'IP'),
                         'Request': 'Requesting '+(event.get('requested') or event.get('client', 'IP')),
                         'ACK': 'Lease assigned'}.get(kind, 'DHCP '+kind)
            elif event['up'] and event.get('sender') == row.get('client') and row.get('client'):
                state = 'Connected'
            elif not state:
                state = 'ARP'
        if state in ('', 'Lease assigned') and (row.get('flows') or row.get('neighbor') == 'REACHABLE'):
            state = 'Connected'
        if state:
            row['state'] = state
    return clients

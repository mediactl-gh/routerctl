from collections import Counter, defaultdict, deque
from datetime import datetime
from core.dns import blocking_domain
from core.firewall import offline
from providers import dnsmasq, nftables, guest


class Activity:
    """Replay policy observations in sample order."""
    def __init__(self, saved=None):
        saved = saved if isinstance(saved, dict) else {}
        self.day = saved.get('day')
        counts = saved.get('denied', {})
        self.counts = Counter({k:v for k,v in counts.items() if type(v) is int and v > 0}
                              if isinstance(counts, dict) else {})
        self.previous = {}
        self.pending = defaultdict(Counter)
        self.repeats = {}

    def observe(self, line):
        if denied := dnsmasq.denial(line):
            ip, _, domain, source = denied
            self.pending[ip][domain, bool(source)] += 1

    def flush(self, timestamp, emit):
        for key, (deadline, count) in list(self.repeats.items()):
            if deadline <= timestamp:
                if count:
                    _, ip, name, domain = key
                    emit(f'POLICY {ip} DENY {name} {domain} x{count} repeats')
                del self.repeats[key]

    def update(self, data, profiles, emit, zone=None):
        stamp = data['timestamp']
        now = datetime.fromtimestamp(stamp, zone)
        day = now.date().isoformat()
        self.flush(stamp if day == self.day else float('inf'), emit)
        if day != self.day:
            self.day = day
            self.counts.clear()
        clock = now.strftime('%H:%M')
        by_mac = {mac:(name,p) for name,p in profiles.items() for mac in p['devices']}
        current = {}
        for row in data.get('clients', ()):
            ip, mac = row['client'], row['mac'].lower()
            known = mac != '-' and row['expires'] is not None and (
                row['expires'] == 0 or row['expires'] > stamp)
            name, profile = by_mac.get(mac, (None, {})) if known else (None, {})
            domains = profile.get('block', [])
            hours = profile.get('offline')
            paused = offline(hours, clock)
            lists = profile.get('lists', [])
            access = 'restricted' if domains or lists else 'unrestricted'
            if paused:
                access = 'offline'
            if not known:
                access = 'unknown'
            row.update(profile=name, access=access, blocked_domains=len(domains), lists=lists, offline=hours,
                       denied_today=self.counts[mac] if known else None)
            if not known:
                continue
            old = self.previous.get(mac)
            if paused != bool(old and old[0]):
                emit(f"POLICY {ip} {'OFFLINE' if paused else 'ONLINE'} {name or old[1]}")
            current[mac] = paused, name
            if not domains and not lists:
                continue
            for (domain, listed), count in self.pending.get(ip, {}).items():
                if not (listed and lists) and not blocking_domain(domain, domains):
                    continue
                self.counts[mac] += count
                key = mac, ip, name, domain
                if key in self.repeats:
                    deadline, previous = self.repeats[key]
                    self.repeats[key] = deadline, previous + count
                else:
                    emit(f'POLICY {ip} DENY {name} {domain} x{count}')
                    self.repeats[key] = stamp + 60, 0
            row['denied_today'] = self.counts[mac]
        self.previous = current
        self.pending.clear()
        if data['status'] == 'stopped':
            self.flush(float('inf'), emit)
        data['policy'] = dict(day=day, denied=dict(self.counts))


class PolicyEvents:
    """Track recent denials and response rules separately from forwarded bytes."""
    def __init__(self, max_window):
        self.max_window = max_window
        self.denials = {}
        self.responses = {}
        self.drops = deque(maxlen=512)
        self.drop_number = 0

    def visible_denials(self, now, span, width):
        since = now - span
        denials = []
        for row in self.denials.values():
            if row['last_seen'] <= since:
                continue
            counts = [0]*width
            for stamp, count in reversed(row['events']):
                age = max(0, now-stamp)
                if age >= span:
                    break
                counts[width-1-int(age*width/span)] += count
            denials.append(dict(row, denied_trend=counts))
        return denials

    def update(self, record, clients, lan_if):
        """Keep recent log evidence separate from byte-accounted connections."""
        now = record['timestamp']
        leases = {r['client']: r['mac'] for r in clients if r.get('expires') is not None}
        for line in record['activity']:
            managed = False
            if response := guest.response_event(line):
                state, name, client, sport, remote, proto, port, host, ident = response
                if state == 'RELEASE':
                    if ident in self.responses:
                        self.responses[ident].update(hold_id='', state='ENDED', ended=now)
                    continue
                key = ident if state == 'HOLD' else (name, client, sport, remote, port)
                row = dict(id=('response', key), mac=leases.get(client), client=client, port=int(sport),
                           remote=remote, target=int(port), proto=proto, response_rule=name,
                           service=host if host != '-' else f'{proto}/{port}', state=state,
                           evidence='HTTP Host' if host != '-' else 'IP', up=0, down=0, up_Bps=0, down_Bps=0)
                if state == 'HOLD':
                    row.update(hold_id=ident, had_hold=True)
                else:
                    row.update(ended=now, static_rules=(name,))
                self.responses[key] = row
                continue
            if ' @policy-dns ' in line and (denied := dnsmasq.denial(line)):
                client, sport, domain, source = denied
                mac = leases.get(client)
                profile = next((p for p in record['profiles'].values() if mac in p['devices']), {})
                reason = blocking_domain(domain, profile.get('block', ()))
                if source:
                    reason = 'List: '+source
                if not reason:
                    continue
                proto, port, remote, target, service = 'DNS', int(sport), 'DNS', 53, domain
            # Base input/forward drops stay in activity.log. Only named
            # firewall rules can be managed from the device tree.
            elif ' DENY rule ' in line and (denied := nftables.denied_flow(line, lan_if)):
                reason, endpoint, mac = denied
                client, proto, port, remote, target = endpoint
                mac = mac or leases.get(client)
                managed = True
                service = f'{proto}/{target}'
            else:
                continue
            # Keep individual log identities before aggregating the traffic tree.
            try:
                stamp = datetime.fromisoformat(line.partition(' ')[0]).timestamp()
            except (ValueError, OSError, OverflowError):
                stamp = now
            self.drop_number += 1
            self.drops.append((self.drop_number, stamp, mac, (client, proto, port, remote, target),
                               domain if proto == 'DNS' else '', reason))
            key = ('denied', mac, client, service, remote, reason, managed)
            old = self.denials.pop(key, {})
            events = old.get('events')
            if events is None:
                events = deque(maxlen=self.max_window+1)
            if events and events[-1][0] == now:
                events[-1][1] += 1
            else:
                events.append([now, 1])
            self.denials[key] = dict(id=key, mac=mac, client=client, proto=proto, port=port,
                                     events=events,
                                     remote=remote, target=target, service=service, blocked=reason, managed=managed,
                                     state='BLOCKED', attempts=old.get('attempts', 0)+1, last_seen=now,
                                     up=0, down=0, up_Bps=0, down_Bps=0)
        self.responses = {k:r for k,r in self.responses.items()
                          if now-r.get('ended', now) < self.max_window}
        while self.denials:
            first = next(iter(self.denials))
            if len(self.denials) <= 512 and now-self.denials[first]['last_seen'] < self.max_window:
                break
            del self.denials[first]


def denial_trend(flows):
    return [sum(slot) for slot in zip(*(f['denied_trend'] for f in flows if 'denied_trend' in f))]

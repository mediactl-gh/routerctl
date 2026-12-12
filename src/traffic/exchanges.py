"""Correlate a bounded inspector snapshot without changing the captured events."""
from collections import defaultdict, deque
from dataclasses import dataclass



@dataclass
class Exchange:
    events: list
    outcome: str = ''
    response: object | None = None
    elapsed_ms: float | None = None

    @property
    def first(self):
        return self.events[0]

    @property
    def blocked(self):
        return self.events[-1].source == 'Blocked'

    def reply(self, event, outcome):
        self.events.append(event)
        self.response = event
        self.outcome = outcome
        self.elapsed_ms = round((event.stamp-self.first.stamp)*1000, 1)

    def report(self):
        r = self.first
        report = dict(timestamp=r.stamp, protocol=r.protocol, host=r.host, endpoints=r.stream[:5],
                      outcome=self.outcome, blocked=self.blocked, elapsed_ms=self.elapsed_ms,
                      events=len(self.events))
        for event in self.events:
            if event.setup:
                report['setup'] = event.setup
            if event.tls:
                report['client_hello' if event.up else 'server_hello'] = event.tls
        return report


def correlate(events):
    """Return exchanges in opening order. A missing partner stays a standalone event."""
    groups, policies = [], []
    dhcp, dns, tcp, tls, quic, streams = {}, {}, {}, {}, {}, {}
    generation = defaultdict(int)
    requests = defaultdict(deque)
    for r in events:
        key = r.stream[:5]
        group = Exchange([r])
        if r.source == 'Blocked':
            policies.append(group)
        elif r.protocol == 'DHCP':
            # The endpoints change from broadcast to unicast during one lease exchange.
            ident = r.setup['mac'], r.setup['transaction']
            previous = dhcp.get(ident)
            if previous and 0 <= r.stamp-previous.first.stamp <= 120:
                previous.reply(r, 'lease')
                continue
            dhcp[ident] = group
        elif r.protocol == 'DNS' and r.transaction:
            ident = key, r.transaction
            if r.up and r.rcode is None:
                dns[ident] = group
            elif not r.up and r.rcode is not None:
                query = dns.pop(ident, None)
                if query and 0 <= r.stamp-query.first.stamp <= 15:
                    query.reply(r, 'dns')
                    continue
        elif r.protocol == 'TCP':
            if r.kind == 'syn' and r.transaction:
                generation[key] += 1
                tcp[key] = group
                tls.pop(key, None)
                for source in ('Wire', 'Keys'):
                    requests.pop((source, key), None)
            elif key in tcp and r.transaction:
                opening = tcp[key]
                if r.kind in ('syn_ack','reset') and not r.up:
                    expected = (opening.first.transaction[0]+1) % 2**32
                    if r.transaction[1] == expected and len(opening.events) == 1:
                        opening.reply(r, r.kind)
                        if r.kind == 'reset':
                            tcp.pop(key)
                        continue
                elif r.kind == 'ack' and r.up and len(opening.events) == 2:
                    seq, ack = opening.events[1].transaction
                    if r.transaction == (ack, (seq+1) % 2**32):
                        opening.reply(r, 'connected')
                        tcp.pop(key)
                        continue
        elif r.protocol == 'TLS':
            if r.kind == 'client_hello' and r.up:
                tls[key] = group
            elif r.kind == 'server_hello' and not r.up:
                hello = tls.pop(key, None)
                if hello and 0 <= r.stamp-hello.first.stamp <= 30:
                    hello.reply(r, 'hello')
                    continue
            elif r.encrypted and groups:
                last = groups[-1]
                if (last.first.protocol == 'TLS' and last.first.encrypted and last.first.stream == r.stream
                        and last.first.up == r.up and last.first.host == r.host):
                    last.events.append(r)
                    last.outcome = 'encrypted'
                    continue
        elif r.protocol == 'QUIC' and r.transaction:
            ident = key, r.transaction
            if r.up:
                quic[ident] = group
            else:
                initial = quic.pop(ident, None)
                if initial and 0 <= r.stamp-initial.first.stamp <= 15:
                    initial.reply(r, 'quic')
                    continue
        elif r.protocol.startswith('HTTP'):
            # Proxy flow IDs and HTTP/2 stream IDs disambiguate concurrent requests.
            ident = r.source, r.stream
            if len(r.stream) > 5:
                if r.stream[5] and r.stream[5] != '0':
                    stream_id = ident, generation[key]
                    exchange = streams.get(stream_id)
                    if r.up and (r.source == 'Proxy' or r.kind != 'data'):
                        streams[stream_id] = group
                    elif exchange:
                        if not r.up and exchange.elapsed_ms is None:
                            exchange.reply(r, 'multiplexed')
                        else:
                            exchange.events.append(r)
                        continue
            elif r.up:
                requests[ident].append(group)
            elif requests[ident] and r.status:
                status = r.status
                request = requests[ident][0]
                if status.startswith('1') and not status.startswith('101'):
                    request.events.append(r)
                else:
                    requests[ident].popleft()
                    request.reply(r, 'http')
                continue
        groups.append(group)

    if policies:
        attach_denials(groups, policies)
    return groups


def attach_denials(groups, policies):
    # Log timestamps are truncated to seconds. Require a unique match in both
    # directions, even if several requests reused the same source port.
    candidates = defaultdict(list)
    for g in groups:
        r = g.first
        if not r.up or r.source != 'Wire':
            continue
        if r.protocol == 'DNS' and len(g.events) == 2 and g.events[1].rcode == 3:
            candidates[r.stream[0], r.stream[2], r.host].append(g)
        elif len(g.events) == 1:
            candidates[r.stream[:5]].append(g)
    pairs = defaultdict(list)
    for policy in policies:
        r = policy.first
        ident = (r.stream[0], r.stream[2], r.host) if r.protocol == 'DNS' else r.stream[:5]
        matches = [g for g in candidates[ident] if -.25 <= g.first.stamp-r.stamp < 1.05]
        if len(matches) == 1:
            pairs[id(matches[0])].append((matches[0], policy))
    merged = set()
    for options in pairs.values():
        if len(options) == 1:
            g, policy = options[0]
            g.events.append(policy.first)
            merged.add(id(policy))
    groups[:] = [g for g in groups if id(g) not in merged]

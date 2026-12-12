"""Transient per-inspector observations. Never append payloads to traffic recordings."""
import base64
from collections import OrderedDict
from dataclasses import dataclass, field, replace

from core import lan, quic, tls
from core.dns import answer_summary, qtype_name, question_details, rcode_name
from core.http import HTTP, http_headers, http_message, redact, request_host, response_status
from core.packet import address_exchange
from core.tcp import SYN, FIN, RST, Streams, append_segment
from core.tls import PREFIX_LIMIT, read_hello
from providers import wireshark
from .capture import selected_protocol

LIMIT = 32768
TLS_LABELS = dict(change_cipher='TLS Change cipher spec', alert='TLS Alert',
                  handshake='TLS Handshake', application_data='TLS Encrypted',
                  client_hello='TLS ClientHello', server_hello='TLS ServerHello')


@dataclass(frozen=True)
class Event:
    stamp: float
    stream: tuple
    up: bool
    title: str
    body: bytes
    source: str = 'Wire'
    host: str = ''
    via: str = ''
    details: str = ''
    answers: tuple = ()
    transaction: tuple = ()
    rcode: int | None = None
    tls_id: str = ''
    tls: dict = field(default_factory=dict, hash=False)
    setup: dict = field(default_factory=dict, hash=False)

    protocol: str = ''
    encrypted: bool = False
    kind: str = ''
    status: str = ''

    def __post_init__(self):
        if not self.protocol:
            object.__setattr__(self, 'protocol', self.setup.get('protocol') or self.stream[1])


def message(stamp, stream, up, data, source='Wire'):
    title = data.partition(b'\r\n')[0][:160].decode('utf8', 'replace')
    host = request_host(data) if up else ''
    if source == 'Proxy':
        host = stream[3].lower().rstrip('.')
    return Event(stamp, stream, up, title, redact(data[:LIMIT]), source,
                 host, 'HTTP Host' if host else '',
                 protocol='HTTP/2' if data.startswith(b'HTTP/2') else 'HTTP',
                 status=response_status(data) if not up else '')


def dns(stamp, key, up, data):
    from scapy.layers.dns import DNS, dnstypes
    packet = DNS(data)
    question = packet.qd[0]
    name = question.qname.decode('ascii', 'replace').lower().rstrip('.')
    query = f'{qtype_name(question.qtype, dnstypes.get(question.qtype))} {name}'
    lines = []
    records = ((r.type, r.rrname.decode(), r.rdata.decode() if r.type == 5 else r.rdata, r.ttl)
               for r in packet.an[:32] if r.type in (1, 5, 28))
    records, answers = answer_summary(name, records, not up and packet.qr, ttl_limit=300)
    for kind, value, ttl in records:
        lines.append(f'{qtype_name(kind, dnstypes.get(kind))}  {value}   TTL {ttl}s')
    status = rcode_name(packet.rcode) if packet.rcode else 'No answer'
    summary = ', '.join(ip for ip, _ in answers) or next(iter(lines), status)
    return Event(stamp, key, up, 'DNS '+(summary if packet.qr else query), data, host=name,
                 protocol='DNS', via='DNS question', details='\n'.join([query, *lines] if lines or up else [query, summary]),
                 answers=tuple(answers), rcode=int(packet.rcode) if packet.qr else None,
                 transaction=(packet.id, name, question.qtype, question.qclass) if packet.qdcount == 1 else ())


class Decoder:
    """Follow contiguous TCP bytes; expose gaps instead of stitching unrelated data."""
    def __init__(self):
        self.streams = Streams(limit=256)

    def feed(self, stamp, key, up, flags, seq, data, ack=0, mac=''):
        if key[1] == 'ARP' or (key[1] == 'UDP' and key[4] == 67):
            if info := setup(key, up, data, mac):
                yield Event(stamp, key, up, info['message'], data, setup=dict(info, mac=mac))
                return
        if key[1] == 'UDP':
            protocol, title = 'UDP', 'UDP datagram'
            if key[4] == 53:
                try:
                    yield dns(stamp, key, up, data)
                    return
                except Exception:
                    protocol = 'DNS'
                    title = 'DNS · raw'
            elif key[4] == 443:
                version = quic.quic_initial(data) if up else None
                transaction = quic.transaction(data, up, version)
                if version or transaction:
                    title = 'QUIC Initial '+version if up else 'QUIC Long header'
                    yield Event(stamp, key, up, title, data, protocol='QUIC', encrypted=True,
                                transaction=transaction)
                    return
                title = 'UDP/443 \u00b7 unknown content'
            yield Event(stamp, key, up, title, data, protocol=protocol)
            return
        segment = self.streams.feed(key, up, flags, seq, data)
        if segment is None:
            return
        buf, gap, seq = segment
        if gap:
            missing, previous = gap
            yield Event(stamp, key, up, f'Gap \u00b7 {missing} bytes missing', previous)
        while buf:
            if HTTP.match(buf):
                if result := http_message(buf, limit=LIMIT):
                    content, size = result
                    yield message(stamp, key, up, content)
                    del buf[:size]
                    continue
            elif tls.is_record(buf):
                record = tls.decode_record(buf, limit=PREFIX_LIMIT, final=bool(flags & (FIN | RST)))
                if record:
                    kind, facts, size = record
                    host = '' if facts.get('ech_extension') else facts.get('sni', '')
                    raw = bytes(buf[:size])
                    del buf[:size]
                    yield Event(stamp, key, up, TLS_LABELS[kind], raw, host=host, protocol='TLS',
                                kind=kind, encrypted=kind == 'application_data',
                                via='TLS SNI' if host else '', tls=facts)
                    continue
            elif not (len(buf) < 8 and buf[:1].isalpha()):
                yield Event(stamp, key, up, 'TCP payload', bytes(buf[:LIMIT]))
                buf.clear()
                break
            if len(buf) < LIMIT and not flags & (FIN | RST):
                break
            yield Event(stamp, key, up, 'Partial payload', bytes(buf[:LIMIT]),
                        protocol='HTTP' if HTTP.match(buf) else 'TCP')
            buf.clear()
        if flags & RST:
            yield Event(stamp, key, up, 'TCP reset', b'', kind='reset', transaction=(seq, ack))


def lookup_keylog(path, mac, selected, header, frames, lan, lan_address):
    """Read only decoded HTTP attributed to this captured frame by the dissector."""
    found, warnings = [], []

    def accept(row):
        if (row.stream[:5] == selected.stream[:5] and row.up == selected.up
                and abs(row.stamp-selected.stamp) < .000002):
            found.append(row)

    decoder = start_keylog(path, mac, accept, warnings.append, lan, lan_address)
    decoder.decode_frames(header, frames)
    return found or (warnings[0] if warnings else 'No HTTP decoded here. Check keys and handshake coverage.')


def start_keylog(path, mac, emit, warning, lan, lan_address):
    def accept(fields):
        stamp, key, up, http, sid, method, path, status, body = wireshark.stream_fields(fields, mac, lan, lan_address)
        if http:
            emit(message(float(stamp), key, up, bytes.fromhex(http), 'Keys'))
        elif method or status or body:
            title = f'HTTP/2 #{sid}  '+(' '.join((method, path)).strip() or status or 'DATA')
            emit(Event(float(stamp), key+(sid,), up, title[:240],
                       bytes.fromhex(body[:2*LIMIT]), 'Keys', protocol='HTTP/2',
                       kind='headers' if method or status else 'data'))

    return wireshark.start(path, accept, warning)


def proxy_event(client, row):
    """Decode one authenticated addon message."""
    stamp, sport, host, port, sid, up, raw, *extra = row
    tls_id, failure = extra or ('', '')
    stream = client, 'TCP', sport, host, port, sid
    if failure:
        return Event(stamp, stream, up, failure, b'', 'TLS failure',
                     host, 'Proxy', details=failure, tls_id=tls_id, protocol='TLS')
    return replace(message(stamp, stream, up, base64.b64decode(raw), 'Proxy'), tls_id=tls_id)


def setup(stream, up, data, mac):
    """Decode only the address exchange. Omit opaque and vendor-specific options."""
    exchange = address_exchange(stream, up, data, mac)
    if not exchange:
        return
    protocol, fields = exchange
    if protocol == 'ARP':
        if fields.pop('request'):
            text = "Who has {target}? Tell {sender}".format(**fields)
        else:
            text = "{sender} is at {sender_mac}".format(**fields)
        return dict(protocol='ARP', message=text, **fields)
    kind = fields['kind']
    for name in ('gateway', 'dns'):
        if name in fields:
            fields[name] = ', '.join(fields[name])
    address = fields.get('offered') or fields.get('requested') or fields.get('client')
    text = ' '.join(filter(None, (kind, address, fields.get('hostname'))))
    if 'lease_seconds' in fields:
        text += f" · lease {fields['lease_seconds']}s"
    return dict(protocol='DHCP', message=text, **fields)


def check_dns(data):
    """Match the first question exactly. Ordinary browsing stays out of the setup history."""
    question = question_details(data)
    if question and lan.is_connectivity_host(question[0]):
        name, kind, code, count, transaction = question
        query = qtype_name(kind)
        text = f'{name} {query}'
        if code is not None:
            result = rcode_name(code)
            text += f" {result} · {count} answers"
        return dict(protocol='DNS', message=text, transaction=transaction)


def selected_headers(prefix, outbound, settings):
    headers = http_headers(prefix, outbound)
    if headers is None:
        return
    result = {k: v for k, v in headers.items() if k != 'path' and k in settings.http}
    if settings.connection:
        if outbound and lan.is_connectivity_path(headers['path']):
            result['check_path'] = headers['path'].decode('ascii')
            if 'host' in headers:
                result['host'] = headers['host']
        elif not outbound:
            result['status'] = headers['status']
    return result


@dataclass
class HeaderAccumulator:
    """One direction of one connection, discarded after its first header."""
    start: float
    kind: str
    initial: int
    prefix: bytearray = field(default_factory=bytearray)

    def inspect(self, outbound, seq, payload, settings):
        if not append_segment(self.prefix, self.initial, seq, payload, PREFIX_LIMIT):
            return
        if self.kind == 'tls':
            result, _ = read_hello(self.prefix, outbound, settings.tls, limit=PREFIX_LIMIT)
        else:
            result = selected_headers(self.prefix, outbound, settings)
        if result is not None:
            return {self.kind: result} if result or self.kind == 'tls' else {}
        if len(self.prefix) >= PREFIX_LIMIT:
            raise ValueError('Incomplete header')


class HeaderTracker:
    """Retain only the first selected headers and pending connectivity checks."""
    def __init__(self, settings):
        self.settings = settings
        self.flows = OrderedDict()
        self.checks = OrderedDict()
        self.evicted = 0
        self.incomplete = {'tls': 0, 'http': 0}

    def expire(self, now):
        # Release prefixes even if the guest stops sending state samples.
        for key, flow in list(self.flows.items()):
            if now - flow.start > 5:
                self.incomplete[flow.kind] += 1
                del self.flows[key]

    def inspect(self, now, outbound, key, mac, flags, seq, payload):
        fields = {}
        if key[1] == 'UDP':
            if key[4] == 443 and payload and (version := quic.quic_initial(payload)):
                fields['quic_initial'] = version
        elif kind := selected_protocol(key[4], outbound, self.settings):
            direction = key, mac, outbound
            if flags & SYN:
                if outbound:
                    self.checks.pop((key,mac), None)
                if len(self.flows) >= self.settings.max_flows * 2:
                    self.flows.popitem(last=False)
                    self.evicted += 1
                self.flows[direction] = HeaderAccumulator(now, kind, seq)
            flow = self.flows.get(direction)
            if flow and payload:
                try:
                    decoded = flow.inspect(outbound, seq + bool(flags & SYN), payload, self.settings)
                except ValueError:
                    self.incomplete[flow.kind] += 1
                    decoded = {}
                if decoded is not None:
                    fields = decoded
                    del self.flows[direction]
        event = None
        if self.settings.connection and (fields or key[1] != 'TCP'):
            event = self.connection(now, outbound, key, mac, payload, fields)
        return fields, event

    def connection(self, now, up, key, mac, payload, fields):
        if key[1] == 'UDP' and key[4] == 53:
            event = check_dns(payload)
        elif key[1] in ('ARP','UDP'):
            event = setup(key, up, payload, mac)
        else:
            http, hello = fields.get('http', {}), fields.get('tls', {})
            path = http.pop('check_path', '')
            host, status = http.get('host',''), http.get('status')
            # Keep ordinary HTTP fields subject to the user's separate HTTP selection.
            if 'host' not in self.settings.http:
                http.pop('host', None)
            if 'status' not in self.settings.http:
                http.pop('status', None)
            if not http:
                fields.pop('http', None)
            if up and (path or (lan.is_connectivity_host(hello.get('sni')) and not hello.get('ech_extension'))):
                proto = 'HTTP' if path else 'TLS'
                name = host+path if path else hello['sni']
                self.checks[key,mac] = now, name
                if len(self.checks) > self.settings.max_flows:
                    self.checks.popitem(last=False)
                event = dict(protocol=proto, message=name, remote=key[3])
            elif not up and (status or hello.get('selected_version')) and (key,mac) in self.checks:
                start, name = self.checks.pop((key,mac))
                if now-start > 30:
                    return
                value = str(status) if status else 'ServerHello '+hello['selected_version']
                event = dict(protocol='HTTP' if status else 'TLS', message=name+' '+value,
                             remote=key[3], elapsed_ms=round((now-start)*1000,1))
            else:
                return
        return event


def setup_event(entry):
    """Represent retained setup metadata when no wire packet is available."""
    kind, up = entry['protocol'], entry['up']
    if kind == 'Wi-Fi':
        stream = entry['mac'], kind, 0, entry['ssid'], 0
    elif kind == 'ARP':
        a, b = entry['sender'], entry['target']
        stream = (a if up else b), kind, 0, (b if up else a), 0
    else:
        a = entry.get('source', '—').partition(':')[0]
        b = entry.get('destination', '—').partition(':')[0]
        stream = (a if up else b), 'UDP', 68, (b if up else a), 67
    return Event(entry['timestamp'], stream, up, entry['message'], b'', 'Log', setup=entry)


def held_event(ident, info):
    host = info['http'][0] if info['http'] else ''
    proto = 'TCP' if info['protocol'] == 6 else 'UDP'
    stream = (info['client'], proto, info['source_port'], info['address'], info['port'])
    return Event(info['time'], stream, False, f'HOLD  {info["rule"]}  {ident}', b'', 'Paused', host)

"""Coordinate per-viewer capture, filtering and replay."""
import asyncio
from collections import deque, OrderedDict
from dataclasses import replace
from functools import partial
from ipaddress import IPv4Address
import struct
import threading
import time

from core.lan import mac
from core.packet import unpack
from core.tcp import SYN, ACK, FIN, Handshakes
from core.tls import client_random
from providers import wireshark
from providers.mitmproxy import TLSInspection, receive_events
from .correlation import StreamNames, hostname, site
from . import capture
from .capture import PCAP, pack_record, replay
from .payload import Decoder, Event, held_event, lookup_keylog, proxy_event, setup_event, start_keylog


def open_session(scope, request, *, mode, target='', rows=(), keys=None, remote=(), proto='',
                 port=0, sport=0, service='', host=''):
    send = partial(request, scope=scope)
    if mode == 'paused':
        if scope.archive:
            raise ValueError('Paused responses are available on live routers.')
        session = Session(scope, send, site, mode, 'Held responses')
        session.status = 'Live'
        return session
    if mode not in ('live', 'open', 'proxy'):
        raise ValueError('Unknown inspection mode.')
    if mode == 'proxy':
        target = str(IPv4Address(target))
        if keys or remote or proto or port or sport:
            raise ValueError('Proxy inspection supports host and service filters only.')
    if mode != 'open' and scope.archive:
        raise ValueError('Use inspection open FILE with archives.')
    if not all(0 <= n <= 65535 for n in (port, sport)):
        raise ValueError('Invalid port.')
    return Session(scope, send, site, mode, target, keys=keys, proto=proto, port=port, sport=sport,
                   remote=frozenset(str(IPv4Address(ip)) for ip in remote),
                   service=service.lower().rstrip('.'), host=host.lower().rstrip('.'),
                   rows=(row for row in rows if hostname(row)))


class Inspection:
    """Own the active capture and transitions between inspection modes."""

    def __init__(self, scope, request, options, feed=None):
        self.scope, self.request, self.feed = scope, request, feed
        self.initial = options
        self.session = None
        self.switch(options)

    def switch(self, options):
        data = self.feed.data if self.feed else {}
        rows = data.get('sessions', ())
        if self.feed and options['mode'] == 'live':
            cutoff = time.time()-data.get('inspection', {}).get('buffer_seconds', 120)
            rows = [r for r in self.feed.recent if r['ended'] > cutoff] + list(rows)
        new = open_session(self.scope, self.request, rows=rows, **options)
        if new.mode == 'live' and (self.feed or new.target is None):
            new.started = time.time()
            if self.feed:
                new.blocks(self.feed.recent_drops())
        if self.session:
            self.session.close()
        self.session, self.current = new, options
        self.update_client()
        new.start()

    def restore(self):
        if self.session.mode == self.initial['mode']:
            return False
        self.switch(self.initial)
        return True

    def standard(self):
        session = self.session
        session.stop_tls()
        if session.mode == 'proxy' and self.initial['mode'] == 'proxy':
            raise ValueError('Start with inspection live MAC for standard inspection.')
        options = dict(self.initial if session.mode == 'proxy' else self.current)
        options.pop('keys', None)
        if options != self.current:
            self.switch(options)

    def enable_tls(self):
        session = self.session
        if session.tls and not session.tls.stop.is_set():
            return
        tls = TLSInspection(session)
        # A new proxy connection cannot match an existing TCP tuple.
        if session.keys or session.remote or session.proto or session.port or session.sport:
            self.switch(dict(mode='live', target=session.target))
            self.session.client = tls.client
        self.session.start_tls(tls)

    def use_keylog(self, path):
        self.session.check_keylog()
        self.switch(dict(self.current, keys=str(path)))

    def use_proxy(self, client):
        self.session.proxy_client()
        self.switch(dict(mode='proxy', target=client, host=self.session.host, service=self.session.service))

    def open_capture(self, path):
        self.switch(dict(mode='open', target=str(path)))

    def update_feed(self, feed):
        self.feed = feed
        if feed:
            self.session.blocks(feed.recent_drops())
        self.update_client()

    def update_client(self):
        self.device = {}
        if self.feed and self.session.mode == 'live' and self.session.target:
            self.device = next((c for c in self.feed.data['clients'] if c.get('mac') == self.session.target), {})
            if self.device.get('expires') is not None:
                self.session.client = self.device['client']

    def timeline(self):
        session = self.session
        events = session.snapshot_events()
        if not self.feed or session.mode != 'live' or self.current.keys() != {'mode', 'target'}:
            return events
        entries = self.feed.setup_events(session.target)
        return session.merge_setup(events, entries)


class Session:
    def __init__(self, scope, request, site, mode, target, keys=None, remote='', proto='', port=0, sport=0,
                 service='', host='', rows=()):
        self.scope, self.mode = scope, mode
        self.request, self.site = request, site
        self.target = mac(target) if mode == 'live' and target is not None else target
        self.keys = keys
        self.client = ''
        self.service, self.host = service, host
        self.names = StreamNames(self.target, rows)
        self.remote, self.proto, self.port, self.sport = remote, proto.upper(), port, sport
        limit = 4096 if target is None else 512
        self.events = deque(maxlen=limit)
        self.frames = deque(maxlen=4 * limit)
        self.count = self.dropped = 0
        self.status, self.warning = 'Connecting', ''
        self.stop = threading.Event()
        self.subscription = capture.Subscription()
        self.dissector = None
        self.drop_number = 0
        self.started = 0
        self.history = deque(maxlen=limit)
        self.tls_ids = OrderedDict()
        self.decoded = self.failures = 0
        self.last_failure = ''

        self.setup_log = []
        self.paused_rows = {}
        self.next_pending = 0
        self.task = self.tls = self.proxy_task = None

    def start(self):
        if self.mode == 'proxy':
            self.task = asyncio.create_task(self.listen_proxy())
        elif self.mode != 'paused':
            threading.Thread(target=self.run, daemon=True).start()

    async def listen_proxy(self):
        try:
            await self.proxy_feed()
        except Exception as error:
            self.warn(str(error))
            self.status = 'Stopped'

    def start_tls(self, tls):
        self.stop_tls()
        self.tls = tls
        self.proxy_task = asyncio.create_task(self.run_tls(tls))

    def stop_tls(self):
        if self.tls:
            self.tls.stop.set()
            self.tls = None
            self.proxy_task.cancel()

    async def run_tls(self, tls):
        try:
            async with asyncio.TaskGroup() as group:
                group.create_task(self.proxy_feed(tls.client))
                group.create_task(asyncio.to_thread(tls.run))
        except ExceptionGroup as errors:
            tls.status = str(errors.exceptions[0])
            if 'Unknown operation' in tls.status or 'Invalid' in tls.status:
                tls.status = 'Restart the router to load TLS inspection.'
        finally:
            tls.stop.set()

    def check_keylog(self):
        if self.tls or self.mode == 'proxy':
            raise ValueError('Return to Standard before using a key file.')
        if not wireshark.executable():
            raise ValueError('Install Wireshark with TShark to read session keys.')

    def proxy_client(self):
        if self.mode == 'open' or self.remote or self.proto or self.sport or self.port:
            raise ValueError('Open a live device, service or named host for proxy inspection.')
        return self.target if self.mode == 'proxy' else self.client

    def decode_selected(self, path, row, frames):
        backend = self.scope.backend
        return lookup_keylog(path, self.target if self.mode == 'live' else None, row,
                             PCAP, frames, backend.LAN, backend.LAN_ADDRESS)

    def captures(self):
        return sorted((self.scope.out/'captures').glob('*.pcap'), reverse=True)

    def save(self, frames=None):
        return capture.save(self.scope.out/'captures', self.frames.copy() if frames is None else frames)

    def pending(self, load):
        now = time.monotonic()
        if now >= self.next_pending:
            self.next_pending = now + .5
            rows = {}
            for ident, folder, info in load(self.scope):
                previous = self.paused_rows.get(ident)
                row = previous[0] if previous else held_event(ident, info)
                rows[ident] = row, folder
            self.paused_rows = rows
        client = self.target if self.mode == 'proxy' else self.client
        for ident, (row, folder) in self.paused_rows.items():
            if self.mode != 'paused' and self.target and (row.stream[0] != client or not self.accepts(row.stream)):
                continue
            if self.matches(row.host):
                yield ident, row, folder / 'response'

    def merge_setup(self, events, entries):
        if entries != [e.setup for e in self.setup_log]:
            self.setup_log = [setup_event(e) for e in entries]
        # Prefer the tap's inspectable packet over the recorder's metadata.
        packets = [e for e in events if e.setup]
        for entry in self.setup_log:
            if not any(abs(p.stamp-entry.stamp) < .05 and p.up == entry.up and p.title == entry.title
                       and p.setup.get('transaction') == entry.setup.get('transaction') for p in packets):
                events.append(entry)
        return sorted(events, key=lambda e: e.stamp)

    def snapshot_events(self):
        history = sorted(self.history.copy(), key=lambda event: event.stamp)
        return [*history, *self.events.copy()]

    def blocks(self, drops):
        if self.mode != 'live':
            return
        for number, stamp, device, stream, host, reason in drops:
            if number <= self.drop_number:
                continue
            self.drop_number = number
            if (self.target and device != self.target) or not self.accepts(stream):
                continue
            self.emit(Event(stamp, stream, True, 'Blocked · '+reason, b'', 'Blocked',
                            host, 'DNS policy' if host else '', f'Rule  {reason}'))

    def accepts(self, stream):
        return (not self.remote or stream[3] in self.remote) and (not self.proto or stream[1] == self.proto) and (
            not self.port or stream[4] == self.port) and (not self.sport or stream[2] == self.sport)

    def matches(self, name):
        if self.host:
            return name == self.host
        return not self.service or bool(name and self.site(name) == self.service)

    def emit(self, event):
        if self.mode == 'live' and event.source == 'Wire':
            if event.kind == 'client_hello' and (identifier := client_random(event.body)):
                self.tls_ids[event.stream] = identifier
                self.tls_ids.move_to_end(event.stream)
                if len(self.tls_ids) > 1024:
                    self.tls_ids.popitem(last=False)
            if event.stream in self.tls_ids and event.protocol == 'TLS':
                event = replace(event, tls_id=self.tls_ids[event.stream])
        event = self.names.identify(event)
        if not self.stop.is_set() and self.matches(event.host):
            target = self.history if event.stamp < self.started else self.events
            target.append(event)
            return True
        return False

    def warn(self, text):
        self.warning = text

    def live(self):
        words = ['watch', self.target or 'all']
        if self.target and self.started and (self.scope.out/'state'/'inspect').is_dir():
            words.append('recent')
        port, token = self.request(words).split()
        if self.stop.is_set():
            return
        def connected():
            self.status = 'Live'

        for stamp, up, frame, dropped in self.subscription.frames(port, token, self.stop, connected):
            self.dropped = dropped
            yield stamp, up, frame

    def run(self):
        backend = self.scope.backend
        decoder = Decoder()
        pending = OrderedDict()
        controls = OrderedDict()
        handshakes = Handshakes()
        try:
            if self.keys:
                self.dissector = start_keylog(self.keys, self.target if self.mode=='live' else None,
                                         self.emit, self.warn, backend.LAN, backend.LAN_ADDRESS)
                self.dissector.write(PCAP)
            if self.mode == 'open':
                self.status = 'Reading'
            source = self.live() if self.mode == 'live' else replay(self.target, backend.LAN, backend.LAN_ADDRESS)
            for stamp, up, frame in source:
                if self.stop.is_set():
                    break
                packet = unpack(frame, up)
                if not packet:
                    continue
                stream, mac, flags, seq, ack, payload, *_ = packet
                if self.target and stream[0] not in ('0.0.0.0','255.255.255.255'):
                    self.client = stream[0]
                if not self.accepts(stream):
                    continue
                control = handshakes.observe(stream, up, flags, seq, ack)
                if control == 'syn':
                    self.tls_ids.pop(stream, None)
                    if stamp >= self.started:
                        self.names.forget(stream)
                    pending.pop(stream, None)
                    controls.pop(stream, None)
                raw = pack_record(stamp, frame)
                events = []
                if control:
                    title = control.upper().replace('_', ' ')
                    opening = Event(stamp, stream, up, title, b'', kind=control, transaction=(seq, ack))
                    if self.host or self.service:
                        controls.setdefault(stream, deque(maxlen=6)).append(opening)
                        if len(controls) > 128:
                            controls.popitem(last=False)
                    else:
                        events.append(self.emit(opening))
                for event in decoder.feed(stamp, stream, up, flags, seq, bytes(payload), ack, mac):
                    if stream in controls:
                        name = event.host or self.names.lookup(stream, stamp)[0]
                        if self.matches(name):
                            for opening in controls.pop(stream):
                                self.emit(replace(opening, host=name, via=event.via))
                    events.append(self.emit(event))
                if self.mode == 'open' and not events and not payload and not (self.host or self.service):
                    name = ' / '.join(n for bit,n in ((SYN,'SYN'),(ACK,'ACK'),(FIN,'FIN')) if flags & bit)
                    self.emit(Event(stamp, stream, up, name or 'Empty packet', b''))
                if self.host or self.service:
                    if not (any(events) if events else self.matches(self.names.lookup(stream, stamp)[0])):
                        # Keep only the handshake until a name arrives. Never export an unrelated flow.
                        if stream[1] == 'TCP' and (stream in pending or flags & SYN):
                            early = pending.setdefault(stream, [])
                            if len(early) < 12 and (not events or not payload):
                                early.append(raw)
                            elif events:
                                pending.pop(stream, None)
                            if len(pending) > 128:
                                pending.popitem(last=False)
                        continue
                for record in (*pending.pop(stream, ()), raw):
                    self.frames.append(record)
                    self.count += 1
                    if self.dissector:
                        self.dissector.write(record)
                if self.dissector and self.mode == 'live':
                    self.dissector.flush()
            if self.dissector:
                self.dissector.finish()
            self.status = 'Replay' if self.mode == 'open' else 'Disconnected'
        except (OSError, ValueError, RuntimeError, struct.error) as exc:
            self.status = 'Stopped'
            self.warn('TLS decoder stopped. Check TShark and the key log.' if isinstance(exc, BrokenPipeError) else str(exc))
        finally:
            if self.dissector:
                self.dissector.stop(force=True)

    def close(self):
        self.stop_tls()
        if self.task:
            self.task.cancel()
            self.task = None
        self.stop.set()
        self.subscription.close()
        if self.dissector:
            self.dissector.stop()

    async def proxy_feed(self, client=None):
        client = client or self.target
        self.decoded = self.failures = 0
        self.last_failure = ''

        def receive(row):
            event = proxy_event(client, row)
            if event.source == 'TLS failure':
                self.failures += 1
                self.last_failure = event.title
            elif event.up:
                self.decoded += 1
            if self.mode == 'live':
                if self.matches(event.host) and not self.stop.is_set():
                    self.events.append(event)
            else:
                self.emit(event)
                self.count += 1

        def ready():
            if self.mode == 'proxy':
                self.status = 'Proxy'

        def dropped():
            self.dropped += 1

        path = self.scope.out/'state'/('proxy-'+client+'.json')
        await receive_events(path, receive, ready, dropped)

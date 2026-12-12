"""Coordinate live inspection, router state collection and publication."""
from collections import OrderedDict
import queue
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace, asdict
from ipaddress import ip_address
import threading
import time

from providers.guest import snapshots, sample_uptime
from . import config, store
from .capture import Capture, wanted, selected_packet, retain_packet
from .payload import HeaderTracker


def start_observer(path):
    try:
        settings = config.load_inspection(path)
        if not settings.enabled:
            return None, 'disabled'
        return MetadataCollector(settings), 'enabled'
    except (OSError, ValueError, RuntimeError):
        print('Inspection disabled. Check .config/inspection.conf.', flush=True)
        return None, 'invalid'


class Collection:
    def __init__(self, scope):
        path = scope.config / 'inspection.conf'
        self.capture = Capture(scope)
        self.path = path
        self.observer, self.state = start_observer(path)

    def subscriptions(self):
        self.capture.subscriptions(self.observer.settings if self.observer else None)

    def offer(self, frame, outbound):
        observer = self.observer
        self.capture.offer(frame, outbound, observer.settings.clients if observer else ())
        if observer:
            observer.offer(frame, outbound)

    def drain(self):
        if self.observer:
            return self.observer.drain()
        return dict(state=self.state), [], []

    def configure(self, action, commit):
        old = self.observer
        if action == 'retention' and not old:
            return 'Inspection remains disabled.'
        if action == 'enable' and old:
            return 'Inspection already enabled.'
        candidate = None
        if action != 'disable':
            settings = config.load_inspection(self.path, create=False)
            if action == 'retention':
                settings = replace(old.settings, **{k:getattr(settings,k) for k in config.RETENTION})
            if action == 'enable' and not settings.enabled:
                settings = config.defaults(settings)
            if old and settings == old.settings:
                return 'Inspection unchanged.'
            if settings.enabled:
                candidate = MetadataCollector(settings)
        self.capture.stop_buffer()
        self.observer = candidate
        self.state = 'enabled' if candidate else 'disabled'
        if old:
            old.close()
            commit(inspection=old.drain())
        commit()
        return f'Inspection {self.state}.'

    def close(self):
        self.capture.close()
        if self.observer:
            self.observer.close()


class ReverseResolver:
    """Resolve eligible addresses in the background with bounded positive and negative caches."""
    def __init__(self, unresolved_addresses, lookup):
        self.lookup = lookup
        self.unresolved_addresses = unresolved_addresses
        self.resolver = ThreadPoolExecutor(max_workers=2, thread_name_prefix='ptr')
        self.pending = {}
        self.names = {}

    def resolve(self, record):
        try:
            addresses = self.unresolved_addresses(record)
        except (ValueError, KeyError, IndexError, OSError) as error:
            print('Reverse DNS skipped:', error, flush=True)
            return {}
        now = time.monotonic()
        for address, task in list(self.pending.items()):
            if task.done():
                del self.pending[address]
                name = task.result() if not task.exception() else ''
                self.names[address] = name, now + (3600 if name else 600)
        self.names = {ip: pair for ip, pair in self.names.items() if pair[1] > now}
        result = {}
        for address in addresses:
            if address in self.names:
                if name := self.names[address][0]:
                    result[address] = name
            elif address not in self.pending and len(self.pending) < 64 and len(self.names) + len(self.pending) < 4096:
                ip = ip_address(address)
                if ip.is_global and not ip.is_multicast:
                    self.pending[address] = self.resolver.submit(self.lookup, address)
        return result

    def close(self):
        self.resolver.shutdown(wait=False, cancel_futures=True)


class Publisher:
    def __init__(self, scope, events, settings, host, link_events, unresolved_addresses, lookup):
        self.host = host
        self.link_events = link_events
        self.writer = store.Writer(scope)
        self.events = events
        self.settings = settings
        self.lock = threading.Lock()
        self.status = 'starting'
        self.uptime = None
        self.inspection = Collection(scope)
        self.reverse = ReverseResolver(unresolved_addresses, lookup)
        self.record()

    def record(self, kernel=None, *, inspection=None):
        links = [self.link_events.popleft() for _ in range(len(self.link_events))]
        meta = self.writer.append(self.status, kernel, self.events(), inspection or self.inspection.drain(),
                                  link_events=links, reverse_dns=self.reverse.resolve, **self.settings())
        if kernel:
            try:
                store.publish_resources(self.writer.scope, meta, kernel, self.host)
            except (OSError, ValueError, IndexError) as error:
                print('Core publication failed:', error, flush=True)

    def configure_inspection(self, action):
        with self.lock:
            if self.status != 'running':
                raise RuntimeError('Router is not running.')
            return self.inspection.configure(action, self.record)

    def accept(self, raw):
        uptime = sample_uptime(raw)
        with self.lock:
            if self.status == 'stopped':
                return
            if self.uptime is not None and uptime <= self.uptime:
                raise ValueError('Out-of-order sample')
            self.uptime = uptime
            self.status = 'running'
            self.record(raw)

    def start(self, sock):
        self.sock = sock
        self.thread = threading.Thread(target=self.receive, daemon=True)
        self.thread.start()

    def receive(self):
        try:
            with self.sock.makefile('r', encoding='utf8', errors='replace') as stream:
                for sample in snapshots(stream):
                    try:
                        self.accept(sample)
                    except (ValueError, OSError) as error:
                        print('State sample failed:', error, flush=True)
        except ConnectionResetError:
            pass
        except OSError as exc:
            print('State channel closed:', exc, flush=True)

    def finish(self):
        if hasattr(self,'thread'):
            self.thread.join(3)
            self.sock.close()
        with self.lock:
            self.status = 'stopped'
            self.inspection.close()
            self.record()
            self.reverse.close()


class MetadataCollector:
    def __init__(self, settings):
        self.settings = settings
        self.frames = queue.Queue(maxsize=512)
        self.lock = threading.Lock()
        self.stopped = threading.Event()
        self.starts = {True: OrderedDict(), False: OrderedDict()}
        self.headers = HeaderTracker(settings)
        self.pending = []
        self.connections = []
        self.epoch = time.time_ns()
        self.dropped = self.errors = 0
        self.worker = threading.Thread(target=self.consume, daemon=True)
        self.worker.start()

    def offer(self, frame, outbound):
        try:
            if not self.stopped.is_set() and wanted(frame, outbound, self.settings, self.starts[outbound]):
                self.frames.put_nowait((time.monotonic(), frame, outbound))
        except queue.Full:
            self.dropped += 1
        except Exception:
            self.errors += 1

    def consume(self):
        next_expiry = 0
        while not self.stopped.is_set() or not self.frames.empty():
            clock = time.monotonic()
            if clock >= next_expiry:
                with self.lock:
                    self.headers.expire(clock)
                next_expiry = clock + 1
            try:
                now, frame, outbound = self.frames.get(timeout=.2)
            except queue.Empty:
                continue
            try:
                packet = selected_packet(frame, outbound, self.settings)
                if packet:
                    with self.lock:
                        self.record(now, outbound, *packet)
            except Exception:
                # A bad observation must not terminate capture or forwarding.
                self.errors += 1
            finally:
                frame = packet = None
                self.frames.task_done()

    def record(self, now, outbound, key, mac, flags, seq, ack, payload, size, data_size):
        # Only header reassembly needs live state. Keep payloads out of the journal.
        if len(self.pending) >= 65536:
            self.dropped += 1
            return
        fields, event = self.headers.inspect(now, outbound, key, mac, flags, seq, payload)
        if event:
            if len(self.connections) >= 512:
                self.dropped += 1
            else:
                stamp = time.time() - (time.monotonic() - now)
                self.connections.append(dict(event, mac=mac, up=outbound, timestamp=stamp))
        if not retain_packet(key, fields, self.settings):
            return
        self.pending.append((now, outbound, key, mac, flags, seq, ack, size, data_size, fields))

    def report(self):
        settings = asdict(self.settings)
        settings['clients'] = sorted(mac.hex(':') for mac in self.settings.clients)
        for name, value in settings.items():
            if isinstance(value, frozenset):
                settings[name] = sorted(value)
        return dict(state='enabled', epoch=self.epoch, **settings,
                    dropped=self.dropped, evicted=self.headers.evicted, errors=self.errors,
                    incomplete_tls=self.headers.incomplete['tls'], incomplete_http=self.headers.incomplete['http'])

    def drain(self):
        with self.lock:
            rows, self.pending = self.pending, []
            connections, self.connections = self.connections, []
            return self.report(), rows, connections

    def close(self):
        self.stopped.set()
        self.worker.join()
        self.starts.clear()
        self.headers.flows.clear()
        self.headers.checks.clear()

"""Write and tail router logs and search recorded activity."""
from collections import Counter, deque
from itertools import islice
import os, re, time
from datetime import datetime, timezone
import queue
import threading

from . import store


SOURCES={'system':'system.log','activity':'activity.log'}

def batches(path,follow,limit,matches):
    """Read complete records, limiting only the initial batch. Reopen on rotation."""
    previous=None
    offset=0
    while True:
        try:
            with path.open('rb') as stream:
                stat=os.fstat(stream.fileno())
                if stat.st_ino!=previous or stat.st_size<offset:offset=0
                stream.seek(offset)
                batch=deque(maxlen=limit)
                for raw in stream:
                    if not raw.endswith(b'\n'):break
                    offset+=len(raw)
                    match=matches(raw.decode(errors='replace').rstrip('\r\n'))
                    if match:batch.append(match)
                previous=stat.st_ino
            yield batch
            limit=None
        except FileNotFoundError:
            if not follow:yield ()
        if not follow:return
        time.sleep(.5)

def events(root, mode, *, client=None, find="", follow=False, limit=20):
    client = str(client) if client else None
    address=re.compile(r'(?<![0-9.])'+re.escape(client)+r'(?![0-9.])') if client else None
    needle = find.casefold()
    def matches(line):
        if address and not address.search(line):return
        if needle not in line.casefold():return
        stamp,_,message=line.partition(' ')
        return dict(timestamp=stamp,message=message),line

    return batches(root/'logs'/SOURCES[mode], follow, limit, matches)


def matching_activity(root, find, *, run=None, since=None):
    needle = find.casefold()
    for key, _ in store.runs(root):
        if run and key != run:
            continue
        for record in store.reverse_samples(root, key, since=since):
            for event in reversed(record['activity']):
                if needle in event.casefold():
                    yield dict(run=key, sample=record['sample'], event=event)
        if run:
            return
    if run:
        raise ValueError('Recording not found.')


def category(event):
    for text, name in ((' @policy-dns ', 'dns_denial'), (' DENY ', 'firewall_denial'), (' FLOW ', 'flow'),
                       (' REPLY ', 'reply'), ('query[', 'dns_query'), ('dnsmasq-dhcp', 'dhcp'), ('dnsmasq', 'dns_other')):
        if text in event:
            return name
    return 'other'


def search(root, find='', *, run=None, since=None, limit=None, summary=False):
    """Limit matching events across runs before counting their categories."""
    if limit is not None and limit < 1:
        raise ValueError('Use a positive event limit.')
    if limit is None and not summary:
        limit = 50
    rows = islice(matching_activity(root, find, run=run, since=since), limit)
    if summary:
        counts = Counter(category(row['event']) for row in rows)
        yield dict(events=counts.total(), by_type=counts)
    else:
        yield from rows


def tail(scope, name):
    path = scope.out/'logs'/SOURCES[name]
    with path.open('rb') as stream:
        start = max(0, path.stat().st_size - 65536)
        stream.seek(start)
        if start:
            stream.readline()
        return stream.read().decode(errors='replace').splitlines()[-60:]


def append(path, text, limit=4 << 20):
    if path.exists() and path.stat().st_size > limit:
        path.replace(path.with_suffix('.previous'))
    with path.open('a', encoding='utf8') as stream:
        stream.write(text + '\n')


class EventLog:
    def __init__(self, directory, display=None):
        self.display = display
        self.directory = directory
        self.limit = 4 << 20
        directory.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.events = queue.SimpleQueue()

    def __call__(self, line, source=None):
        activity = source in ('@activity', '@policy-dns')
        stamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
        with self.lock:
            entry = stamp + ' ' + line
            try:
                append(self.directory / SOURCES['activity' if activity else 'system'], entry, self.limit)
            except OSError as error:
                print('Log write failed:', error)
            if activity:
                self.events.put(stamp + ' @policy-dns ' + line if source == '@policy-dns' else entry)
            if self.display:
                self.display(line, source, activity)

    def drain(self):
        rows = []
        while not self.events.empty():
            rows.append(self.events.get())
        return rows


def retained_lines(root, name):
    """Read only complete entries while the controller is writing."""
    try:
        with (root/'logs'/f'{name}.log').open(encoding='utf8', errors='replace') as stream:
            for line in stream:
                if not line.endswith('\n'):
                    break
                yield line.rstrip()
    except FileNotFoundError:
        return

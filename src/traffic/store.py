"""Persist live resource snapshots and indexed router recordings."""
import gzip
import json
import os
import time
import zlib
from datetime import datetime

from providers import guest


def runtime(root):
    try:
        return json.loads((root/'state'/'runtime.json').read_text(encoding='utf8'))
    except FileNotFoundError:
        if (root/'state'/'controller').exists():
            snapshot = live_snapshot(root)
            if snapshot:
                return dict(status=snapshot['status'], mode=snapshot['mode'],
                            timestamp=snapshot['timestamp'], inspection={k: v for k, v in snapshot['inspection'].items() if k != 'sessions'},
                            recording='snapshot only')
        return dict(status='offline', timestamp=0, inspection=dict(state='unavailable'))


def state_label(d):
    state=d['status'].upper()
    if state in ('RUNNING','STARTING') and time.time()-d['timestamp']>max(12, 3*d.get('sample_seconds', 2)+3):state='STALE'
    return state


def live_snapshot(root):
    """An already-running controller can still be publishing individual state files."""
    state = root/'state'
    try:
        data = json.loads((state/'current.json').read_text(encoding='utf8'))
    except FileNotFoundError:
        return None
    try:
        report = json.loads((state/'inspection.json').read_text(encoding='utf8'))
    except FileNotFoundError:
        report = dict(state='unavailable')
    data['inspection'] = report
    merge_live(data)
    return data


def run_id(root, requested):
    if requested is None:
        try:
            return json.loads((root/'state'/'runtime.json').read_text(encoding='utf8'))['run']
        except FileNotFoundError:
            return None
    run = requested
    if not run.isascii() or not run.isdecimal():
        raise ValueError('Expected a numeric run ID.')
    return run


def source(root, run, name):
    return root/'traffic'/f'{run}.{name}'


def save_report(scope, view, run, sample, timestamp, rows, *, pinned=False, at=None):
    directory = scope.out/'aggregate'
    directory.mkdir(exist_ok=True)
    prefix = f'{run}.' if pinned or at else ''
    suffix = f'-{at}' if at else ''
    path = directory/f'{prefix}{view}{suffix}.json'
    report = dict(run=run, sample=sample, timestamp=timestamp, view=view, data=rows)
    scope.replace(path, json.dumps(report, indent=2)+'\n')


def note(scope, run, text=None):
    """Operator-owned annotation, separate from the committed samples."""
    root = scope.out
    run = run_id(root, run)
    if not run or not source(root, run, 'index.jsonl').exists():
        raise ValueError('No recording for this run.')
    path = source(root, run, 'note.txt')
    if text is not None:
        if not text.isprintable() or len(text) > 512:
            raise ValueError('Use up to 512 printable characters.')
        scope.replace(path, (text if text != '-' else '') + '\n')
    return path.read_text(encoding='utf8').strip() if path.exists() else ''


def _reverse_index(root, run):
    with source(root, run, 'index.jsonl').open('rb') as index:
        end = index.seek(0, 2)
        while end:
            start = max(0, end - 4096)
            index.seek(start)
            if start:
                index.readline()
            lines = index.read(end - index.tell()).splitlines(keepends=True)
            if not lines:
                raise ValueError('Invalid recording index')
            for line in reversed(lines):
                end -= len(line)
                if line.endswith(b'\n'):
                    yield json.loads(line)


def _read_sample(stream, run, entry):
    """Decode and verify one committed block in either traversal direction."""
    stream.seek(entry['offset'])
    block = stream.read(entry['size'])
    if len(block) != entry['size']:
        raise ValueError('Incomplete raw sample')
    try:
        record = json.loads(gzip.decompress(block))
    except (EOFError, zlib.error, gzip.BadGzipFile) as error:
        raise ValueError(f"Damaged sample {entry['sample']}") from error
    if record['run'] != run or record['sample'] != entry['sample']:
        raise ValueError('Raw record and index disagree.')
    return record


def reverse_samples(root, run, *, since=None, target=None):
    """Read newest first, skipping unrequested blocks before decompression."""
    with source(root, run, 'samples.jsonl.gz').open('rb') as stream:
        for entry in _reverse_index(root, run):
            if since is not None and entry['timestamp'] < since:
                break
            if target is None or entry['sample'] == target:
                yield _read_sample(stream, run, entry)
                if target is not None:
                    return


def sample(root, requested=None, target=None):
    run = run_id(root, requested)
    if run is None:
        raise ValueError('No recorded run available.')
    if target is not None and target < 1:
        raise ValueError('Use a positive sample number.')
    for record in reverse_samples(root, run, target=target):
        return record
    raise ValueError(f'Sample unavailable in run {run}.')


def recent_samples(root, run):
    rows = []
    for row in reverse_samples(root, run):
        if row['kernel']:
            rows.insert(0, row)
            if len(rows) == 2:
                break
    return rows


def samples(root, run, position=0, target=None):
    with source(root, run, 'index.jsonl').open('rb') as index, source(root, run, 'samples.jsonl.gz').open('rb') as stream:
        index.seek(position)
        end = os.fstat(index.fileno()).st_size
        while index.tell() < end:
            line = index.readline()
            if not line.endswith(b'\n'):
                break
            entry = json.loads(line)
            yield index.tell(), _read_sample(stream, run, entry)
            if entry['sample'] == target:
                return


def prune(root, active, budget):
    """Expire only closed, unannotated recordings created under rotation."""
    runs = []
    for index in (root/'traffic').glob('*.index.jsonl'):
        run = index.name.partition('.')[0]
        if not run.isdecimal() or index.name != run+'.index.jsonl' or run == active:
            continue
        note_file = source(root, run, 'note.txt')
        if note_file.exists() and note_file.read_bytes().strip():
            continue
        with index.open('rb') as stream:
            try:
                first = json.loads(stream.readline(512))
            except ValueError:
                continue
            if not isinstance(first, dict) or first.get('rotating') is not True:
                continue
        files = [source(root, run, name) for name in ('samples.jsonl.gz','kernel.txt','index.jsonl')]
        runs.append((int(run), sum(f.stat().st_size for f in files if f.is_file()), files))
    total = sum(size for _, size, _ in runs)
    for _, size, files in sorted(runs):
        if total <= budget:
            break
        for path in files:
            path.unlink(missing_ok=True)
        (root/'aggregate'/'devices'/f'{run}.json').unlink(missing_ok=True)
        total -= size


class Writer:
    def __init__(self, scope):
        self.scope = scope
        self.root = root = scope.out
        self.state = root / 'state'
        self.state.mkdir(parents=True, exist_ok=True)
        (root / 'traffic').mkdir(exist_ok=True)
        self.run = str(time.time_ns())
        self.number = self.index_size = self.data_size = 0

    def append(self, status, kernel, events, inspection, profiles, shaping, sample_seconds=2, retain_mb=512,
               *, link_events=(), reverse_dns=None):
        budget = retain_mb * 1024**2
        segment = min(64*1024**2, budget//4)
        if kernel and self.data_size+self.index_size >= segment:
            self.run = str(time.time_ns())
            self.number = self.index_size = self.data_size = 0
        report, packets, connections = inspection
        now = datetime.now().astimezone()
        meta = dict(run=self.run, sample=self.number+1, timestamp=now.timestamp(),
                    mode='router', status=status, inspection=report, shaping=shaping, sample_seconds=sample_seconds)
        record = dict(**meta, kernel=kernel, activity=events, packets=packets,
                      offset=int(now.utcoffset().total_seconds()), profiles=profiles)
        if connections or link_events:
            record['connections'] = [*connections, *link_events]
        if reverse_dns and (names := reverse_dns(record)):
            record['ptr'] = names
        block = gzip.compress(json.dumps(record, separators=(',', ':')).encode()+b'\n', compresslevel=1)
        with source(self.root, self.run, 'samples.jsonl.gz').open('ab') as stream:
            if stream.tell() != self.data_size:
                stream.truncate(self.data_size)
                stream.seek(0, 2)
            offset = stream.tell()
            stream.write(block)
        entry = dict(sample=meta['sample'], timestamp=meta['timestamp'], offset=offset, size=len(block))
        if not self.number:
            entry['rotating'] = True
        with source(self.root, self.run, 'index.jsonl').open('ab') as index:
            # Discard a partial index line left by a failed write in this process.
            if index.tell() != self.index_size:
                index.truncate(self.index_size)
                index.seek(0, 2)
            index.write((json.dumps(entry)+'\n').encode())
            index.flush()
            self.index_size = index.tell()
        self.data_size += len(block)
        self.number += 1
        if kernel:
            self.scope.replace(source(self.root, self.run, 'kernel.txt'), kernel)
        self.scope.replace(self.state/'runtime.json', json.dumps(meta, indent=2)+'\n')
        if self.number == 1 or self.number % 256 == 0:
            try:
                prune(self.root, self.run, budget-segment)
            except OSError as exc:
                print('Recording cleanup deferred:', exc, flush=True)
        return meta


def publish_resources(scope, meta, raw, host):
    directory = scope.out / 'core'
    directory.mkdir(exist_ok=True)
    parts = guest.split(raw)
    parts.update(host, qos=meta['shaping'])
    stamp = {key: meta[key] for key in ('run', 'sample', 'timestamp')}
    for name, data in parts.items():
        scope.replace(directory / f'{name}.json', json.dumps(dict(**stamp, data=data)) + '\n')


def read_resources(root, sample, names):
    result = {}
    for name in names:
        try:
            row = json.loads((root / 'core' / f'{name}.json').read_text(encoding='utf8'))
            if (row['run'], row['sample']) != (sample['run'], sample['sample']):
                return None
            result[name] = row['data']
        except (OSError, ValueError, KeyError, TypeError):
            return None
    return result


def merge_live(data):
    # A controller from before numbered recordings may still publish these fields.
    for key in ('sessions', 'groups'):
        for row in data.get(key, ()):
            row.pop('network', None)
    report = data['inspection']
    observations = report.pop('sessions', {})
    if report.get('state') == 'enabled':
        if report.get('timestamp') == data['timestamp'] and report.get('status') == data['status']:
            for row in data.get('sessions', []):
                fields = observations.get(str(row['id']))
                if fields:
                    row['inspection'] = fields
        else:
            report = dict(state='out of sync')
    data['inspection'] = report


def runs(root):
    for path in sorted((root/'traffic').glob('*.index.jsonl'), reverse=True):
        key = path.name.split('.')[0]
        if key.isdecimal() and path.name == key+'.index.jsonl':
            yield key, path

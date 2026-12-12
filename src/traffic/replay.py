from datetime import datetime
import json
import time

from providers import guest
from . import config, correlation, logs, reports, store
from .flows import HISTORY_VIEWS, TrafficState, forwarding_rates, owners


def live_history(view, timestamp, root):
    """Only the running controller's retained events can be recovered."""
    history = dict(sites=[], ended=[], policy=[])
    try:
        start = int((root/'state'/'controller').stat().st_mtime)
    except FileNotFoundError:
        return history
    selected = HISTORY_VIEWS[view]
    answers = correlation.Answers()
    parser = correlation.SiteEvents(answers)
    for name in ('activity', 'ended'):
        if (name == 'ended' and 'ended' not in selected
                or name == 'activity' and not {'sites', 'policy'}.intersection(selected)):
            continue
        for line in logs.retained_lines(root, name):
            stamp, _, message = line.rstrip().partition(' ')
            try:
                when = datetime.fromisoformat(stamp).timestamp()
                if not start <= when <= timestamp:
                    continue
                if name == 'ended':
                    row = json.loads(message)
                    if isinstance(row, dict) and 'client' in row:
                        row.pop('network', None)  # An older live controller may still include it.
                        history['ended'].append(dict(row, ended=stamp))
                elif message.startswith('POLICY '):
                    history['policy'].append(dict(timestamp=when, message=message))
                elif 'sites' in selected and (row := correlation.observe(line.rstrip(), answers, parser)):
                    history['sites'].append(row)
            except (ValueError, OverflowError):
                continue
    return history


class Replay:
    """Navigate numbered recordings or read the legacy live snapshot."""
    def __init__(self, run, view, scope, *, retain=True, trace=False):
        self.scope = scope
        self.run = run
        self.position = 0
        self.state = TrafficState(view, scope.backend, retain=retain, trace=trace)

    @property
    def sample(self):
        return self.state.sample

    @property
    def data(self):
        return self.state.data

    def read_live(self):
        data = store.live_snapshot(self.scope.out)
        if not data:
            raise ValueError('No traffic sample available yet.')
        if data['timestamp'] == self.state.data.get('timestamp') and data['status'] == self.state.data.get('status'):
            return False
        self.state.data = data
        self.state.sample = None
        for key in ('sessions', 'clients', 'groups'):
            data.setdefault(key, [])
        for row in data['sessions']:
            correlation.identify(row)
        if self.state.history_views:
            self.state.history = live_history(self.state.view, data['timestamp'], self.scope.out)
        return True

    def advance(self, target=None, *, on_sample=None):
        if self.run is None:
            if target is not None:
                raise ValueError('This router session has no numbered samples. Omit --at for live traffic.')
            if not self.read_live():
                return False
        else:
            previous = self.sample
            for position, record in store.samples(self.scope.out, self.run, self.position, target):
                if record['sample'] != self.sample+1:
                    raise ValueError('Invalid raw sample sequence')
                before = self.data.get('router')
                ended = self.state.apply(record)
                if on_sample:
                    on_sample(record, before, ended)
                self.position = position
            if not self.sample or (target is not None and self.sample != target):
                raise ValueError(f'Sample unavailable in run {self.run} (last sample {self.sample}).')
            if self.sample == previous:
                return False
        return True


def monitor_source(scope):
    """Resolve a recorder status and its current run together."""
    meta = store.runtime(scope.out)
    run = store.run_id(scope.out, meta['run']) if meta.get('run') else None
    return run, meta


def traffic_reports(scope, view, *, run=None, at=None, follow=False, save=True,
                    client=None, find='', moving=False, group='domain', limit=None):
    """Project each changed sample, switching recordings when the live run rotates."""
    replay = None
    while True:
        current = store.run_id(scope.out, run)
        if replay is None or current != replay.run:
            replay = Replay(current, view, scope)
        if replay.advance(at):
            reports.project(replay.data, view, scope.report_aliases())
            rows = reports.result(view, replay.data, replay.state.history, client=client,
                                  find=find, moving=moving, group=group, limit=limit)
            if save:
                store.save_report(scope, view, current, replay.sample, replay.data['timestamp'], rows,
                                  pinned=bool(run), at=at)
            yield replay.data, rows
        if not follow:
            return
        time.sleep(.5)


def summary(scope, rows):
    """Summarize the latest kernel sample and, when available, its previous interval."""
    data = {}
    latest = rows[-1]
    names = ('wan', 'lan', 'dhcp', 'dns', 'route', 'firewall', 'conntrack')
    parts = store.read_resources(scope.out, latest, names) or guest.split(latest['kernel'])
    router, leases, flows = guest.decode_snapshot(latest['kernel'], scope.backend, parts=parts)
    for name in ('wan', 'lan'):
        if address := parts[name].get('address'):
            data[name] = address
    if 'route' in parts:
        data['route'] = parts['route']['routes']
    data.update(router=router, flows=len(flows), profiles=len(latest['profiles']),
                leases=len(owners(leases, latest['timestamp'])))
    data['sample_age_seconds'] = max(0, int(time.time()-latest['timestamp']))
    data['flow_summary'] = dict(clients=len({f['client'] for f in flows}),
                                tcp=sum(f['proto'] == 'TCP' for f in flows),
                                udp=sum(f['proto'] == 'UDP' for f in flows),
                                no_reply=sum(not f['down_packets'] for f in flows))
    data['lists'] = len({key for p in latest['profiles'].values() for key in p.get('lists', ())})
    if len(rows) == 2:
        before = guest.decode_snapshot(rows[0]['kernel'], scope.backend, flows=False)[0]
        if rates := forwarding_rates(before, router):
            data['rates'] = rates
    return data


def monitor_settings(scope, meta):
    settings = config.load_traffic(scope)
    state = 'ARCHIVE' if scope.archive else store.state_label(meta)
    return settings, state


def recorded_ssid(scope, sample, previous):
    parts = store.read_resources(scope.out, sample, ('wifi',))
    return parts['wifi'].get('ssid') if parts else previous

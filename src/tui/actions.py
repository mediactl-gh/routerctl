"""Build scoped CLI actions from a traffic row and the saved configuration."""
from dataclasses import dataclass
from collections import Counter
from collections.abc import Callable
from datetime import datetime
from ipaddress import IPv4Address
import json

from core import firewall
from traffic import config, logs, store
from traffic import reports
from core.dns import blocking_domain
from app import blocklists, policy, respond, router
from app.router import Network, SELECTED, Scope
from . import views


@dataclass
class Action:
    title: str
    words: tuple = ()
    prompt: str = ''
    initial: str = ''
    note: str = ''
    items: tuple = ()
    view: bool = False
    review: bool = False
    separator: bool = False
    history_mac: str = ''
    inspection: dict | None = None
    callback: Callable[[], None] | None = None

    def command(self, value):
        if self.words == ('firewall', 'rules'):
            lines = [line.strip() for line in value.splitlines() if line.strip()]
            if not lines:
                raise ValueError('Enter - to clear all managed rules.')
            return self.words + tuple(' ; '.join(lines).split())
        if self.words[:3] == ('firewall','rule','add'):
            # Keep the MAC fixed. Regenerate the removable rule ID from the edited scope.
            mac = self.words[5].split('=')[1]
            return firewall.device_block(mac, value)
        if self.words[:2] == ('policy','block'):
            return self.words[:3] + (policy.pattern(value.strip()),)
        if not self.prompt:
            return self.words
        if not value.strip():
            raise ValueError('Enter a value or press Esc to discard.')
        if self.words[0] in ('wifi', 'device') or self.words[:2] == ('recording', 'note'):
            return self.words + (value.strip(),)
        return self.words + tuple(value.split())


def modules(feed, writable, live):
    scope, data = feed.scope, feed.data
    items = []

    if router.can_start(feed.provider):
        # The writer lock reflects the controller even while telemetry is paused or stale.
        if not router.writer_busy(scope):
            items.append(Action('Start router', ('start',),
                                note='Serves DHCP on the dedicated LAN. Use an isolated segment.' if feed.adapter else ''))
        elif (scope.out/'state'/'controller').is_file():
            items.append(Action('Stop router', ('stop',)))
        else:
            items.append(Action('Router is starting or stopping', note='Reopen this menu once the controller is ready.'))
    if scope.id == 'default' and not SELECTED:
        items.append(Action('Add router', ('router', 'add'), 'ID windows | ID adapter GUID',
                            note='Creates a router. Start it separately.'))
    if writable and Scope.manages_wifi(feed.provider):
        items.append(Action('Change Wi-Fi password', ('wifi', 'password')))
    items.append(Action('Status', ('status',)))
    items.append(Action('Logs', items=tuple(Action(name.capitalize(), ('logs', name)) for name in logs.SOURCES)))
    if writable:
        items.append(Action('Inspect held responses', inspection=dict(mode='paused')))
        try:
            rules = respond.load(respond.read(scope.config / 'respond.conf'))
            remove = tuple(Action('Remove ' + name, ('policy', 'respond', 'remove', name)) for name in rules)
            if remove:
                items.append(Action('Response rules', items=remove))
        except (OSError, ValueError) as error:
            items.append(Action('Response rules', note=str(error)))
    items.append(Action('', separator=True))

    def module(title, text, words=(), prompt='', initial=''):
        items.append(Action(title, words if writable else (), prompt, initial, text, view=True))

    link = f'{scope.id}  ·  {feed.provider or "recordings"}  ·  {feed.state}'
    if Scope.manages_wifi(feed.provider):
        try:
            saved = scope.saved_ssid()
            module('Wi-Fi', f'{link}\nObserved SSID  {feed.ssid or "—"}\nSaved SSID     {saved}',
                   ('wifi', 'rename'), 'New SSID', saved)
        except (OSError, ValueError) as error:
            module('Wi-Fi', str(error))
    else:
        module('Adapter' if feed.adapter else 'Source', link+'\n'+(feed.adapter or str(scope.out)))

    state = data.get('router', {})
    try:
        network = Network.load(scope.config/'network.conf')
    except (ValueError, OSError) as error:
        module('Network configuration error', str(error))
        network = None
    for key, title, fields, prompt in (
        ('wan', 'WAN', ('wan', 'forwarding'), 'up or down' if live else ''),
        ('lan', 'LAN', (), ''),
        ('route', 'Routes', ('routes',), 'add CIDR via GATEWAY | remove CIDR'),
        ('nat', 'NAT', (), 'forward add tcp|udp PORT LAN_IP PORT | forward remove tcp|udp PORT'),
        ('dhcp', 'DHCP', ('reservations', 'dhcp_options'), 'option set NAME IP | option remove NAME'),
        ('dns', 'DNS', ('dns_dhcp', 'records', 'dns_servers'), 'upstream set IP | upstream reset | record add NAME IP'),
        ('firewall', 'Firewall', ('firewall_policy', 'held'), 'rule add NAME ACTION MATCH… | rule remove NAME'),
        ('qos', 'QoS', (), 'limit wan up=10M down=50M | limit wan off'),
    ):
        parts = store.read_resources(scope.out, feed.wifi_sample, (key,)) if feed.wifi_sample else None
        observed = parts[key] if parts else {k:state[k] for k in fields if k in state}
        lines = []
        for name, value in observed.items():
            text = value.strip() if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
            if text:
                lines.append(f'{name}  {text}')
        saved = network.saved_lines(key) if network else []
        if saved:
            lines.extend(['', 'Saved settings', *saved])
        if key == 'firewall' and network:
            rules = [' '.join(line.partition('#')[0].split()[3:]) for line in saved]
            module(title, '\n'.join(lines) or 'No managed rules.', ('firewall','rules'),
                   'Managed rules · one NAME ACTION MATCH per line · - clears', '\n'.join(rules))
        else:
            module(title, '\n'.join(lines) or 'No sample or saved settings.', (key,), prompt if network else '')

    states = Counter((r['proto'], r['state']) for r in data['sessions'])
    module('Conntrack', '\n'.join(f'{proto}  {state}  {n}' for (proto, state), n in states.items())
           or 'No tracked connections.')
    file = scope.config/'policy.conf'
    try:
        profiles = policy.load(scope, create=False) if file.exists() else {}
        module('Policy', policy.describe(profiles), ('policy',), 'reload' if live else '')
    except (ValueError, OSError) as error:
        module('Policy', str(error))
    module('Inspection', views.inspection_status(data), ('inspection',), 'enable | disable | reload' if live else '')
    settings = feed.settings
    text = '\n'.join(f'{k}   {v} {"MiB" if k.endswith("_mb") else "s"}' for k,v in settings.items())
    text += ('\n\nG window · S sample · R refresh · L recording budget'
             '\nretain_mb rotates unannotated runs. Notes protect a run.'
             '\nlog_mb per log file, plus one previous file per stream.')
    if settings['sample'] != feed.sample_seconds:
        text += f'\nRecorded sample interval is {feed.sample_seconds}s. Check the running controller.'
    retention = [Action('Traffic and logs', ('recording','set') if writable else (), 'Seconds · limits in MiB',
                        views.describe_settings(settings), text, view=True)]
    try:
        values = views.describe_settings(config.retention(scope))
        retention.append(Action('Inspection and temporary PCAP', ('inspection','retention') if writable else (),
                                'Seconds · MiB · history=true/false', values,
                                values.replace(' ', '\n')+'\n\n0 buffer_seconds disables temporary PCAP.'
                                '\nHistory includes ended-flow packet details. Saved PCAPs are kept separately.',
                                view=True))
    except (OSError, ValueError) as error:
        retention.append(Action('Inspection settings error', note=str(error)))
    items.append(Action('Retention and sampling', items=tuple(retention)))
    if feed.run and store.source(scope.out, feed.run, 'index.jsonl').is_file():
        note = store.note(scope, feed.run)
        items.append(Action('Recording', ('recording', 'note', feed.run), 'Operator note or - to clear', note,
                            f'Run {feed.run}   Sample {feed.sample}\n{note or "No note."}', view=True))

    return items


def device_rules(network, profiles, sources, address, row):
    """Display saved settings in each engine's own terms, in firewall file order."""
    name = policy.profile_for(profiles, address)
    profile = profiles.get(name, {})
    remove = []
    groups = {'Firewall': [], 'QoS': [], 'DHCP and NAT': []}
    for module, key, words in network.device_settings(address, row.get('client')):
        if module == 'firewall':
            saved = ' '.join(words[3:])
            groups['Firewall'].append(saved)
            if any(word.startswith('mac=') for word in words[5:]):
                remove.append(Action('Firewall · '+saved, ('firewall','rule','remove',key),
                                     note='Remove this device rule?\n'+saved))
        elif module not in ('dhcp', 'nat'):
            groups['QoS'].append(' '.join(words[1:]))
        else:
            groups['DHCP and NAT'].append(' '.join(words))
    if row.get('held'):
        groups['Firewall'].append('Temporary reply hold (observed)')
    lines = [f'Saved rules · {address}', 'Includes shared rules and current or reserved IP matches.',
             '', 'Policy · '+(name or 'No profile')]
    if profile.get('offline'):
        lines.append('Offline  '+profile['offline'])
    lines.extend('DNS block  '+domain for domain in profile.get('block', []))
    for key in blocklists.assigned(sources, address):
        lines.append(f"DNS list  {key}  ·  {sources[key]['count']:,} domains")
    for title, entries in groups.items():
        lines.extend(['', title, *(entries or ['—'])])
    menu = [Action('Show all', note='\n'.join(lines))]
    if len(profile.get('devices', ())) <= 1:
        menu.append(Action('Add DNS block', ('policy','block',address), 'Domain or *.example.org'))
        remove.extend(Action('DNS · '+host, ('policy','unblock',address,host)) for host in profile.get('block', ()))
    else:
        menu.append(Action('Shared DNS profile · read only', note='Policy '+name+' applies to multiple devices.'))
    menu.append(Action('Add outbound block',
                       ('firewall','rule','add',firewall.deny_name(address),'drop','mac='+address),
                       'dst=IP  proto=tcp|udp|icmp  dport=PORT  or all'))
    if remove:
        menu.append(Action('Remove rule', items=tuple(remove)))
    return Action('Rules', items=tuple(menu))


def online_choices(sources, address, results):
    existing = {source['url']: key for key, source in sources.items()}
    assigned = blocklists.assigned(sources, address)
    for provider, label, key, url, size in results:
        title = f'{provider} · {label}'
        key = existing.get(url, key)
        if size > blocklists.MAX_BYTES:
            yield Action(title+' · too large', note=f'This list exceeds the {blocklists.MAX_BYTES >> 20} MiB download limit.')
        elif key in sources and sources[key]['url'] != url:
            yield Action(title+' · ID in use', note='Use Add custom URL with a different ID.\n'+url)
        elif key in assigned:
            yield Action(title+' · already added', note='Already active on this device.\n'+url)
        else:
            extra = () if key in sources or key in blocklists.CATALOG else (url,)
            yield Action(title, ('policy','lists','add',address,key,*extra),
                         note=f'{provider} · {views.size(size) if size else "hosts / domains"} · daily refresh\n'+(url if not extra else ''))


def list_menu(sources, address):
    assigned = blocklists.assigned(sources, address)
    subscriptions = []
    for key in assigned:
        source = sources[key]
        updated = datetime.fromtimestamp(source['updated'])
        info = f"{source['url']}\n{source['count']:,} domains · updated {updated:%Y-%m-%d %H:%M}"
        subscriptions.append(Action(key, items=(
            Action('Remove', ('policy', 'lists', 'remove', address, key),
                   note=f'Remove {key} from this device?\n{info}'),
            Action('Refresh', ('policy', 'lists', 'update', key),
                   note=f'Refresh {key} for every subscribed device?\n{info}'),
        )))
    urls = {**blocklists.CATALOG, **{key: entry['url'] for key, entry in sources.items()}}
    presets = tuple(
        Action('Add '+key, ('policy', 'lists', 'add', address, key),
               note=url+'\nDNS domain and subdomain filtering. Refreshes daily.')
        for key, url in urls.items() if key not in assigned
    )
    return Action('Blacklists', items=(
        *subscriptions,
        Action('Add preset...', items=presets, note='All available presets are already assigned.'),
        Action('Search online', ('policy','lists','search',address)),
        Action('Add custom URL', ('policy','lists','add',address), 'New ID and HTTPS URL · domains or hosts'),
    ))


def diagnostic_menu(*, device, mac, client, host, ip, flow):
    tools = []

    def probe(title, tool, *args, prompt=''):
        tools.append(Action(title, ('diagnostics', tool, *args), prompt))

    if device:
        if client:
            probe('Ping', 'ping', client)
            probe('Neighbor / ARP', 'neighbors', client)
        if mac:
            probe('DHCP lease', 'lease', mac)
            probe('Check DNS policy', 'policy', mac, prompt='Domain to check against saved rules')
    else:
        if host:
            probe('Resolve hostname · Windows', 'dns', host)
            probe('DNS lookup · router', 'dns', host, 'router')
            if mac:
                probe('Check DNS policy', 'policy', mac, host)
            probe('WHOIS · registered domain', 'whois', host)
        if ip:
            probe('Ping', 'ping', ip)
            probe('Traceroute · Windows', 'trace', ip)
            probe('Reverse DNS lookup', 'ptr', ip)
            if IPv4Address(ip).is_global and not IPv4Address(ip).is_multicast:
                probe('WHOIS · IP network', 'whois', ip)
            probe('Route lookup', 'route', ip)
            if flow is None:
                probe('TCP connectivity · Windows', 'tcp', ip, prompt='TCP port')
            elif flow.get('proto') == 'TCP':
                probe('TCP connectivity · Windows', 'tcp', ip, str(flow['target']))
    return [Action('Diagnostics', items=tuple(tools))] if tools else []


def traffic_control(network, address):
    rate = ' '.join(network.saved_words('bandwidth', address)[3:])
    controls = []
    for title, op, prompt, current in (
        ('Bandwidth limit', 'limit', 'up=10M down=50M or off', rate),
        ('Priority', 'priority', 'high, normal or low', network.values('priority').get(address, 'normal')),
        ('Added latency', 'latency', 'Round trip · 1ms to 5000ms or off', network.values('latency').get(address)),
        ('Packet loss', 'loss', 'Each direction · 0.01% to 100% or off', network.values('loss').get(address)),
    ):
        controls.append(Action(f"{title:<20}{current or 'off'}", ('qos',op,address), prompt, current or ''))
    controls.append(Action('Reset traffic control', ('qos','reset',address),
                           note='Remove bandwidth, priority, latency and loss settings for this device?'))
    return Action('Traffic control', items=tuple(controls))


def shaping_details(feed, address):
    parts = store.read_resources(feed.scope.out, feed.wifi_sample, ('qos',)) if feed.wifi_sample else None
    if not parts:
        return []
    state = parts['qos']
    settings = []
    if rates := state['bytes_per_second'].get(address):
        settings.append(f"↑ {rates['up']*8/1e6:g}M ↓ {rates['down']*8/1e6:g}M")
    for field, suffix in (('priority',' priority'), ('latency_ms','ms RTT'), ('loss_percent','% loss')):
        if value := state.get(field, {}).get(address):
            settings.append(str(value)+suffix)
    lines = ['Traffic control  '+' · '.join(settings)] if settings else []
    drops = [direction.get(address, {}) for direction in state.get('drops', {}).values()]
    if any(drops):
        lines.append(f"Run drops  {sum(d.get('overflow',0) for d in drops)} queue · "
                     f"{sum(d.get('loss',0) for d in drops)} simulated")
    return lines


def menu(feed, path, row, paused, *, show_content=None):
    items = []
    content = [Action('Show content', callback=show_content)] if show_content else []
    if feed is None:
        return [Action('Show details', note='\n'.join(row['packet_details']))] + content
    scope, data = feed.scope, feed.data
    writable = router.can_start(feed.provider) and not feed.error
    live = writable and feed.state == 'RUNNING' and not paused
    if not path:
        return modules(feed, writable, live)
    owner, address = path[0]
    depth = len(path)
    mac = address if owner == 'mac' else None
    if not show_content and live and mac and not row.get('attempts'):
        watch = dict(mode='live', target=mac)
        if depth == 2:
            proto, slash, port = path[1].partition('/')
            if not slash:
                watch.update(service=path[1])
            elif proto in ('TCP', 'UDP'):
                watch.update(proto=proto.lower(), port=int(port))
            else:
                watch = None
        elif depth == 3:
            host, ip = path[2]
            if host:
                watch.update(host=host)
            else:
                watch.update(remote=(ip,))
        elif depth == 4:
            if row['proto'] in ('TCP', 'UDP'):
                watch.update(remote=(row['remote'],), proto=row['proto'].lower(),
                             port=int(row['target']), sport=int(row['port']))
            else:
                watch = None
        if watch:
            items.append(Action('Inspect live', inspection=watch))
            content.append(Action('Show content', inspection=dict(watch, preview=True)))
    if row.get('packet_details'):
        details = row['packet_details']
    elif row.get('response_rule'):
        details = [f"Rule  {row['response_rule']}", f"{row['client']}:{row['port']} → {row['remote']}:{row['target']}"]
    elif row.get('attempts'):
        details = [f"Blocked  {row['service']}", f"Source   {row['client']}",
                   f"Target   {row['remote']}:{row['target']}",
                   f"Reason   {row['blocked']}", f"Logged attempts  {row['attempts']}",
                   f"Last seen  {datetime.fromtimestamp(row['last_seen']):%H:%M:%S}"]
    elif depth == 4:
        if live and not row.get('ended') and not row.get('blocked'):
            items.append(Action('Delete connection state', (
                'conntrack', 'kill', row['client'], row['proto'].lower(), str(row['port']),
                row['remote'], str(row['target'])), note='Deletes one tracking entry. The client can reconnect.'))
        if row.get('ended'):
            row = dict(row, ended=datetime.fromtimestamp(row['ended']).isoformat(timespec='seconds'))
        details = views.details(data, 'sessions', row)
    elif depth == 1:
        original = next((r for r in data['clients'] if reports.tree_owner(r) == path[0]), None)
        details = views.details(data, 'clients', original) if original else [f'Device  {address}', 'No current lease.']
    else:
        details = [f"Device   {address}", f"Tracked  {row['flows']}    Recently ended  {row['ended_count']}",
                   f"Download {views.size(row['down'])}    Upload {views.size(row['up'])}"]
        for flow in data['sessions']:
            if reports.tree_owner(flow) == path[0] and reports.destination(flow)[:depth-1] == path[1:]:
                details.append(f"{flow['proto']} {flow['remote']}:{flow['target']}   {views.attribution(flow)}")
    if depth == 1 and mac:
        details.extend(shaping_details(feed, mac))
    if row.get('blocked') and not row.get('attempts') and depth < 4:
        details.append('Denied by  '+row['blocked'])
    info = Action('Show details', note='\n'.join(details), history_mac=mac if depth == 1 else '')
    display = [info] + content
    if depth == 1 and mac and not row.get('client'):
        return items + display
    host = path[2][0] if depth >= 3 else ''
    if depth == 2 and '/' not in path[1]:
        host = path[1]
    remote = path[2][1] if depth >= 3 and path[2][1] != 'DNS' else ''
    if writable and depth >= 3:
        if row.get('hold_id'):
            items.append(Action('Release response', ('policy', 'forward', row['hold_id'])))
        for name in row.get('static_rules', ()):
            items.append(Action('Remove static response '+name, ('policy', 'respond', 'remove', name)))
    diagnostics = diagnostic_menu(device=depth == 1, mac=mac, client=row.get('client'),
                                  host=host, ip=remote if ':' not in remote else '', flow=row if depth == 4 else None)
    if depth == 1:
        items[:0] = display
    if not mac or not writable:
        return items + ([] if depth == 1 else display) + diagnostics

    network = Network.load(scope.config/'network.conf')
    rules = network.device_blocks(mac)
    file = scope.config/'policy.conf'
    profiles = policy.load(scope, create=False) if file.exists() else {}
    profile = profiles.get(policy.profile_for(profiles, mac), {})
    personal = len(profile.get('devices', [])) <= 1
    blocks = profile.get('block', [])

    def rule(label, ip='', proto='', port=''):
        name = firewall.deny_name(mac, ip, proto, port)
        if name in rules:
            items.append(Action('Unblock ' + label, ('firewall', 'rule', 'remove', name)))
            return
        args = ['firewall', 'rule', 'add', name, 'drop', 'mac='+mac]
        if ip:
            args.append('dst='+ip)
        if proto:
            args.append('proto='+proto)
        if port:
            args.append('dport='+port)
        items.append(Action('Block ' + label, tuple(args), 'dst=IP  proto=tcp|udp|icmp  dport=PORT  or all',
                            ' '.join(args[6:]) or 'all', review=True))

    def block_domain(host):
        if not personal or '.' not in host or host.split('.')[-1].isdigit():
            return
        try:
            host = policy.pattern(host)
        except ValueError:
            return
        existing = blocking_domain(host, blocks)
        if existing:
            items.append(Action('Unblock '+existing, ('policy', 'unblock', mac, existing)))
        else:
            items.append(Action('Block domain via DNS', ('policy', 'block', mac, host),
                                'Domain + children · *.example.org · *-mtalk.google.com', host, review=True))

    if depth > 1 and row.get('blocked'):
        reason = row['blocked']
        if reason in rules:
            items.append(Action('Unblock '+(rules[reason] or 'outbound internet'),
                                ('firewall', 'rule', 'remove', reason)))
        elif row.get('attempts') and row.get('managed') and (words := network.saved_words('firewall', reason)):
            saved = ' '.join(words)
            if words[4:5] == ['drop']:
                items.append(Action('Remove firewall rule '+reason, ('firewall', 'rule', 'remove', reason),
                                    note='Removes the entire rule for all matching devices.\n'+saved))
        elif personal and reason in blocks:
            block_domain(reason)
        return items + display + diagnostics
    if depth == 1:
        items.append(Action('Rename device', ('device', 'rename', mac), 'Display name or - to clear',
                            scope.device_names().get(mac, '')))
        ip = row.get('client')
        pool = scope.backend.POOL
        leased = live and ip and row.get('expires') is not None and pool[0] <= IPv4Address(ip) <= pool[1]
        if leased:
            held = row.get('held')
            items.append(Action('Release replies' if held else 'Hold replies for 30 seconds',
                                ('firewall', 'release' if held else 'hold', ip)))
        rule('outbound internet')
        items.append(Action('', separator=True))
        settings = [traffic_control(network, mac)]
        if mac in network.values('dhcp'):
            settings.append(Action('Remove DHCP reservation', ('dhcp', 'unreserve', mac)))
        elif leased:
            settings.append(Action('Reserve current IP', ('dhcp', 'reserve', mac, ip)))
        if personal:
            settings.append(Action('Offline schedule', ('policy', 'schedule', mac),
                                'Daily HH:MM-HH:MM or off', profile.get('offline', '')))
        protocols = []
        for proto in ('udp', 'tcp', 'icmp'):
            rule(proto.upper()+' on all hosts', proto=proto)
            protocols.append(items.pop())
        sources = blocklists.load(scope)
        blacklists = list_menu(sources, mac)
        items.append(device_rules(network, profiles, sources, mac, row))
        items.append(blacklists)
        items.append(Action('Protocol rules', items=tuple(protocols)))
        items.extend(settings)
    elif depth == 2:
        if '/' in path[1]:
            proto, port = path[1].split('/')
            rule(path[1]+' on all hosts', proto=proto.lower(), port=port)
        else:
            block_domain(path[1])
    elif depth == 3:
        host, ip = path[2]
        block_domain(host)
        rule('IP '+ip, ip)
    else:
        rule(f"{row['proto']} {row['remote']}:{row['target']}", row['remote'], row['proto'].lower(), str(row['target']))
    if depth >= 2 and not row.get('hold_id') and not row.get('static_rules'):
        if depth < 4 and (host or remote):
            items.append(Action('Hold HTTP response', ('policy', 'hold'), 'Enter the exact HTTP URL and optional --method'))
        if depth == 4 and row['proto'] in ('TCP', 'UDP'):
            items.append(Action('Hold '+row['proto']+' response', ('policy', 'hold', '--address', row['remote'],
                                '--protocol', row['proto'], '--port', str(row['target']))))
    if not personal and depth < 4:
        info.note += f'\nShared profile. Edit {file} to change DNS blocks or offline hours.'
    if depth != 1:
        items.extend(display)
    return items + diagnostics

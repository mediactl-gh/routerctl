"""Plain-text formatting shared by command output and interactive views."""
import json
from pathlib import Path
import shutil
from core.http import decode_content
from traffic.reports import TRAFFIC
from datetime import datetime, timedelta
import time

from traffic.correlation import hostname
from traffic.store import state_label
from core.tls import CIPHERS, EXTENSIONS, SIGNATURES, group_name, is_grease, cipher_name
from traffic.payload import LIMIT


def status(data):
    state = state_label(data)
    lines = [f"  ROUTER    {state}"]
    if state == 'STALE':
        lines.append(f"  Last update {int(time.time()-data['timestamp'])}s ago · live counters unavailable")
        return '\n'.join(lines)
    if state == 'RUNNING' and 'router' not in data:
        return lines[0]+'  ·  Waiting for a router sample'
    if state != 'RUNNING':
        return lines[0]
    router = data['router']
    lines[0] += f"  up {timedelta(seconds=int(router['uptime']))}"
    lines.append(f"  SAMPLE    #{data.get('sample','—')}  {data['sample_age_seconds']}s ago"
                 f"  ·  interval {data.get('sample_seconds',2)}s")
    flow = data['flow_summary']
    servers = ', '.join(s.removeprefix('server=') for s in router.get('dns_servers', []))
    route = data.get('route')
    gateway = next((r for r in route.splitlines() if r.startswith('default ')),
                   'No default route') if route else 'Unavailable'
    service = router['dns_dhcp'].upper()
    rules = router['firewall_policy']
    rates = 'Waiting for counters'
    if 'rates' in data:
        up, down = data['rates']
        rates = f"↑ {size(up)}/s  ↓ {size(down)}/s"
    lists = f"  Lists {data['lists']}" if data.get('lists') else ''
    lines.extend([
        f"  WAN       {' '.join(data.get('wan','').split()) or router['wan'].upper()}",
        f"  LAN       {' '.join(data.get('lan','').split()) or 'Unavailable'}",
        f"  ROUTE     {gateway}",
        f"  DHCP      {service}  Leases {data['leases']}",
        f"  DNS       {service}{lists}" + (f"  Upstream {servers}" if servers else ''),
        f"  FLOWS     {data['flows']}  Client IPs {flow['clients']}  TCP {flow['tcp']}  UDP {flow['udp']}"
        f"  No reply {flow['no_reply']}",
        f"  FIREWALL  Defaults  input {rules['input']}  forward {rules['forward']}  Held {len(router['held'])}",
        f"  POLICY    Profiles {data['profiles']}",
        f"  TRAFFIC   {rates}",
    ])
    if total := router.get('forwarded'):
        lines.append(f"  FORWARDED ↑ {size(total['up'])}  ↓ {size(total['down'])}")
    shaping = data.get('shaping') or {}
    if any(value for key,value in shaping.items() if key != 'drops'):
        lines.append(f"  QOS       Limits {len(shaping.get('bytes_per_second',{}))}"
                     f"  Priorities {len(shaping.get('priority',{}))}"
                     f"  Latency {len(shaping.get('latency_ms',{}))}  Loss {len(shaping.get('loss_percent',{}))}")
    lines.append(f"  INSPECT   {data['inspection']['state'].capitalize()}")
    report = data['inspection']
    if report.get('dropped') or report.get('errors'):
        lines[-1] += f"  Drops {report.get('dropped',0)}  Errors {report.get('errors',0)}"
    return '\n'.join(lines)


def inspection_status(data):
    report=data.get('inspection',{})
    state=report.get('state','unavailable')
    if state!='enabled':return 'Packet details '+state
    features=[name for name in ('timing','packets','tls','quic','http','history') if report.get(name)]
    misses=''.join(f"  {p.upper()} misses {report.get('incomplete_'+p,0)}" for p in ('tls','http') if report.get(p))
    return (f"Inspection {','.join(features)}  drops {report.get('dropped',0)}  evicted {report.get('evicted',0)}"
            f"  errors {report.get('errors',0)}{misses}")

def dns_path(answer, remote):
    return ' → '.join(filter(None, (answer['name'], answer.get('canonical'), remote)))


def attribution(row):
    source = row['evidence']
    if source == 'DNS' and len(row.get('dns', ())) == 1:
        return 'DNS  ·  ' + dns_path(row['dns'][0], row['remote'])
    return f"{source}  ·  {row['service']}"


def investigation(feed, target):
    rows = feed.investigate(target)
    lines = [f'{target}  ·  observed on {feed.scope.id}']
    if not rows:
        lines.append('No local observations in current or recent connections.')
    for row in rows:
        stamp = datetime.fromtimestamp(row['seen']).strftime('%H:%M:%S')
        lines += ['', f"{stamp}  {row['client']}  {row['mac'] or ''}",
                  f"{row['proto']}  {row['remote']}:{row['port']}  {row['host']}  ({row['evidence']})"]
        if row['policy']:
            lines.append('DNS rule  '+row['policy'])
        if row['blocked']:
            lines.append('Denied by  '+row['blocked'])
    return '\n'.join(lines)


def packet_trace(row):
    lines = ['Last sampled packets · time since opening', '    ms      IP bytes   payload bytes   TCP flags']
    for elapsed, up, size, length, flags in row.get('packet_trace', ()):
        bits = ' '.join(s for bit,s in ((1,'FIN'),(2,'SYN'),(4,'RST'),(8,'PSH'),(16,'ACK')) if flags & bit)
        lines.append(f"{elapsed:8.1f} {'↑' if up else '↓'} {size:7} {length:12}   {bits}")
    if len(lines) == 2:
        lines.append('No packet samples retained. Check inspection settings and client filters.')
    return '\n'.join(lines)


def block_reason(reason):
    if reason.startswith('deny-'):
        fields = reason.split('-', 2)
        if len(fields[1]) == 12 and all(c in '0123456789abcdef' for c in fields[1]):
            return fields[2].replace('_','.').replace('-', ' ') if len(fields) == 3 else 'outbound'
    return reason.removeprefix('List: ')


def details(data,page,r):
    lines=[f"Device       {r['client']}   {r.get('mac') or ''}",
           f"Observed     {r['up']:,} bytes up    {r['down']:,} down (conntrack)"]
    if 'up_Bps' in r and 'down_Bps' in r:
        label='Last rate' if 'ended' in r else 'Rate'
        lines.append(f"{label:<13}{size(r['up_Bps'])}/s up    {size(r['down_Bps'])}/s down")
    def local(t):
        return datetime.fromtimestamp(t).strftime('%Y-%m-%d %H:%M:%S')
    if page=='sessions':
        lines.extend([f"Connection   #{r.get('id','-')}   {r['proto']}   {r['state']}   observed {r['observed_s']}s",
                      f"Endpoints    {r['client']}:{r['port']} -> {r['remote']}:{r['target']}",
                      f"NAT          {r['translated']}",
                      f"Packets      {r['up_packets']} up    {r['down_packets']} down (observed)",
                      f"Destination  {r['service']}   ({r['evidence']})"])
        if r.get('blocked'):
            lines.append('Denied by    '+r['blocked'])
        if r.get('ended'):lines.append('Ended        '+r['ended'])
        for a in r.get('dns',[]):
            lines.append(f"DNS          {dns_path(a, r['remote'])}   {local(a['at'])}   query {a['query']}")
        facts=r.get('inspection',{})
        if not facts:
            state=data.get('inspection',{}).get('state','unavailable')
            reason='not retained' if 'ended' in r else 'no sample' if state=='enabled' else state
            lines.append('Packet details  '+reason)
        else:lines.extend(['','Packet details'])
        for key,label in [('tcp_syn_ack_ms','SYN/SYN-ACK'),('udp_first_reply_ms','UDP reply')]:
            if key in facts:lines.append(f"{label:<13}{facts[key]} ms")
        if 'tcp_reset_from' in facts:lines.append('TCP reset    from '+facts['tcp_reset_from'])
        for direction,stats in facts.get('packets',{}).items():
            flags=''.join(f'  {k.upper()} {stats[k]}' for k in ('syn','ack','fin','rst') if stats.get(k))
            lines.append(f"Sample {direction:<5} {stats['count']} packets, IP size {stats['min_bytes']}-{stats['max_bytes']} B{flags}")
            if stats.get('repeated_ranges'):
                lines.append(f"             {stats['repeated_ranges']} repeated TCP data ranges")
        tls=facts.get('tls',{})
        if tls.get('sni'):lines.append('TLS SNI      '+tls['sni'])
        if tls.get('versions'):lines.append('TLS offered  '+', '.join(tls['versions']))
        if tls.get('alpn'):lines.append('ALPN offered '+', '.join(tls['alpn']))
        if tls.get('selected_version'):lines.append('TLS selected '+tls['selected_version'])
        if tls.get('selected_alpn'):lines.append('ALPN selected '+tls['selected_alpn'])
        if 'selected_cipher' in tls:lines.append('Cipher       '+cipher_name(tls['selected_cipher']))
        if tls.get('ja3'):lines.append('JA3          '+tls['ja3'])
        if tls.get('ja4'):lines.append('JA4          '+tls['ja4'])
        if tls.get('ech_extension'):lines.append('ECH extension present. The visible name may be public only.')
        if facts.get('quic_initial'):lines.append('QUIC Initial '+facts['quic_initial'])
        http=facts.get('http',{})
        for field,label in (('method','HTTP method'),('host','HTTP host'),('status','HTTP status'),('content_type','Content type')):
            if field in http:lines.append(f"{label:<13}{http[field]}")
        if 'conversation' in r and 'ended' not in r:
            related=[s for s in data['sessions'] if s['client']==r['client'] and s.get('mac')==r.get('mac')
                     and s.get('conversation')==r['conversation'] and s.get('id')!=r['id']]
            if related:
                lines.extend(['','Related connections (same DNS lookup)'])
                for s in related:
                    lines.append(f"#{s['id']}  {s['proto']} {s['port']} -> {s['remote']}:{s['target']}  {s['state']}")
        return lines
    flows=data.get('sessions',[])
    if page=='clients' and r['mac']!='-':
        flows=[s for s in flows if s.get('mac')==r['mac']]
    else:
        flows=[s for s in flows if s['client']==r['client'] and (page!='clients' or not s.get('mac'))]
    if page=='clients':
        expiry = local(r['expires']) if r['expires'] else 'Unlimited' if r['expires']==0 else 'Unknown'
        sites = {hostname(f) for f in flows if hostname(f)}
        return [
            f"Name           {r['name']}    {r['mac']}",
            f"Address        {r['client']}    Neighbor  {r['neighbor']}",
            f"Lease ends     {expiry}",
            f"Access         {r.get('access') or 'unknown'}    Profile  {r.get('profile') or '—'}",
            f"Offline        {r.get('offline') or '—'}    Replies held  {'yes' if r['held'] else 'no'}",
            f"DNS            {r.get('blocked_domains',0)} patterns    Lists  {', '.join(r.get('lists', [])) or '—'}",
            '',
            'Current recording',
            f"Traffic        ↓ {size(r['down'])}    ↑ {size(r['up'])}",
            f"Rate           ↓ {size(r['down_Bps'])}/s    ↑ {size(r['up_Bps'])}/s",
            f"Tracked        {len(flows)} flows    {len(sites)} named hosts",
            f"DNS denials    {r.get('denied_today') if r.get('denied_today') is not None else '—'} today in this run",
        ]
    elif page=='groups':
        lines.append(f"Destination  {r['service']}   {r['evidence']}")
        flows=[s for s in flows if all(s[k]==r[k] for k in ('service','target','evidence'))]
    else:
        lines.append(f"DNS          {r['name']}   query {r['query']}")
        flows=[s for s in flows if s.get('id') in r['sessions']]
    lines.extend(['',f"Connections ({len(flows)})"])
    for s in flows:
        lines.append(f"#{s.get('id','-')}  {s['proto']} {s['client']}:{s['port']} -> {s['remote']}:{s['target']}  "
                     f"{size(s['up'])} up  {size(s['down'])} down  {s['service']}")
    return lines

def size(n):
    for unit in ('B','K','M','G','T'):
        if n<1024 or unit=='T':return (f'{n:.0f}' if unit=='B' else f'{n:.1f}')+unit
        n/=1024

def report(view, data, rows, args):
    if args.json or view == 'all':
        return json.dumps(rows, indent=2)
    if view == 'tree':
        return format_tree(rows, args.level)
    if not rows and (view not in TRAFFIC or args.details):
        return 'No matching rows.'
    if view == 'sites':
        return '\n'.join(map(format_site, rows))
    if view == 'policy':
        return '\n'.join(f"{r['timestamp']} {r['message']}" for r in rows)
    page = 'sessions' if view == 'ended' else TRAFFIC[view]
    if args.details:
        return '\n\n'.join('\n'.join(details(data, page, row)) for row in rows)
    if view == 'ended':
        return '\n'.join(f"{r['ended']} {r['client']}:{r['port']} {r['proto']} "
                         f"{r['remote']}:{r['target']} {r['service']}" for r in rows)
    header, lines = format_table(rows, page, shutil.get_terminal_size().columns-1)
    return '\n'.join([header, *(lines or ['No matching rows.'])])


def format_table(rows,page,width):
    if page=='conversations':
        return 'CLIENT          DOMAIN                   FLOWS PEERS     UP   DOWN QUERY',[
            f"{r['client']:<15} {r['name']:<24.24} {r['flows']:>5} {len(r['peers']):>5} {size(r['up']):>6} {size(r['down']):>6} {r['query']}" for r in rows]
    if page=='clients':
        columns=[('CLIENT','client',15),('DEVICE','name',13),('PROFILE','profile',11),
                 ('ACCESS','access',11),('DENIED','denied_today',6)]
        if width>=76:columns.extend([('UP/s','up_Bps',7),('DOWN/s','down_Bps',7)])
        if width>=85:columns.append(('BUSY/ALL','count',8))
        if width>=104:columns.append(('MAC','mac',17))
        if width>=114:columns.append(('NEIGHBOR','neighbor',9))
        if width>=130:columns.extend([('UP','up',7),('DOWN','down',7)])
        def cells(r):
            for title,key,n in columns:
                if r is None:value=title
                elif key=='count':value=f"{r['moving']}/{r['flows']}"
                elif key in ('up_Bps','down_Bps','up','down'):value=size(r[key])
                else:value=r.get(key)
                yield str(value if value is not None else '-')[:n].ljust(n)
        return ' '.join(cells(None)),[' '.join(cells(r)) for r in rows]
    timing=page=='sessions' and any(r.get('inspection') for r in rows)
    label='DESTINATION'
    wide=width>=100
    extra='  STATE' if page=='sessions' else ''
    w=max(12,width-(78 if wide else 52)-(10 if timing else 0))
    title=f"{'CLIENT':<15} {label:<{w}} {'UP/s':>7} {'DOWN/s':>7}  "+('TRANSPORT' if page=='sessions' else 'BUSY/ALL ')
    if timing:title+='  REPLY ms'
    if wide:title+=f"  {'UP':>6} {'DOWN':>6}{extra}"
    output=[]
    for r in rows:
        name=r.get('service',r.get('name','-'))
        if page=='sessions':name+=':'+str(r['target'])
        if page=='groups':name+=' '+str(r['target'])
        if len(name)>w:name=name[:w-1]+'…'
        detail=(r['proto']+'/'+str(r['port'])) if page=='sessions' else f"{r['moving']}/{r['flows']}"
        line=f"{r['client']:<15} {name:<{w}} {size(r['up_Bps']):>7} {size(r['down_Bps']):>7}  {detail:<9}"
        if timing:
            facts=r.get('inspection',{})
            line+=f"  {facts.get('tcp_syn_ack_ms',facts.get('udp_first_reply_ms','-')):>8}"
        if wide:
            line+=f"  {size(r['up']):>6} {size(r['down']):>6}"
            if page=='sessions':line+=f"  {r['state']}"
        output.append(line)
    return title,output


def format_tree(devices, level):
    if not devices:
        return 'No matching devices or connections.'

    title = ('DEVICE', 'DEVICE / TARGET', 'DEVICE / TARGET / SOURCE')[level-1]
    width = max(24, *(len(', '.join(branch['addresses'])) for branch in devices),
                *(len(r['remote']) + 2 for b in devices if level > 1 for r in b['destinations']))
    lines = [f"{title:<{width}} {'UP':>7} {'DOWN':>7} {'LIVE':>5} {'ENDED':>5}  NAME" +
             (' / STATE' if level == 3 else '')]

    def add(label, totals, name, live='', ended=''):
        lines.append(f"{label:<{width}} {size(totals['up']):>7} {size(totals['down']):>7} "
                     f"{live:>5} {ended:>5}  {name}".rstrip())

    for branch in devices:
        device = branch['device'] or {}
        name = device.get('name')
        if not name or name == '-':
            name = branch['mac'] or 'Unattributed'
        addresses = ', '.join(branch['addresses'])
        add(addresses, device or branch['usage'], name, branch['usage']['tracked'], branch['recent_ended'])
        if level == 1:
            continue
        for remote in branch['destinations']:
            rows = remote['sessions'] or remote['ended']
            names = {hostname(row) for row in rows} - {''}
            name = next(iter(names)) if len(names) == 1 else f'{len(names)} names' if names else ''
            add('  ' + remote['remote'], remote['usage'], '' if name == remote['remote'] else name,
                remote['usage']['tracked'], len(remote['ended']))
            if level == 3:
                for row in (*remote['sessions'], *remote['ended']):
                    label = f"    {row['proto']} {row['port']}"
                    state = 'ended' if row.get('ended') else row['state']
                    add(label, row, f"{row['remote']}:{row['target']}  {state}")
    return '\n'.join(lines)


def format_site(row):
    prefix = datetime.fromisoformat(row['timestamp']).astimezone().strftime('%H:%M:%S')
    src, kind = row['client'], row['event']
    if kind == 'DNS':
        return f"{prefix}  {src:<15} DNS     {row['name']} ({row['family']})"
    label = ', '.join(row['names']) or 'no DNS match'
    direction = {'FLOW': '->', 'REPLY': '<-', 'HOLD': 'X-'}[kind]
    return (f"{prefix}  {src}:{row['port']}  {kind:<6} {direction} "
            f"{row['remote']}:{row['target']} {row['proto']}  [{label}]")


def hello_details(facts):
    def names(values, name):
        return ', '.join('GREASE' if is_grease(v) else name(v) for v in values) or '-'

    if 'ja3' in facts:
        lines = ['ClientHello', 'Server name  '+facts.get('sni', '-'),
                 'ALPN offered  '+(', '.join(facts.get('alpn', [])) or '-'),
                 'TLS offered  '+', '.join(facts['versions']),
                 'Supported groups  '+names(facts['groups'], group_name),
                 'Key shares  '+names(facts['key_shares'], group_name),
                 'Signatures  '+names(facts['signature_algorithms'], lambda v: SIGNATURES.get(v, f'0x{v:04x}')),
                 'ECH extension  '+('Present (visible name may be public)' if facts['ech_extension'] else 'Absent'),
                 'PSK extension  '+('Present' if facts['psk'] else 'Absent'),
                 '', 'JA3  '+facts['ja3'], 'JA4  '+facts['ja4']]
    elif facts.get('hello_retry_request'):
        lines = ['HelloRetryRequest']
    else:
        lines = ['ServerHello', 'Selected TLS  '+facts['selected_version'],
                 'Cipher  '+cipher_name(facts['selected_cipher'])]
        if 'selected_alpn' in facts:
            lines.append('ALPN selected  '+facts['selected_alpn'])
        if facts['psk_selected']:
            lines.append('Pre-shared key selected')
    if 'key_share' in facts:
        lines.append('Key share  '+group_name(facts['key_share']))
    for key, title, labels in [('cipher_suites','Cipher suites',CIPHERS), ('extensions','Extensions',EXTENSIONS)]:
        if key in facts:
            lines.extend(['', f'{title} ({len(facts[key])})'])
            for code in facts[key]:
                label = 'GREASE' if is_grease(code) else labels.get(code, '')
                lines.append(f'  0x{code:04x}  {label}'.rstrip())
    return '\n'.join(lines)


def ascii_bytes(data):
    return ''.join(chr(b) if 32 <= b < 127 else '.' for b in data)


def body_text(body):
    prefix, data = decode_content(body, LIMIT)
    if data.lstrip().startswith((b'{', b'[')):
        try:
            data = json.dumps(json.loads(data), indent=2, ensure_ascii=False).encode()[:LIMIT]
        except (ValueError, RecursionError):
            pass
    return (prefix+data).decode('utf8', 'replace')


def describe_event(event):
    if event.setup:
        return '\n'.join([event.title, *(f"{k.replace('_',' ').capitalize()}  {v}"
                         for k,v in event.setup.items() if k not in ('protocol','message'))])
    if event.tls:
        return hello_details(event.tls)
    if event.details:
        return event.details
    if event.encrypted:
        return ascii_bytes(event.body)
    if event.protocol in ('TLS', 'DNS'):
        return event.title
    if not event.body:
        return 'No message body.'
    text = body_text(event.body)
    if event.protocol.startswith('HTTP') or (text.count('\ufffd') < len(text)*.05 and
            sum(c.isprintable() or c.isspace() for c in text) >= .9*len(text)):
        return text
    return ascii_bytes(event.body)


def capture_receipt(path, count, duration):
    return (f'Saved {count} packets · {path.stat().st_size/1024:.1f} KiB · {duration:.1f}s · includes hidden traffic',
            path.relative_to(Path(__file__).resolve().parents[2]).as_posix())


def exchange_label(exchange):
    request, r = exchange.first, exchange.response
    kind = exchange.outcome
    if kind == 'lease':
        return ' \u2192 '.join([*(e.title.split()[0] for e in exchange.events[:-1]), r.title])
    if kind == 'dns':
        return r.title.removeprefix('DNS ')
    if kind == 'hello':
        selected = []
        if r.tls.get('hello_retry_request'):
            selected.append('HelloRetryRequest')
        if 'selected_version' in r.tls:
            selected.append('TLS '+r.tls['selected_version'])
            selected.append(cipher_name(r.tls['selected_cipher']).removeprefix('TLS_'))
        if 'selected_alpn' in r.tls:
            selected.append(r.tls['selected_alpn'])
        return ' \u00b7 '.join(selected) or 'ServerHello'
    if kind == 'encrypted':
        return f'Encrypted \u00b7 {len(exchange.events)} records'
    if kind == 'quic':
        return request.title+' \u00b7 Reply'
    if kind == 'multiplexed':
        return request.title+' \u00b7 '+r.title.split('  ')[-1]
    if kind == 'http':
        return request.title.rsplit(' HTTP/', 1)[0]+' \u00b7 '+r.status
    return {'connected':'Connected', 'reset':'Reset \u00b7 RST', 'syn_ack':'SYN ACK'}.get(kind, request.title)


def exchange_summary(exchange):
    text = exchange_label(exchange)
    if exchange.blocked and exchange.first.source != 'Blocked':
        text = 'BLOCKED · '+text
    if exchange.elapsed_ms is not None:
        text += f' · {exchange.elapsed_ms:g} ms'
    return text


def timeline(item):
    rows = sorted((e for key in ('Wi-Fi','DHCP','ARP','checks') for e in item.get(key, ())),
                  key=lambda e: e['timestamp'])
    lines = []
    day = None
    for event in rows:
        stamp = datetime.fromtimestamp(event['timestamp'])
        if stamp.date() != day:
            day = stamp.date()
            lines.append(str(day))
        arrow = '↑' if event['up'] else '↓'
        elapsed = f" · {event['elapsed_ms']:g} ms" if 'elapsed_ms' in event else ''
        lines.append(f"{stamp:%H:%M:%S}.{stamp.microsecond//1000:03} {arrow} {event['protocol']:<4} {event['message']}{elapsed}")
        if event.get('gateway') or event.get('dns'):
            lines.append(f"              Gateway {event.get('gateway','—')}   DNS {event.get('dns','—')}")
    hello = item.get('hello')
    if hello:
        peer = hello['stream'][3] if hello.get('ech_extension') else hello.get('sni') or hello['stream'][3]
        lines.extend(['', 'Latest TLS handshake · '+peer,
                      'JA3  '+hello['ja3'], 'JA4  '+hello['ja4']])
        if hello.get('alpn'):
            lines.append('ALPN offered  '+', '.join(hello['alpn']))
        if 'selected_cipher' in hello:
            lines.append('TLS '+hello['selected_version']+'  '+cipher_name(hello['selected_cipher']))
    return lines


def device_history(summary):
    current, skipped = summary['current'], summary['skipped']
    lines = []
    events = timeline(current)
    if events:
        lines.extend(['', 'Connection timeline · current recording', *events])
    lines.extend(['', 'Retained history · same MAC'])
    if summary['count']:
        first = datetime.fromtimestamp(summary['first'])
        last = datetime.fromtimestamp(summary['last'])
        count, sites = summary['count'], summary['sites']
        lines.extend([f'First sample   {first:%Y-%m-%d %H:%M:%S}', f'Last sample    {last:%Y-%m-%d %H:%M:%S}',
                      f'Recordings     {count}    Identified sites  {sites:,}'])
        if not events:
            latest = summary['latest']
            if events := timeline(latest):
                lines.extend(['', 'Connection timeline · latest available recording', *events])
    else:
        lines.append('No retained samples for this address.')
    if skipped:
        lines.append(f'Incomplete history · skipped {skipped} recording(s)')
    return '\n'.join(lines)


def describe_settings(values):
    return ' '.join(f'{key}={str(value).lower()}' for key, value in values.items())


def exchange_report(exchange):
    """Keep the CLI result label compatible with existing JSON consumers."""
    report = exchange.report()
    report.pop('outcome')
    report['result'] = exchange_summary(exchange)
    return report

"""Interactive and one-shot RouterCTL console."""
import argparse, json, os, re, shlex, shutil, subprocess, sys, time
from datetime import datetime
from ipaddress import IPv4Address
from textwrap import fill, wrap

# Select the router before importing modules with per-router paths.
if __name__ == '__main__' and sys.argv[1:2] in (['--router'], ['--archive']):
    if len(sys.argv) < 3:
        raise SystemExit(f'Use {sys.argv[1]} ID [COMMAND]')
    os.environ.pop('ROUTERCTL_ROUTER', None)
    os.environ.pop('ROUTERCTL_ARCHIVE', None)
    os.environ['ROUTERCTL_' + sys.argv[1][2:].upper()] = sys.argv[2]
    del sys.argv[1:3]

try:
    from app.router import SRC, OUT, CURRENT, Scope, scopes
    if __name__ == '__main__':
        CURRENT.binding  # Reject missing routers and archives before dispatch.
except (ValueError, OSError) as exc:
    raise SystemExit(str(exc)) from exc

from app import blocklists, diagnostics, policy, respond, router
from traffic.replay import traffic_reports
from traffic.reports import TRAFFIC
from traffic import config, logs, store
from tui import views  # Plain text only. Interactive views load on demand.

BANNER = (
    '█████▄  ▄████▄  ██  ██  ██████  ██████  █████▄  ▄█████  ██████  ██',
    '██  ██  ██  ██  ██  ██    ██    ██      ██  ██  ██        ██    ██',
    '█████▀  ██  ██  ██  ██    ██    █████   █████▀  ██        ██    ██',
    '██ ▀█▄  ██  ██  ██  ██    ██    ██      ██ ▀█▄  ██        ██    ██',
    '██  ██  ▀████▀  ▀████▀    ██    ██████  ██  ██  ▀█████    ██    ██████',
)
DESCRIPTION = 'CLI first Router and Home Network Security'
HINT = 'Type help for commands, start to run the router, or admin for the live console.'
VIEWS = (*TRAFFIC, 'tree', 'sites', 'ended', 'policy', 'all')
DEVICE_HELP = 'device show | device rename MAC NAME   (use - to clear the display name)'
OPERATIONS = {
    'router': ('list', 'add'),
    'device': ('show', 'rename'),
    'policy': (*router.OPS['policy'], *policy.EDITS, 'lists', 'hold', 'respond', 'forward'),
    'traffic': (*VIEWS, 'search'),
    'diagnostics': (*diagnostics.TOOLS, 'last'),
    'inspection': ('live', 'open', 'proxy', 'retention', 'status', *router.INSPECTION_OPS),
    'recording': ('show', 'set', 'sample', 'note', 'archive'),
    'logs': tuple(logs.SOURCES),
}
SECTIONS = {
    'CORE': {k: ' | '.join(v) for k, v in router.NETWORK_OPS.items()},
    'APPLICATION': {k: ' | '.join(v) for k, v in OPERATIONS.items()},
    '': {
        'start': 'Start the selected router',
        'stop': 'Stop the selected router',
        'status': 'Show network and traffic overview',
        'live': 'Open the live Inspect view',
        'admin': 'Open the live network console',
    },
}
SECTIONS['CORE']['wifi'] = 'show | rename | password'
COMMANDS = {k:v for section in SECTIONS.values() for k,v in section.items()}
COMMANDS.update(help='Show commands or help COMMAND', clear='Clear the terminal', exit='Leave the router running')
OFFLINE = {
    'router': COMMANDS['router'],
    'traffic': COMMANDS['traffic'],
    'inspection': 'open | status',
    'recording': COMMANDS['recording'],
    'logs': COMMANDS['logs'],
    'status': 'Show the selected archive [--json]',
    'admin': 'Browse recorded traffic',
}


def show_providers():
    network = CURRENT.backend
    if CURRENT.archive:
        print(f'  Archive {CURRENT.id} · Offline recordings only')
        return
    print(f'  {CURRENT.id} · {CURRENT.provider}')
    print('  Router      Linux ARM64 guest in QEMU')
    print(f'  WAN         {network.WAN_IF} {network.WAN_ADDRESS}/{network.WAN.prefixlen} via QEMU user networking')
    print(f'  LAN         {network.LAN_IF} {network.LAN_ADDRESS}/{network.LAN.prefixlen} via Npcap')
    print('  Wi-Fi       ' + ('Windows Wi-Fi Direct' if Scope.manages_wifi(CURRENT.provider)
                            else 'External AP optional on dedicated Ethernet'))
    for role in ('dhcp', 'dns', 'routing', 'firewall', 'conntrack'):
        label = role.upper() if role in ('dns', 'dhcp') else role.capitalize()
        print(f"  {label:<12}{getattr(network, role).__name__.split('.')[-1]}")
    print('  NAT         Guest masquerade and QEMU user networking')
    print('  QoS         LinkQueue on the Windows host')


# Keep old scripts working without advertising duplicate commands.
ALIASES = {'investigate': 'diagnostics', 'observe': 'recording',
           'record': 'recording', 'archive': 'recording'}
SUBHELP = {('policy','lists'):'policy lists', ('dns','lists'):'policy lists',
           ('policy','respond'):'policy respond', ('recording','archive'):'recording'}


def show_help(name=None, operation=None):
    name = SUBHELP.get((name,operation), ALIASES.get(name,name))
    if name == 'providers':
        return show_providers()
    if name in ('policy lists', 'respond', 'policy respond'):
        return print('  '+(blocklists.HELP if name == 'policy lists' else respond.HELP))
    if name:
        if name not in COMMANDS:raise ValueError('Unknown command. Type help.')
        print(f'  {name}   {COMMANDS[name]}')
        if name=='diagnostics':print('  diagnostics IP|DOMAIN   Show local observations.\n  '+diagnostics.HELP)
        if name=='admin':
            print("""  Arrows browse the tree. Enter opens actions. E edits, Ctrl+S saves, Esc cancels.
  / filters the tree. Press Tab during a search to search saved recordings.
  G graph window   S sample interval   R refresh   L recording budget   T theme
  B cycles allowed and blocked traffic. Red dots count logged blocks per interval.
  Space pauses the display. Use : for commands, ? for shortcuts and q to leave.""")
        if name=='recording':
            print(f"""  recording show | recording set KEY=VALUE ...
  Defaults  {views.describe_settings(config.validate_traffic({}))}
  Intervals are seconds. retain_mb limits recordings and log_mb limits each log in MiB.
  recording sample [--run ID] [--at SAMPLE]   Read a raw sample as JSON.
  recording note RUN [TEXT]   Read or write a note. Use - to clear it.
  recording archive list | recording archive add ID
  Copy the exported .out contents into the new folder. Open with --archive ID [COMMAND].""")
        if name=='wifi':
            print('  wifi rename SSID   Rename the hotspot, keeping the password.')
            print('  wifi password      Enter a new password twice. Wi-Fi clients must reconnect.')
        if name=='router':
            print("""  router list | router add ID [windows | adapter GUID]
  --router ID [COMMAND] selects a router. New routers stay offline until start.
  windows uses Wi-Fi Direct. For Ethernet, use a dedicated, isolated LAN without another DHCP server.
  Get-NetAdapter -Physical | Select-Object Name, InterfaceGuid
  Unbind Windows IPv4 and IPv6 from that adapter. An external AP manages its own Wi-Fi.""")
        if name=='traffic':
            print("""  traffic [VIEW] [IP] [--json | --details] [--find TEXT] [-n COUNT]
  --run ID and --at SAMPLE select history. Use -f to follow or --no-save to skip saving JSON.
  traffic search [TEXT] [--since 24h] [--run ID] [-n COUNT] [--json] [--summary]
  See traffic VIEW --help for view options.""")
        if name=='logs':print('  logs [system|activity] [IP] [--find TEXT] [-n COUNT] [--json | -f]')
        if name=='inspection':
            print("""  inspection live MAC [--service DOMAIN | --host HOST] [--remote IP] [--proto tcp|udp] [--port N] [--sport N]
  inspection open FILE [--json]   Read Ethernet PCAP. JSON covers the last 512 decoded events.
  inspection proxy CLIENT_IP   Receive exchanges from an enrolled local mitmproxy.
  Load -s src/providers/mitm_addon.py --set routerctl_client=CLIENT_IP on the proxy.
  Use ROUTERCTL_ROUTER for named routers. No automatic trust or routing.
  Add --keys FILE to live/open for authorized TLS inspection with an NSS key log and TShark.
  Start before the TLS handshake. Display filters never affect forwarding or saved packets.
  S saves up to 2048 packets, including hidden rows. PCAP may contain credentials.
  Enter payload   G grouping   F filters   / search   Space pause   P captures
  inspection [status] [--json]   Show collection state and counters.
  inspection retention [key=value ...]   Show or edit capture settings.
  enable and disable affect the current session. reload reapplies .config/inspection.conf.""")
            print(config.DEFAULT_CONFIG.read_text(encoding='utf8'))
        if name in router.NETWORK_HELP:print('  '+router.NETWORK_HELP[name])
        if name=='device':print('  '+DEVICE_HELP)
        if name=='policy':
            print('  policy show   Show profiles and response rules\n  policy reload   Apply .config/policy.conf\n  '+policy.HELP)
            print('  policy lists show | search | add | remove | update   See help policy lists')
            print('  policy respond show | add | remove   See help policy respond')
        return
    width = max(40, shutil.get_terminal_size().columns - 1)
    print(DESCRIPTION, end='\n\n')
    sections = {'': OFFLINE} if CURRENT.archive else SECTIONS
    for index, (section, entries) in enumerate(sections.items()):
        if index:
            print()
        if section:
            print('  '+section)
        for cmd, description in entries.items():
            prefix = f'    {cmd:<14}' if section else f'  {cmd:<16}'
            print(fill(description, width, initial_indent=prefix, subsequent_indent=' '*18))

def options(command, mode):
    prog = f'routerctl {command} {mode}'
    description = 'Group traffic by device and destination.' if mode == 'tree' else None
    parser = argparse.ArgumentParser(prog=prog, description=description, allow_abbrev=False)
    if command == 'traffic':
        parser.add_argument('--no-save', action='store_true', help='display without saving an aggregate')
    if command in ('recording', 'traffic'):
        parser.add_argument('--run', help='recording ID from status --json or .out/traffic/')
        parser.add_argument('--at', type=int, help='one-based sample number')
    if command == 'recording':
        return parser
    if mode != 'all':
        if mode != 'policy':
            parser.add_argument('client', nargs='?', type=IPv4Address)
        parser.add_argument('--find', default='')
        limit = 'limit destinations per device' if mode == 'tree' else 'positive row limit'
        parser.add_argument('-n', type=int, help=limit)
        if mode in TRAFFIC or mode == 'tree':
            parser.add_argument('--moving', action='store_true')
    output = parser.add_mutually_exclusive_group()
    output.add_argument('--json', action='store_true')
    if mode == 'tree':
        parser.add_argument('--group', choices=('domain', 'site', 'ip'), default='domain',
                            help='domain (default), site (registered domain) or IP')
        output.add_argument('--level', type=int, choices=(1, 2, 3), default=2,
                            help='1 devices, 2 include targets (default), 3 include connections')
        output.add_argument('--details', dest='level', action='store_const', const=3, help='alias for --level 3')
    elif mode in TRAFFIC or mode == 'ended':
        output.add_argument('--details', action='store_true')
    parser.add_argument('-f','--follow',action='store_true')
    parser.set_defaults(client=None, find='', n=None, moving=False, details=False, json=False,
                        run=None, at=None, view=mode)
    return parser


def display(command, args):
    if command == 'traffic':
        # Accept the switch before or after the view.
        if args[:1] == ['--no-save']:
            args = args[1:] + ['--no-save']
        mode = args.pop(0) if args and args[0] in VIEWS else 'device'
    else:
        mode = args.pop(0) if args and args[0] in logs.SOURCES else 'system'
    if args == ['help']:
        args = ['--help']
    a = options(command,mode).parse_args(args)
    if a.n is not None and a.n < 1:
        raise ValueError('Use a positive row count.')
    if a.at is not None and a.at < 1:
        raise ValueError('Use a positive sample number.')
    if a.follow and (a.at or a.json):
        raise ValueError('Use --at or --json without -f.')
    if command == 'traffic':
        reports = traffic_reports(CURRENT, a.view, run=a.run, at=a.at, follow=a.follow, save=not a.no_save,
                                  client=str(a.client) if a.client else None, find=a.find, moving=a.moving,
                                  group=getattr(a, 'group', 'domain'), limit=a.n)
        for data, rows in reports:
            if a.follow and sys.stdout.isatty():
                os.system('cls' if os.name == 'nt' else 'clear')
            print(views.report(a.view, data, rows, a), flush=True)
    else:
        for batch in logs.events(OUT, mode, client=a.client, find=a.find, follow=a.follow, limit=a.n or 20):
            if a.json:
                print(json.dumps([row for row,_ in batch], indent=2))
                return
            if not batch and not a.follow:print('No matching events.')
            for _,text in batch:print(text, flush=True)


def since(text):
    if match := re.fullmatch(r'(\d+)([mhd])', text):
        return time.time()-int(match[1])*{'m':60, 'h':3600, 'd':86400}[match[2]]
    return datetime.fromisoformat(text).timestamp()


def search_traffic(args):
    parser = argparse.ArgumentParser(prog='traffic search', description='Grep committed activity across retained runs. No external processing.', allow_abbrev=False)
    parser.add_argument('find', nargs='?', default='', help='literal text, case insensitive')
    parser.add_argument('--since', type=since, help='30m, 24h, 7d or ISO local date/time')
    parser.add_argument('--run')
    parser.add_argument('-n', type=int, help='latest matching events (default 50, summary defaults to all)')
    parser.add_argument('--json', action='store_true', help='JSON lines')
    parser.add_argument('--summary', action='store_true', help='local counts only, suitable for sharing')
    a = parser.parse_args(args)
    found = False
    for row in logs.search(OUT, a.find, run=a.run, since=a.since, limit=a.n, summary=a.summary):
        found = True
        if a.summary or a.json:
            print(json.dumps(row, indent=None if a.json else 2))
        else:
            print(f"{row['run']}#{row['sample']}  {row['event']}")
    if not found and not a.json:
        print('No matching activity in retained recordings.')


def configure_traffic(scope, args):
    values = config.load_traffic(scope)
    if args and args != ['show']:
        if args[0] != 'set' or len(args) < 2:
            raise ValueError('Use recording set '+views.describe_settings(values))
        for arg in args[1:]:
            key, _, value = arg.partition('=')
            values['window' if key == 'lookback' else key] = int(value)
        config.save_traffic(scope, values)
    return values


def retention_changes(args):
    changes = {}
    for arg in args:
        key, _, value = arg.partition('=')
        if key not in config.RETENTION or not re.fullmatch('true|false|[0-9]+', value):
            raise ValueError('Use '+views.describe_settings(config.retention(CURRENT)))
        changes[key] = value == 'true' if value in ('true','false') else int(value)
    return changes


def inspection_options(args):
    parser = argparse.ArgumentParser(prog='inspection', exit_on_error=False, argument_default=argparse.SUPPRESS)
    parser.add_argument('mode', choices=('live', 'open', 'proxy'))
    parser.add_argument('target')
    parser.add_argument('--keys')
    parser.add_argument('--remote', action='append')
    parser.add_argument('--proto', choices=('tcp', 'udp'))
    domain = parser.add_mutually_exclusive_group()
    for name in ('--host', '--service'):
        domain.add_argument(name)
    for option in ('--port', '--sport'):
        parser.add_argument(option, type=int)
    try:
        opts = parser.parse_args(args)
    except (SystemExit, argparse.ArgumentError) as exc:
        raise ValueError('Use inspection live MAC, inspection open FILE or inspection proxy IP. See help inspection.') from exc
    return vars(opts)


def inspect_packets(args):
    if args[:1] == ['retention']:
        if len(args) == 1:
            print(views.describe_settings(config.retention(CURRENT)))
        else:
            with config.update_retention(CURRENT, retention_changes(args[1:])):
                if router.writer_busy():
                    router.request(['inspection', 'retention'])
            print('Inspection retention saved.')
        return 0
    if args[:1] in (['live'], ['open'], ['proxy']):
        if args[0] == 'open' and '--json' in args:
            from traffic.exchanges import correlate
            from traffic.session import open_session
            options = inspection_options([a for a in args if a != '--json'])
            session = open_session(CURRENT, router.request, **options)
            session.run()
            if session.warning:
                raise RuntimeError(session.warning)
            print(json.dumps(dict(packets=session.count, event_limit=session.events.maxlen,
                                  exchanges=[views.exchange_report(g) for g in correlate(session.events)]), indent=2))
            return 0
        from tui.inspection import run
        run(CURRENT, inspection_options(args))
        return 0
    if len(args)==1 and args[0] in router.INSPECTION_OPS:
        print(router.request(['inspection',args[0]]))
        return 0
    if args[:1]==['status']:args=args[1:]
    if args and args!=['--json']:raise ValueError('Use inspection '+COMMANDS['inspection'])
    data=store.runtime(OUT)
    print(json.dumps(data['inspection'],indent=2) if args else views.inspection_status(data))
    return 0

def manage(args, archive=False):
    if args in ([], ['list']):
        for scope in scopes(archive):
            if archive:
                print(f'{scope.id:<20} {scope.out}')
                continue
            provider, guid = scope.binding
            name = scope.saved_ssid() if Scope.manages_wifi(provider) else guid
            state = store.state_label(store.runtime(scope.out))
            print(f'{scope.id:<20} {provider:<12} {state:<10} {name}')
        return
    if len(args) < 2 or args[0] != 'add' or (archive and len(args) != 2):
        name = 'recording archive' if archive else 'router'
        raise ValueError(f'Use {name} list or {name} add ID.')
    scope = Scope(args[1], archive)
    scope.create(args[2:])
    if archive:
        print(f'Copy the contents of the exported .out directory into {scope.out}')
    else:
        print(f'Created {scope.config} and {scope.out}')


def recordings(args):
    if args[:1] == ['archive']:
        manage(args[1:], archive=True)
    elif args[:1] == ['sample']:
        a = options('recording', 'sample').parse_args(args[1:])
        print(json.dumps(store.sample(OUT, a.run, a.at), indent=2))
    elif args[:1] == ['note']:
        if len(args)<2:raise ValueError('Use recording note RUN [TEXT]')
        print(store.note(CURRENT, args[1], ' '.join(args[2:]) if len(args)>2 else None) or 'No note.')
    else:
        print(views.describe_settings(configure_traffic(CURRENT, args)))


def execute(argv):
    try:
        if not argv:return 0
        cmd, *rest = argv
        if cmd in ('--router','--archive'):
            if len(rest)<2:raise ValueError(f'Use {cmd} ID COMMAND')
            return subprocess.call([sys.executable, '-B', '-X', 'utf8', str(SRC/'routerctl.py'), *argv])
        help_flags = ('help', '--help', '-h')
        if cmd in (*help_flags, '?'):
            show_help(*rest[:2])
            return 0
        if rest and rest[-1] in help_flags and (len(rest)==1 or
                (len(rest)==2 and (cmd, rest[0]) in SUBHELP)):
            show_help(cmd, *rest[:-1])
            return 0
        if cmd == 'dns' and rest[:1]==['lists']:cmd='policy'
        if cmd == 'archive':rest.insert(0,'archive')
        if cmd == 'record' and rest[:1]!=['note']:rest.insert(0,'sample')
        cmd = ALIASES.get(cmd,cmd)
        if cmd=='router':manage(rest)
        elif CURRENT.archive and ((cmd not in OFFLINE and cmd != 'clear') or
                                  (cmd == 'inspection' and rest[:1] not in ([], ['open'], ['status'], ['--json']))):
            raise ValueError('Archives have no live controller. Select a router with --router ID.')
        elif cmd=='recording':recordings(rest)
        elif cmd=='traffic' and rest[:1]==['search']:search_traffic(rest[1:])
        elif cmd=='policy' and rest[:1]==['lists']:print(router.edit_blocklists(rest[1:]))
        elif cmd=='diagnostics':
            if len(rest)==2 and rest[1] in ('--dns','--ptr','--whois'):rest.reverse()
            if rest:rest[0]=rest[0].removeprefix('--')
            if len(rest)==1 and rest[0] not in OPERATIONS['diagnostics']:
                from traffic.monitor import Monitor
                feed = Monitor(store.run_id(OUT, None), CURRENT)
                feed.advance()
                print(views.investigation(feed, rest[0]))
            else:
                text, code = diagnostics.execute(CURRENT, rest, router.request)
                print(text,end='')
                return code
        elif cmd=='wifi' and not Scope.manages_wifi(CURRENT.provider):
            raise ValueError('This router does not manage an SSID.')
        elif cmd=='wifi' and rest[:1]==['password']:
            if len(rest)!=1 or not sys.stdin.isatty():
                raise ValueError('Use wifi password in an interactive terminal without arguments.')
            from getpass import getpass
            print(router.edit_wifi(CURRENT, getpass('New Wi-Fi password: '), getpass('Confirm password: ')))
        elif cmd=='wifi' and rest[:1]==['rename']:
            print(router.edit_wifi(CURRENT, ssid=' '.join(rest[1:])))
        elif cmd in ('traffic','logs'):display(cmd,rest)
        elif cmd=='admin':
            if rest:raise ValueError('Use admin without arguments.')
            if not (sys.stdin.isatty() and sys.stdout.isatty()):
                raise ValueError('The admin console needs an interactive terminal.')
            from tui.admin import run
            run(prompt_name, completer(), inspection_options)
        elif cmd=='live':
            if rest:raise ValueError('Use live without arguments. See help inspection for capture commands.')
            from tui.inspection import run
            run(CURRENT, dict(mode='live', target=None))
        elif cmd=='inspection':return inspect_packets(rest)
        elif cmd=='respond':print(respond.execute(CURRENT, router.reload_saved, rest))
        elif cmd=='device':
            if not rest:show_help(cmd)
            else:
                if rest == ['show']:
                    result = CURRENT.device_names()
                elif len(rest) >= 3 and rest[0] == 'rename':
                    result = CURRENT.rename_device(rest[1], ' '.join(rest[2:]).strip())
                else:
                    raise ValueError(DEVICE_HELP)
                print(json.dumps(result, indent=2, ensure_ascii=False) if isinstance(result,dict) else result)
        elif cmd=='status':
            if rest and rest!=['--json']:raise ValueError('Use status [--json]')
            d = router.status(live=not rest)
            if rest:print(json.dumps(d,indent=2))
            elif CURRENT.archive:print(f'  ARCHIVE   {CURRENT.id}  ·  {CURRENT.out}')
            else:
                print(f'  {CURRENT.id}  ·  {CURRENT.provider}')
                print(views.status(d))
                if d.get('recording'):print('  Live snapshot available. Numbered replay begins with the next router run.')
                if d['status']=='running' and not router.OWNER.exists():
                    print('  Monitoring only. The controller is unavailable.')
        elif cmd=='start':
            if rest:raise ValueError('Use start without arguments.')
            print(router.start(lambda text: print(text, flush=True)))
        elif cmd=='policy' and rest in ([],['show']):
            if router.writer_busy():
                print(router.request(['policy']))
            else:
                print(policy.describe(policy.load(CURRENT)))
            print(respond.execute(CURRENT, router.reload_saved, ['show']))
        elif cmd=='policy' and rest==['respond']:show_help('policy respond')
        elif cmd=='policy' and len(rest)>1 and rest[0]=='respond' and rest[1] in respond.OPS:
            print(respond.execute(CURRENT, router.reload_saved, rest[1:]))
        elif cmd=='policy' and rest[0] in ('hold', 'respond'):
            print(respond.add_policy(CURRENT, router.reload_saved, *rest))
        elif cmd=='policy' and rest[0] in policy.EDITS:
            print(router.edit_policy(rest))
        elif cmd=='policy' and rest[0]=='forward':
            if len(rest) != 2:
                raise ValueError('Use policy forward ID')
            print(respond.forward(CURRENT, rest[1]))
        elif cmd in router.OPS and not rest:show_help(cmd)
        elif cmd in router.OPS or cmd=='stop':
            if reply := router.request(argv):print(reply)
        elif cmd=='clear':os.system('cls' if os.name=='nt' else 'clear')
        else:raise ValueError('Unknown command. Type help.')
    except SystemExit as exc:return exc.code
    except KeyboardInterrupt:print();return 130
    except (OSError,RuntimeError,ValueError,ImportError) as e:
        print('  Error  '+str(e),file=sys.stderr)
        return 1
    return 0

def complete_network(words):
    name, *args = words
    if not args:
        return (*router.NETWORK_OPS[name], 'help')
    module = router.MODULES[name]
    if hasattr(module, 'complete'):
        return module.complete(args)
    return getattr(module, 'OPTIONS', {}).get(args[0], ()) if len(args) == 1 else ()


def completer():
    from prompt_toolkit.completion import Completer, Completion
    class Commands(Completer):
        def get_completions(self,document,complete_event):
            text=document.text_before_cursor
            try:words=shlex.split(text)
            except ValueError:return
            prefix=words.pop() if words and not text.endswith(' ') else ''
            archive = CURRENT.archive
            if words[:1] in (['--router'], ['--archive']) and len(words)>=2:
                archive = words[0]=='--archive'
                words=words[2:]
            if not words:
                choices = [*OFFLINE, 'help', 'clear', 'exit'] if archive else list(COMMANDS)
                choices += ['--router', '--archive']
            elif words==['help']:choices=[*(OFFLINE if archive else COMMANDS), 'providers']
            elif words==['help','policy']:choices=['lists','respond']
            elif words in (['--router'], ['--archive']):choices=[s.id for s in scopes(words[0]=='--archive')]
            elif words[:2]==['router','add'] and len(words)==3:choices=['windows','adapter']
            elif words==['diagnostics','last']:choices=diagnostics.TOOLS
            elif words==['policy','lists']:choices=['show','search','add','remove','update']
            elif words==['policy','respond']:choices=respond.OPS
            elif words==['recording','archive']:choices=['list','add']
            elif words==['recording','sample']:choices=['--run','--at']
            elif words[:2]==['recording','set']:choices=[k+'=' for k in config.LIMITS]
            elif words==['inspection']:choices=['open','status','--json'] if archive else [*OPERATIONS['inspection'],'--json']
            elif len(words)==1 and words[0] in OPERATIONS and words[0] not in ('traffic','logs'):choices=OPERATIONS[words[0]]
            elif words[:2]==['traffic','search']:choices=['--run','--since','--summary','--json','-n']
            elif words[0]=='traffic':
                rest = [word for word in words[1:] if word != '--no-save']
                mode = rest[0] if rest and rest[0] in VIEWS else 'device'
                choices = [] if rest else list(OPERATIONS['traffic'])
                choices += list(options('traffic', mode)._option_string_actions)
            elif words==['wifi']:choices=['show','rename','password']
            elif words[0]=='logs':
                choices=list(logs.SOURCES) if len(words)==1 else []
                choices+=list(options('logs','system')._option_string_actions)
            elif words in (['inspection','status'],['status']):choices=['--json']
            elif words[0] in router.MODULES:choices=complete_network(words)
            else:choices=[*router.OPS.get(words[0], ()), 'help']
            for choice in choices:
                if choice.startswith(prefix):yield Completion(choice,start_position=-len(prefix))
    return Commands()


def prompt_name(scope):
    if scope.archive:return f'routerctl [archive {scope.id}]> '
    return 'routerctl> ' if scope.id == 'default' else f'routerctl [{scope.id}]> '


def prompt():
    from prompt_toolkit import PromptSession, print_formatted_text
    from prompt_toolkit.formatted_text import FormattedText
    from prompt_toolkit.history import FileHistory
    from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
    class History(FileHistory):
        def append_string(self, string):
            if 'password' not in string.lower():
                super().append_string(string)

    router.STATE.mkdir(parents=True, exist_ok=True)
    width = max(1, shutil.get_terminal_size().columns-1)
    banner_width = max(map(len, BANNER))
    if width >= banner_width:
        banner = [('bold #56e2cd' if i < 3 else 'bold #e3edf6', line+'\n')
                  for i, line in enumerate(BANNER)]
    else:
        banner = [('bold #56e2cd', fill('ROUTERCTL', width)+'\n')]
    description_width = min(banner_width, width)
    description = wrap(DESCRIPTION, description_width)
    hints = fill('Offline archive. Type help for commands or admin to browse recordings.' if CURRENT.archive else HINT, width)
    print_formatted_text(FormattedText(banner + [
        ('', '\n' + '\n'.join(line.center(description_width).rstrip() for line in description) + '\n'),
        ('dim', '\n'+hints+'\n'),
    ]))
    return PromptSession(prompt_name(CURRENT), history=History(str(router.STATE/'cli_history')),
                         auto_suggest=AutoSuggestFromHistory(), completer=completer(), complete_while_typing=False,
                         bottom_toolbar=' ↑↓ Recall past commands  |  Tab Complete  |  help [COMMAND]  |  admin  |  live  |  exit')


def main():
    if sys.argv[1:]:
        return execute(sys.argv[1:])
    session = prompt() if sys.stdin.isatty() and sys.stdout.isatty() else None
    code = 0
    while True:
        try:
            args = shlex.split(session.prompt() if session else input())
            if args in (['exit'], ['quit']):
                break
            code = execute(args)
        except (EOFError, KeyboardInterrupt):
            break
        except ValueError as error:
            print('  Error  '+str(error))
    return code


if __name__ == '__main__':
    raise SystemExit(main())

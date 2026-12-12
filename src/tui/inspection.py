"""Live inspection workspace shared by the CLI and admin."""
import asyncio
from datetime import datetime
from pathlib import Path
import sys
from textwrap import wrap

from prompt_toolkit import Application
from prompt_toolkit.application import get_app
from prompt_toolkit.widgets import TextArea
from prompt_toolkit.filters import Condition
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.mouse_events import MouseEventType
from prompt_toolkit.layout import ConditionalContainer, Float, FloatContainer, FormattedTextControl, Layout, Window

from core import conntrack
from traffic import reports
from traffic.correlation import site
from app.router import request, run_command
from traffic.session import Inspection
from .views import ascii_bytes, describe_event, exchange_summary, capture_receipt
from traffic.exchanges import Exchange, correlate
from app import respond
from .actions import Action
from .admin import Console, Popup, bind_action_editor
from .themes import fit, BAND, BLOCKED, DOWN, INK, MUTED, THEMES, UP, WARN


def criteria(row, count, blocked):
    host = row.host
    return {
        'Blocked': blocked, 'Host': host, 'Service': site(host) if host else '',
        'Connection': row.stream[:5], 'Protocol': row.protocol,
        'JA3': row.tls.get('ja3'), 'JA4': row.tls.get('ja4'),
        'Repeated messages': count > 1, 'Encrypted data': row.encrypted,
        'Decoded HTTP': row.source in ('Keys', 'Proxy'),
    }


def matches(row, count, blocked, filters):
    attrs = criteria(row, count, blocked)
    return all((attrs[name] == value) == only for name, value, only in filters)


def summary(row):
    if row.source in ('Blocked', 'TLS failure'):
        return row.title
    if row.encrypted:
        return f'Encrypted · {len(row.body):,} B'
    if row.protocol in ('TLS', 'DNS'):
        return row.title.partition(' ')[2]
    return row.title


def payload_lines(row, width, hex_mode):
    if hex_mode and row.body:
        n = 16 if width >= 73 else 8
        for pos in range(0, len(row.body), n):
            block = row.body[pos:pos+n]
            plain = ascii_bytes(block)
            yield f'{pos:04x}  {block.hex(" "):{3*n}} {plain}'
        return
    client, proto, port, remote, dest = row.stream[:5]
    # The peer port seen by the managed proxy belongs to QEMU.
    origin = str(client) if row.tls_id and row.source in ('Proxy', 'TLS failure') else f'{client}:{port}'
    if proto == 'Wi-Fi':
        yield f'{client} → {remote}'
    elif proto != 'ARP' and row.source != 'Log':
        yield f'{origin}  {"→" if row.up else "←"}  {remote}:{dest}   {proto}'
    if row.host:
        yield f'{row.host}  ·  {row.via}'
    elif row.via:
        yield row.via
    yield ''
    if row.body and (row.encrypted or row.protocol in ('TCP','UDP')):
        for start in range(0, len(row.body), width):
            yield ascii_bytes(row.body[start:start+width])
        return
    for line in describe_event(row).splitlines():
        yield from wrap(line, width, replace_whitespace=False, drop_whitespace=False) or ['']


class Viewer:
    def __init__(self, scope, options, feed=None):
        self.scope = scope
        self.grouped = True
        self.panel = ''
        self.window = Window(FormattedTextControl(self.render, focusable=True, show_cursor=False),
                             wrap_lines=False, style='class:surface '+INK)
        popup = Window(FormattedTextControl(self.dialog, show_cursor=False), style='class:popup '+INK,
                       wrap_lines=False)
        self.box = Float(content=ConditionalContainer(popup, filter=Condition(lambda: bool(self.panel or self.actions.popup))),
                         width=1, height=1)
        self.editor = TextArea(multiline=True, wrap_lines=True, style='class:editor class:input')
        self.actions = Console()
        self.actions.window, self.actions.editor, self.actions.overlay = self.window, self.editor, self.box
        self.field = Float(content=ConditionalContainer(self.editor, filter=Condition(
            lambda: self.panel == 'Edit response' or self.editing_action())),
                           width=1, height=1, z_index=2)
        self.actions.field = self.field
        self.layout = FloatContainer(self.window, [self.box, self.field])
        options = options.copy()
        preview = options.pop('preview', False)
        self.inspection = Inspection(scope, request, options, feed)
        self.reset_view()
        self.preview = preview

    @property
    def session(self):
        return self.inspection.session

    @property
    def tls(self):
        return self.session.tls

    def reset_view(self):
        if getattr(self, 'decoding', None):
            self.decoding.cancel()
        self.setup_only = False
        self.frozen = self.snapshot = None
        self.displayed = None
        self.anchor = self.return_payload = None
        self.decoding = None
        self.saved_keys = ''
        self.hidden = set()
        self.single = None
        self.preview = False
        self.last_rows = []
        self.expanded = set()
        self.child = False
        self.exchanges = {}
        self.by_tls = {}
        self.previous = None
        self.related = []
        self.paused_action = None
        self.index = self.scroll = self.choice = 0
        self.panel = self.query = self.error = ''
        self.typing = self.hex = False
        self.filters, self.receipt, self.menu = [], (), []

    def close(self):
        self.session.close()
        if self.decoding:
            self.decoding.cancel()

    def pending_rows(self, term, packets):
        session = self.session
        self.held = {}
        if session.mode == 'open' or self.setup_only:
            return []
        result = []
        for ident, row, path in session.pending(respond.pending):
            if (row in self.hidden or (self.single is not None and row is not self.single)
                    or term not in f'{row.title} {row.host} {row.stream[3]}'.casefold()
                    or not matches(row, 1, False, self.filters)):
                continue
            packet = next((e for e, _, kind in reversed(packets) if e.up and e.source == 'Wire'
                           and e.stream[:5] == row.stream and e.stamp <= row.stamp and id(e) not in self.held), None)
            if packet is None:
                result.append((row, 1, 'paused'))
            self.held[id(packet or row)] = (ident, path)
        return result

    def can_hold(self, row):
        return (self.session.mode == 'live' and row.source == 'Wire' and row.up and row.host
                and row.protocol == 'HTTP' and row.body.partition(b' ')[2].startswith(b'/'))

    def paused_popup(self, row):
        self.paused_selection = self.held[id(row)]
        ident, path = self.paused_selection
        self.popup('Held response', [('H  Release', 'forward'), ('E  Edit response', 'edit')], (ident, str(path)))

    def edit_response(self, event):
        raw = self.paused_selection[1].read_bytes()
        text = raw.decode('utf8', 'replace')
        self.binary = text.encode() != raw or any(not c.isprintable() and c not in '\r\n\t' for c in text)
        self.editor.text = raw.hex(' ') if self.binary else text
        self.editor.buffer.cursor_position = 0
        self.panel = 'Edit response'
        event.app.layout.focus(self.editor)

    def finish_response(self, event):
        key = event.key_sequence[-1].key
        if key not in ('escape', 'c-c'):
            try:
                raw = bytes.fromhex(self.editor.text) if self.binary else self.editor.text.encode()
                action = 'save' if key == 'c-r' else 'edit'
                self.paused_action = event.app.create_background_task(self.act_on_paused(action, raw))
            except ValueError as exc:
                self.error = str(exc)
                return
        event.app.layout.focus(self.window)
        self.panel = 'Held response'
        self.error = ''

    async def apply_hold(self, args):
        try:
            result = await asyncio.to_thread(run_command, self.scope, ('policy', 'hold', *args))
            self.receipt = (result,)
        except (OSError, RuntimeError) as error:
            self.receipt = (str(error),)

    async def act_on_paused(self, action, edited=None):
        ident, _ = self.paused_selection
        try:
            result = await asyncio.to_thread(respond.forward, self.scope, ident, action, edited)
            self.receipt = (result,)
            if action != 'edit' and self.panel == 'Held response' and self.paused_selection[0] == ident:
                self.panel = ''
        except (OSError, ValueError, RuntimeError) as error:
            if self.panel == 'Held response' and self.paused_selection[0] == ident:
                self.error = str(error)
        finally:
            self.paused_action = None
            self.session.next_pending = 0

    def rows(self):
        events = self.frozen if self.frozen is not None else self.displayed or ()
        # Keep the event objects as anchors when a reply changes the summary.
        signature = tuple(map(id, events))
        if signature != self.previous:
            self.groups = correlate(events)
            self.exchanges = {id(e): g for g in self.groups for e in g.events}
            self.by_tls = {}
            for exchange in self.groups:
                first = exchange.first
                if first.tls_id and first.source in ('Proxy', 'TLS failure'):
                    self.by_tls.setdefault(first.tls_id, []).append(exchange)
            self.expanded.intersection_update(id(g.first) for g in self.groups)
            self.previous = signature
        term = self.query.casefold()
        needle = term.encode()
        result = []
        groups = self.groups if self.grouped else (Exchange([e]) for e in events)
        for group in groups:
            members = group.events
            row = group.first
            if self.setup_only and not row.setup:
                continue
            if self.single is not None and not any(e is self.single for e in members):
                continue
            if row in self.hidden:
                continue
            if term and term not in exchange_summary(group).casefold() and not any(
                    term in f'{e.title} {e.host} {e.protocol} {e.stream[3]}'.casefold() or needle in e.body.lower()
                    or (self.session.target is None and term in str(e.stream[0]))
                    for e in members):
                continue
            count = len(members) if row.encrypted else 1
            if self.filters and not matches(row, count, group.blocked, self.filters):
                continue
            parent = len(members)>1
            result.append((row, count, 'group' if parent else 'event'))
            if parent and id(row) in self.expanded:
                result.extend((e, 1, 'child') for e in members if e not in self.hidden)
        return result + self.pending_rows(term, result)

    def move(self, index):
        if self.last_rows:
            self.index = max(0,min(len(self.last_rows)-1,index))
            row, _, kind = self.last_rows[self.index]
            self.anchor = None if self.index == len(self.last_rows)-1 else row
            self.child = kind == 'child'

    def fold(self, expand):
        row, _, kind = self.last_rows[self.index]
        if kind == 'paused':
            if expand:
                self.paused_popup(row)
            return
        group = self.exchanges[id(row)]
        if expand and kind == 'group' and id(row) in self.expanded:
            self.move(self.index+1)
        elif expand and kind != 'group':
            self.payload(row)
        else:
            self.anchor, self.child = group.first, False
            if expand:
                self.expanded.add(id(group.first))
            else:
                self.expanded.discard(id(group.first))

    def freeze(self):
        if self.frozen is None:
            self.frozen = self.displayed if self.displayed is not None else self.session.snapshot_events()
            self.snapshot = self.session.frames.copy()

    def payload(self, row):
        group = self.exchanges.get(id(row))
        self.related = group.events if group else [row]
        self.related_index = self.related.index(row)
        # HTTP/2 can multiplex many requests. Never infer a record-to-request
        # mapping from timing. Offer all HTTP exchanges on this TLS connection.
        if row.encrypted and row.tls_id in self.by_tls:
            linked = self.by_tls[row.tls_id]
            self.related = [e for g in linked for e in g.events] + self.related
            self.related_index = 0
        self.payload_frames = self.snapshot if self.snapshot is not None else self.session.frames.copy()
        self.popup('Payload')

    def editing_action(self):
        return bool(self.actions.popup and self.actions.popup.mode == 'edit')

    def flow_menu(self, row):
        feed = self.inspection.feed
        client, proto, port, remote, dest = row.stream[:5]
        path = ()
        flow = dict(client=client, proto=proto, port=port, remote=remote, target=dest,
                    title=f'{proto}  {client} → {remote}',
                    packet_details=[row.title, f'{client}:{port} → {remote}:{dest}', row.host, row.source])
        if feed and self.session.mode == 'live' and not row.setup and proto in ('TCP', 'UDP'):
            target = self.session.target

            def matches(f):
                return conntrack.key(f) == row.stream[:5] and (not target or reports.tree_owner(f) == ('mac', target))

            tracked = next(filter(matches, feed.data['sessions']), None)
            if not tracked:
                tracked = next((f for f in reversed(feed.recent) if matches(f) and f['ended'] >= row.stamp), None)
            if tracked:
                flow = tracked
                path = (feed.scope.id, reports.tree_owner(flow), *reports.destination(flow), flow['id'])
            elif row.source not in ('Proxy', 'TLS failure'):
                # A packet can precede the first conntrack sample.
                owner = ('mac', target) if target else next(
                    (reports.tree_owner(c) for c in feed.data['clients'] if c.get('client') == client), ('ip', client))
                service = site(row.host) if row.host else f'{proto}/{dest}'
                path = (feed.scope.id, owner, service, (row.host, remote), None)
            self.actions.feeds = {feed.scope.id: feed}
        self.actions.paused = self.frozen is not None
        popup = self.actions.popup = Popup(self.actions, path, flow, show_content=lambda: self.payload(row))
        if id(row) in self.held and popup.mode == 'menu':
            popup.items.insert(0, Action('Held response', callback=lambda: self.paused_popup(row)))

    def filter_menu(self, rows):
        menu = []
        if rows:
            row, count, kind = rows[self.index]
            blocked = self.exchanges[id(row)].blocked if kind == 'group' else row.source == 'Blocked'
            self.filter_row = row
            menu = [('This row', '')]
            menu += [(k, True if isinstance(v,bool) else v) for k,v in criteria(row,count,blocked).items()
                     if v or k in ('Blocked','Encrypted data','Repeated messages') or
                     (k == 'Decoded HTTP' and (self.session.keys or self.tls))]
        if menu:
            self.popup('Filter', menu)

    def popup(self, panel, menu=(), text=()):
        self.panel, self.menu, self.notes = panel, menu, text
        self.detail = None
        self.choice = self.scroll = 0
        self.error = ''
        self.hex = False

    def visibility(self):
        s = self.session
        menu = [('Standard', 'Show plaintext and handshakes')]
        if s.mode != 'proxy' and not self.tls and not (s.remote or s.proto or s.port or s.sport or s.host or s.service or s.keys):
            menu.append(('Network setup', 'Wi-Fi, DHCP and ARP'))
        if s.mode == 'live' and s.target:
            menu.append(('TLS inspection', 'Device-wide HTTPS · TCP 443'))
        if s.mode != 'proxy' and not self.tls:
            menu.append(('TLS keys', 'Key log file'))
        if s.mode == 'proxy':
            menu.append(('Trusted proxy', 'Read exchanges from an enrolled client'))
        self.popup('Inspect', menu)
        active = 'Trusted proxy' if s.mode == 'proxy' else 'TLS keys' if s.keys else 'Standard'
        if self.setup_only:
            active = 'Network setup'
        self.choice = [k for k,_ in self.menu].index('TLS inspection' if self.tls else active)

    def configure(self, name):
        s = self.session
        if name == 'Network setup':
            self.setup_only = True
            self.grouped = False
            self.clear_filters()
            return
        if name == 'TLS inspection':
            self.setup_only = False
            self.inspection.enable_tls()
            if self.session is not s:
                self.reset_view()
            self.return_payload = None
            self.popup(name)
            return
        if name == 'Standard':
            self.setup_only = False
            self.inspection.standard()
            if self.session is not s:
                self.reset_view()
            self.panel = ''
        elif name == 'TLS keys':
            s.check_keylog()
            self.entry = str(s.keys or self.saved_keys or '')
            self.popup(name)
        else:
            self.entry = s.proxy_client()
            self.popup(name, text=(
                'Requires a trusted mitmproxy on this computer and a device already enrolled with that proxy.',
                'Load src/providers/mitm_addon.py with --set routerctl_client=IP on the proxy. Use the client IP the proxy sees.',
                'Only supported completed HTTP exchanges appear. Switching ends the current capture.',
                'Client IP'))

    async def decode_selected(self, path):
        row = self.related[self.related_index]
        frames = self.payload_frames
        session = self.session
        try:
            result = await asyncio.to_thread(session.decode_selected, path, row, frames)
        except (OSError, RuntimeError, ValueError) as exc:
            result = str(exc)
        if self.panel != 'Payload' or self.related[self.related_index] is not row:
            return
        if isinstance(result, str):
            self.error = result
        else:
            self.related = result
            self.related_index = 0
            self.popup('Payload')

    def submit(self):
        value = self.entry.strip().strip('"')
        if self.panel == 'TLS keys':
            path = Path(value).expanduser()
            if not path.is_file():
                raise ValueError('Choose an existing key log file.')
            if self.return_payload:
                self.saved_keys = str(path)
                self.return_payload = None
                self.popup('Payload')
                self.error = 'Checking buffered packets…'
                if self.decoding:
                    self.decoding.cancel()
                self.decoding = asyncio.create_task(self.decode_selected(path))
                return
            self.inspection.use_keylog(path)
        else:
            self.inspection.use_proxy(value)
        self.reset_view()

    def open_capture(self, path):
        self.inspection.open_capture(path)
        self.reset_view()
        self.preview = True

    def panel_key(self, event, key):
        self.error = ''
        if key == 'escape':
            if self.return_payload is not None:
                self.popup('Payload')
                self.scroll, self.hex = self.return_payload
                self.return_payload = None
                return
            self.related = []
            self.detail = None
            self.panel = ''
            return
        if self.panel == 'Held response' and key.lower() in ('h', 'e', 'c-m', 'right'):
            if self.paused_action is None:
                action = {'h':'forward', 'e':'edit'}.get(key.lower(), self.menu[self.choice][1])
                if action == 'edit':
                    self.edit_response(event)
                else:
                    self.paused_action = event.app.create_background_task(self.act_on_paused(action))
            return
        if self.panel in ('TLS keys', 'Trusted proxy'):
            if key == 'c-m':
                self.submit()
            elif key == 'c-h':
                self.entry = self.entry[:-1]
            elif key == 'c-u':
                self.entry = ''
            elif key == 'c-i' and self.panel == 'TLS keys':
                from os.path import commonprefix
                path = Path(self.entry or '.').expanduser()
                directory, prefix = (path, '') if path.is_dir() else (path.parent, path.name)
                paths = sorted(p for p in directory.iterdir() if p.name.lower().startswith(prefix.lower()))
                if paths:
                    self.entry = commonprefix([str(p) for p in paths])
                    self.error = '   '.join(p.name for p in paths[:4]) if len(paths)>1 else ''
            elif event.data.isprintable():
                self.entry += event.data
            return
        if self.panel == 'Filter' and key.lower() == 'c':
            self.clear_filters()
        elif self.panel == 'Filter' and key.lower() in ('x','o'):
            name, value = self.menu[self.choice]
            only = key.lower() == 'o'
            self.single = None
            if name == 'This row':
                if only:
                    self.single = self.filter_row
                else:
                    self.hidden.add(self.filter_row)
                    self.hidden.intersection_update(self.frozen or self.displayed or ())
            else:
                rule = name, value, only
                active = rule in self.filters
                self.filters = [r for r in self.filters if r[:2] != rule[:2]]
                if not active:
                    self.filters.append(rule)
            self.anchor = None
            self.panel = ''
        elif key in ('up', 'down', 'pageup', 'pagedown'):
            delta = (1 if key.endswith('down') else -1)*(8 if key.startswith('page') else 1)
            if self.menu:
                self.choice = (self.choice+delta)%len(self.menu)
            else:
                self.scroll = max(0, self.scroll+delta)
        elif self.panel == 'Payload':
            if key in ('i','I'):
                self.return_payload = self.scroll, self.hex
                self.visibility()
            elif key in ('h','H'):
                self.hex = not self.hex
                self.scroll = 0
            elif key in ('left','right'):
                self.related_index = (self.related_index+(1 if key == 'right' else -1))%len(self.related)
                self.scroll = 0
        elif key in ('c-m','right') and self.menu:
            name, value = self.menu[self.choice]
            if self.panel == 'Hold response':
                self.panel = ''
                self.receipt = ('Applying hold...',)
                event.app.create_background_task(self.apply_hold(self.hold_args))
            elif self.panel == 'Inspect':
                self.configure(name)
                if not self.panel:
                    self.return_payload = None
            elif self.panel == 'Captures':
                self.open_capture(value)
        elif key == 'left':
            self.return_payload = None
            self.panel = ''

    def key(self, event):
        key = event.key_sequence[-1].key
        self.receipt = ()
        self.preview = False
        if self.actions.popup:
            self.actions.popup.key(event, key)
            return
        if key == 'c-c':
            return True
        if self.panel:
            try:
                self.panel_key(event, key)
            except (ValueError, OSError, RuntimeError) as error:
                self.error = str(error)
        elif self.typing:
            if key in ('escape', 'c-m'):
                self.typing = False
                if key == 'escape':
                    self.query = ''
            elif key == 'c-h':
                self.query = self.query[:-1]
            elif event.data.isprintable():
                self.query += event.data
            self.index = max(0, len(self.last_rows)-1)
        elif key.lower() == 'g':
            self.grouped = not self.grouped
            if self.anchor and self.grouped and id(self.anchor) in self.exchanges:
                self.anchor = self.exchanges[id(self.anchor)].first
            self.child = False
        elif key == 'right' and self.last_rows:
            self.fold(True)
        elif key == 'left' and self.last_rows and self.last_rows[self.index][2] in ('group','child'):
            self.fold(False)
        elif key in ('escape', 'left', 'q'):
            if self.query:
                self.query = ''
                self.index = max(0,len(self.last_rows)-1)
            elif self.inspection.restore():
                self.reset_view()
            else:
                return True
        elif key in ('up','down','pageup','pagedown'):
            step = (1 if key.endswith('down') else -1)*(10 if key.startswith('page') else 1)
            self.move(self.index+step)
        elif key == 'end':
            self.anchor = None
        elif key == ' ':
            if self.frozen is None:
                self.freeze()
            else:
                self.frozen = self.snapshot = self.anchor = None
        elif key == '/':
            self.anchor = None
            self.typing = True
            self.query = ''
        elif key in ('c', 'C'):
            self.clear_filters()
        elif key in ('i','I') and self.session.mode != 'paused':
            self.visibility()
        elif key in ('p','P'):
            files = self.session.captures()
            self.popup('Captures', [(p.name, p) for p in files], ['Open a saved snapshot · replaces this view'] if files else ['No saved captures. Press S during live inspection.'])
        elif key in ('s','S') and self.session.mode == 'live':
            try:
                self.receipt = capture_receipt(*self.session.save(self.snapshot))
            except (OSError, ValueError) as exc:
                self.receipt = (str(exc),)
        elif key in ('c-m', 'H', 'E', 'h', 'e') and self.last_rows:
            row, _, kind = self.last_rows[self.index]
            if key == 'c-m':
                self.flow_menu(row)
            elif id(row) in self.held:
                self.paused_popup(row)
                try:
                    self.panel_key(event, key)
                except (OSError, ValueError) as error:
                    self.error = str(error)
            elif key.lower() == 'h' and self.can_hold(row):
                method, target = row.body.split(None, 2)[:2]
                url = f'http://{row.host}:{row.stream[4]}' + target.decode('ascii', 'replace')
                self.popup('Hold response', [('Hold', url)], (url,))
                self.hold_args = [url, '--method', method.decode(), '--address', row.stream[3]]
        elif key.lower() == 'f':
            self.filter_menu(self.last_rows)

    def clear_filters(self):
        self.filters.clear()
        self.hidden.clear()
        self.single = self.anchor = None
        self.query = self.panel = ''

    def place(self, width, height, anchor):
        if self.actions.popup:
            self.actions.popup.place(width, height, anchor)
            return
        box = self.box
        box.width = min(80, width)
        box.left = (width-box.width)//2
        anchored = self.panel in ('Payload','Filter') and height >= 14
        self.above = anchored and anchor >= height//2
        room = (anchor+1 if self.above else height-anchor) if anchored else height
        box.height = min(room, 17 if self.panel == 'Payload' else min(14,len(self.menu)+4) if self.menu else 14)
        if self.panel == 'TLS keys':
            box.height = 4
        elif self.panel == 'TLS inspection':
            box.height = min(room, 6)
        box.top = (anchor+1-box.height if self.above else anchor) if anchored else (height-box.height)//2
        if self.panel == 'Edit response':
            self.field.left, self.field.top = box.left+2, box.top+1
            self.field.width, self.field.height = box.width-4, box.height-3

    def dialog(self):
        if self.actions.popup:
            return self.actions.popup.render()
        width, height = self.box.width-4, self.box.height-3
        title = self.panel
        rows = []
        footer = '↑↓ select   Enter choose   Esc back'
        if self.panel == 'Edit response':
            title += ' · hex' if self.binary else ' · UTF-8'
            footer = 'Ctrl+R respond and save static   Ctrl+S save file   Esc cancel'
        elif self.panel == 'TLS inspection':
            rows = [(DOWN, self.tls.status)] if self.tls.ready else [
                (WARN if self.tls.stop.is_set() else DOWN, line)
                for line in wrap(self.tls.status, width)]
            if self.tls.ready:
                rows.append((INK, 'Device   '+self.tls.client))
                if not self.tls.active:
                    rows.append((INK, 'Open     http://10.73.0.1:8080'))
            footer = 'Esc  timeline    Inspect → Standard  stop'
        elif self.panel == 'Payload':
            row = self.related[self.related_index]
            title = ('Decoded · ' if row.source in ('Keys', 'Proxy') else '')+f'{row.protocol}   {len(row.body):,} B   ·   {self.related_index+1}/{len(self.related)}'
            if row.source == 'Log':
                title = row.protocol+' · recorded event · no packet bytes'
            if row.source == 'TLS failure':
                title = 'TLS inspection · handshake failed'
            elif row.source == 'Proxy' and self.related[-1].encrypted:
                title = f'Decoded on this connection · {row.protocol} · {self.related_index+1}/{len(self.related)}'
            cache = self.related_index, self.hex, width
            if not self.detail or self.detail[0] != cache:
                rows = [(INK, line) for line in payload_lines(row, width, self.hex)]
                if row.encrypted and not self.hex:
                    rows.insert(0, (WARN, 'Raw TLS · use ← → for decoded exchanges' if self.related[0].source == 'Proxy'
                                    else 'Raw TLS · no decoded HTTP for this connection in view'))
                if not self.hex and row.protocol.startswith('HTTP') and row.up and self.related_index+1 < len(self.related):
                    reply = self.related[self.related_index+1]
                    if not reply.up and reply.protocol == row.protocol and reply.stream == row.stream:
                        rows += [(INK,''), (DOWN, '↓ Next response   +'+str(round(1000*(reply.stamp-row.stamp)))+' ms')]
                        rows.extend((INK, part) for line in describe_event(reply).splitlines() for part in wrap(line,width) or [''])
                self.detail = cache, rows
            rows = self.detail[1]
            footer = '↑↓ scroll  ← → related  H '+('ASCII' if self.hex else 'hex')+'  I inspect  Esc close'
        else:
            if self.panel == 'Filter':
                footer = 'X hide    O only    C clear    Esc back'
            for note in self.notes:
                rows.extend((INK, part) for part in wrap(note,width))
            if self.panel == 'TLS keys':
                rows.append((DOWN, 'Path  '+self.entry[-(width-8):]+'▏'))
                footer = 'Enter check packet' if self.return_payload else 'Enter apply'
            elif self.panel == 'Trusted proxy':
                rows += [(INK,''), (DOWN,'› '+self.entry[-(width-4):]+'▏')]
                footer = ('Enter check packet' if self.return_payload else 'Enter start')+'   Ctrl+U clear   Esc cancel'
                self.scroll = len(rows)
            else:
                for i,(name,v) in enumerate(self.menu):
                    if self.panel in ('Captures', 'Held response', 'Hold response'):
                        line = name
                    elif self.panel == 'Inspect':
                        line = f'{name:<16} {v}'
                    else:
                        line = f'{name:<18} {self.value(v)}'
                    rows.append(('class:menu-selected bold '+DOWN if i == self.choice else INK,
                                 ('› ' if i == self.choice else '  ')+line))
                index = len(rows)-len(self.menu)+self.choice
                self.scroll = max(0,index-height+1,min(index,self.scroll))
        self.scroll = max(0,min(self.scroll,len(rows)-height))
        rows = rows[self.scroll:self.scroll+height]
        border = BAND+DOWN
        edge = '─'+fit(title,width).rstrip().ljust(width,'─')+'─'
        plain = '─'*(width+2)
        result = [(border+' bold', '╭'+(plain if self.above else edge)+'╮'+'\n')]
        for i,(style,text) in enumerate(rows+[('', '')]*(height-len(rows))):
            if self.panel == 'Captures' and self.menu and 0 <= self.scroll+i-1 < len(self.menu):
                def click(mouse, path=self.menu[self.scroll+i-1][1]):
                    if mouse.event_type == MouseEventType.MOUSE_UP:
                        self.open_capture(path)
                        get_app().invalidate()
                result.append((style,'│ '+fit(text,width)+' │\n', click))
            else:
                result.extend([(border,'│'),(style,' '+fit(text,width)+' '),(border,'│\n')])
        result.extend([(border,'│'),(BAND+(WARN if self.error else MUTED),' '+fit(self.error or footer,width)+' '),
                       (border+' bold','│\n╰'+(edge if self.above else plain)+'╯')])
        return result

    @staticmethod
    def value(value):
        if isinstance(value,tuple):
            return f'{value[1]} {value[2]} → {value[3]}:{value[4]}'
        return '' if value is True else value

    def device_title(self):
        session = self.session
        if session.mode == 'open':
            return Path(session.target).name
        if session.mode != 'live':
            return session.target
        if not session.target:
            return 'All clients'
        client = self.inspection.device
        return ' · '.join(v for v in (client.get('name'), client.get('client'), session.target)
                          if v and v not in ('-', '*'))

    def render(self):
        if self.panel == 'TLS inspection' and self.tls and self.tls.active:
            self.panel = ''
        size = get_app().output.get_size()
        width, height = size.columns-1, size.rows
        if width < 44 or height < 10:
            return [(WARN, 'Resize terminal · Esc back')]
        session = self.session
        if self.frozen is None:
            self.displayed = self.inspection.timeline()
        title = self.device_title()
        name = session.service or session.host or ', '.join(sorted(session.remote))
        if name:
            title += ' › '+name
        if session.proto:
            title += f'  {session.proto}/{session.port}'
        status = 'Paused' if self.frozen is not None else session.status
        unit = 'messages' if session.mode == 'proxy' else 'packets'
        status = ('Grouped' if self.grouped else 'Raw')+'   '+status
        if session.mode != 'paused':
            status += f'   {session.count:,} {unit}   {session.dropped} dropped '
        lines = [(BAND+DOWN+' bold', fit('  ▂▄▆  INSPECT   '+title,width-len(status))+status)]
        if self.tls:
            if self.tls.active:
                info = f'TLS active   Decoded {session.decoded}   Failed {session.failures}'
                if session.last_failure:
                    info += '   Last failure · '+session.last_failure.split(' · ')[-1]
            else:
                info = 'TLS inspection   '+self.tls.status
        elif session.mode == 'paused':
            info = 'Select a held response and press Enter.'
        elif self.setup_only:
            info = 'Network setup   Wi-Fi, DHCP and ARP'
        elif session.mode == 'proxy':
            info = 'Trusted proxy   '+('Receiving exchanges' if session.count else 'Waiting for the enrolled client')
        elif session.keys:
            info = 'TLS keys   '+('Decoded HTTP available' if any(r.source=='Keys' for r in self.displayed or ())
                                  else 'No decoded HTTP yet · needs the matching handshake and keys')
        else:
            info = ('TLS inspection off   ' if session.mode == 'live' else 'Standard   ')+'Plaintext and handshakes'
        if session.started and not self.tls:
            oldest = next((e.stamp for e in self.displayed or () if e.source == 'Wire'), session.started)
            info = f'History {max(0, session.started-oldest):.0f}s   '+info
        if session.mode == 'open':
            info = 'PCAP · no policy logs   '+info
        if self.preview and session.mode == 'live':
            info = 'Waiting for content · press any key to cancel'
        if self.tls and session.warning:
            info += '   '+session.warning
        lines.append((WARN if session.warning else DOWN if self.tls else MUTED,
                      '  '+(info if self.tls else session.warning or info)))
        if self.filters or self.query or self.typing or self.hidden or self.single:
            filters = [('Only ' if only else 'Hide ')+(self.value(v) or k) for k,v,only in self.filters]
            if self.single:
                filters.append('Only this row')
            if self.hidden:
                filters.append(f'{len(self.hidden)} hidden rows')
            if self.query or self.typing:
                filters.append('Find '+self.query+('▏' if self.typing else ''))
            lines.append((WARN, '  C clear    '+'   '.join(filters)))
        all_clients = session.mode == 'live' and session.target is None
        peer = max(12,min(36,(width - (17 if all_clients else 0))//3))
        host_label = 'HOST  (~ DNS estimate)' if peer >= 22 else 'HOST  (~ DNS)'
        if self.setup_only:
            host_label = 'PEER'
        client_label = f"{'CLIENT':15}  " if all_clients else ''
        lines.append((BAND+MUTED,'  TIME          DIR  PROTOCOL  '+client_label+fit(host_label,peer)+'  CONTENT'))
        rows = self.rows()
        receipt = [part for text in self.receipt for part in wrap(text,width-2,break_on_hyphens=False)][:height-len(lines)-2]
        capacity = height-len(lines)-len(receipt)-1
        self.last_rows = rows
        index = len(rows)-1
        if self.anchor and rows:
            index = next((i for i,(r,_,kind) in enumerate(rows) if r is self.anchor and (kind=='child') == self.child),
                         min(self.index,len(rows)-1))
            self.child = rows[index][2] == 'child'
            self.anchor = rows[index][0]
        self.index = max(0,index)
        if self.preview and not self.panel and (
                session.status in ('Replay', 'Stopped', 'Disconnected') or
                session.mode == 'live' and any(r.body for r, _, _ in rows)):
            self.preview = False
            if rows:
                self.index = index = next((i for i,(r,_,_) in enumerate(rows) if r.body),0)
                self.anchor = rows[index][0]
                self.payload(self.anchor)
        start = max(0,min(index-capacity//2,len(rows)-capacity))
        if self.panel or self.actions.popup:
            self.place(width,height-1,len(lines)+max(0,index-start))
        for i,(r,_,kind) in enumerate(rows[start:start+capacity],start):
            stamp = datetime.fromtimestamp(r.stamp).strftime('%H:%M:%S.%f')[:-3]
            host = ('~' if r.via=='DNS' else '')+(r.host or str(r.stream[3]))
            if self.setup_only:
                host = str(r.stream[3])
            group = self.exchanges[id(r)] if kind == 'group' else None
            blocked = group.blocked if group else r.source == 'Blocked'
            arrow = '×' if r.source == 'Blocked' else '↑' if r.up else '↓'
            if group and any(e.up != r.up for e in group.events):
                arrow = '↕'
            mark = ('▾' if id(r) in self.expanded else '▸') if group else '│' if kind == 'child' else ' '
            color = BLOCKED if blocked else MUTED if r.encrypted or kind=='child' else UP if r.up else DOWN
            content = exchange_summary(group) if group else summary(r)
            if id(r) in self.held:
                if kind != 'paused':
                    content = 'HOLD  '+content
                color = WARN+' bold'
            elif r.source == 'Proxy':
                content = 'Decoded · '+content
                color = DOWN+' bold'
            elif r.source == 'TLS failure':
                color, arrow = WARN, '×'
            elif r.encrypted and r.tls_id in self.by_tls:
                linked = self.by_tls[r.tls_id]
                if linked[0].first.source == 'TLS failure':
                    content = linked[0].first.title
                    color = WARN
                else:
                    content = f'Decoded · {len(linked)} HTTP exchange'+('s' if len(linked) != 1 else '')
                    color = DOWN
            if r.stamp < session.started and id(r) not in self.held:
                color = MUTED
            client = f'{r.stream[0]:<15}  ' if all_clients else ''
            line = f'{mark} {stamp}   {arrow}   {r.protocol:<8}  {client}{fit(host,peer)}  {content}'
            lines.append((('class:selected bold ' if i == index else '')+color,line))
        if not rows:
            empty = 'No matches · C clear' if self.filters or self.query or self.hidden else 'Waiting for messages…'
            if session.mode == 'paused' and not self.filters and not self.query and not self.hidden:
                empty = 'No held responses.'
            if session.status in ('Replay','Disconnected','Stopped'):
                empty = 'No matching messages in this capture'
            lines.append((MUTED,'  '+empty))
        lines.extend([('', '')]*(height-len(lines)-len(receipt)-1))
        lines.extend((DOWN, '  '+line) for line in receipt)
        toggle = 'G raw' if self.grouped else 'G group'
        hints = f' {toggle}   ←→ fold   Space pause   Enter actions   / find   F filter   I inspect   P captures'
        if session.mode == 'live':
            hints += '   S save PCAP'
        hints += '   Esc back'
        if self.anchor and not self.frozen:
            hints = ' End latest  '+hints
        if self.frozen is not None:
            hints = hints.replace('pause','live')
        if len(hints) > width:
            hints = f' {toggle}  ←→ fold  Enter actions  F filter  I setup  P files  '+('S save   ' if session.mode == 'live' else '')+'Esc back'
        if session.mode == 'paused':
            hints = ' Enter actions   / find   Esc back'
        if rows and id(rows[index][0]) in self.held:
            hints = ' H release   E edit   Enter actions   Esc back'
        elif rows and self.can_hold(rows[index][0]):
            hints = ' H hold  '+hints
        lines.append((BAND+INK, hints))
        return [(style,fit(text,width)+('\n' if i < len(lines)-1 else '')) for i,(style,text) in enumerate(lines)]


async def follow_policy(viewer):
    """Follow the selected router traffic and policy events."""
    from traffic.replay import monitor_source, monitor_settings
    from traffic.monitor import Monitor
    feed = None
    while True:
        try:
            run, meta = monitor_source(viewer.scope)
            if (run or meta.get('recording')) and viewer.session.mode == 'live':
                if not feed or feed.run != run:
                    feed = Monitor(run, viewer.scope)
                if await asyncio.to_thread(feed.follow, meta.get('sample')):
                    continue
                feed.settings, feed.state = monitor_settings(viewer.scope, meta)
                viewer.inspection.update_feed(feed)
        except (OSError, ValueError, KeyError, RuntimeError):
            viewer.session.warn('Policy log unavailable · packet inspection continues')
        await asyncio.sleep(1)


def bind_inspect(keys, current, press):
    action_edit = Condition(lambda: bool(current() and current().editing_action()))
    bind_action_editor(keys, lambda: current().actions, action_edit)
    editing = Condition(lambda: bool(current() and current().panel == 'Edit response'))
    for key in ('escape', 'c-c', 'c-s', 'c-r'):
        keys.add(key, filter=editing, eager=True)(lambda e: current().finish_response(e))
    for key in ('escape', 'c-i', 'c-c', 'c-u', '<any>'):
        keys.add(key, filter=Condition(lambda: current() is not None) & ~editing & ~action_edit, eager=True)(press)


def run(scope, options):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError('Inspection requires an interactive terminal.')

    async def show():
        viewer = Viewer(scope, options)
        policy = asyncio.create_task(follow_policy(viewer)) if options['mode'] == 'live' else None
        keys = KeyBindings()
        def press(event):
            if viewer.key(event):
                event.app.exit()
        bind_inspect(keys, lambda: viewer, press)
        app = Application(layout=Layout(viewer.layout), key_bindings=keys, full_screen=True,
                          style=THEMES[0][1], mouse_support=Condition(lambda: viewer.panel == 'Captures'),
                          refresh_interval=.16)
        app.ttimeoutlen = .03
        try:
            await app.run_async()
        finally:
            if policy:
                policy.cancel()
            viewer.close()

    asyncio.run(show())

"""Live traffic tree and contextual CLI actions."""
import asyncio
import re
import secrets
from datetime import datetime
from textwrap import wrap
from time import monotonic

from prompt_toolkit import Application
from prompt_toolkit.application import get_app
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.filters import Condition, has_focus
from prompt_toolkit.widgets import TextArea
from prompt_toolkit.layout.menus import CompletionsMenu
from prompt_toolkit.layout import DynamicContainer, HSplit
from prompt_toolkit.layout import ConditionalContainer, Float, FloatContainer, FormattedTextControl, Layout, Window
from prompt_toolkit.styles import DynamicStyle
from prompt_toolkit.utils import get_cwidth

from traffic import config, logs
from app.router import CURRENT, SELECTED, scopes, live_provider
from traffic import history
from traffic import monitor, reports
from app import blocklists, router
from . import actions, views
from .themes import fit, BAND, BLOCKED, DOWN, INK, MUTED, THEMES, UP, WARN

FILTERS = ('All', 'Allowed', 'Blocked')
CYCLES = {
    'g': ('window', 'graph', (15, 30, 60, 120, 300, 600)),
    's': ('sample', 'sample', (1, 2, 3, 5, 10, 15, 30)),
    'r': ('refresh', 'refresh', (1, 2, 3, 5, 10, 15, 30)),
    'l': ('retain_mb', 'retain', ()),
}


def trace(values, height):
    # Each Braille cell has two columns of four dots.
    dots = ((1, 2, 4, 64), (8, 16, 32, 128))
    pixels = [[0]*(len(values)//2) for _ in range(height)]
    peak = max((n or 0 for n in values), default=0) or 1
    previous = None
    for x, n in enumerate(values):
        if n is None:
            previous = None
            continue
        y = 4*height-1-round((4*height-1)*n/peak)
        if previous is None:
            previous = y
        for p in range(min(previous, y), max(previous, y)+1):
            pixels[p//4][x//2] |= dots[x%2][p%4]
        previous = y
    return [''.join(chr(0x2800+bits) if bits else ' ' for bits in row) for row in pixels]


def graph(feed, direction, width):
    name, color = ('down', DOWN) if direction else ('up', UP)
    rate = feed.rate[direction] if feed.stamp else None
    total = (feed.data.get('router', {}).get('forwarded') or {}).get(name)
    captions = (name.upper(), views.size(rate)+'/s' if rate is not None else '—',
                'Σ '+views.size(total) if total is not None else '—')
    lines = trace(feed.bandwidth(direction, 2*width), 3)
    for i, line in enumerate(lines):
        legend = (color if i == 1 else MUTED, f'{captions[i]:>10} ' if direction else f' {captions[i]:<10}')
        style = 'class:plot '+color+' bold'
        plot = [(style, line)]
        if i == 1:
            plot = [('class:plot class:filler', '·') if top == point == bottom == ' ' else (style, point)
                    for top, point, bottom in zip(*lines)]
        yield [legend, *plot] if direction else [*plot, legend]


def block_label(reason):
    if reason.startswith('List: '):
        return reason.removeprefix('List: ')
    match = re.fullmatch(r'deny-[0-9a-f]{12}-(udp|tcp|icmp)', reason)
    return match[1] if match else ''


def label(path, row):
    if not path:
        return row['ssid']
    if len(path) == 1:
        name = row.get('name', '-')
        address = row.get('client', path[0][1])
        if row.get('client') and name in ('-', '*', '') and path[0][0] == 'mac':
            name = path[0][1]
        return f"{name}  ·  {address}" if name not in ('-', '*') else address
    if len(path) == 2:
        return path[-1]
    if len(path) == 3:
        host, ip = path[-1]
        return f'{host}  ·  {ip}' if host else ip
    if row.get('attempts'):
        target = row['service'] if row['proto'] == 'DNS' else f"{row['remote']}:{row['target']}"
        return f"{row['proto']}  {target}"
    return f"{row['proto']}  {row['port']} → {row['remote']}:{row['target']}"


HELP = """↑ ↓      Move           Enter    Actions
Home End First / last   PgUp/Dn  Page
← →      Fold / open    Space    Pause
/        Find           B        Filter
         Enter tree     Tab recordings

:        Command
Tab      Complete       Esc      Clear / back
E        Edit           Ctrl+S   Save

G        Time window    S        Sample
R        Refresh        T        Theme
L        Recording budget (MiB)
q        Quit"""


class Popup:
    def __init__(self, console, path=(), row=None, *, show_content=None):
        self.console, self.row, self.path = console, row, path
        self.mode, self.index, self.offset = 'menu', 0, 0
        self.text = self.value = ''
        self.stack = []
        if not path and not show_content:
            self.mode, self.title, self.text = 'help', 'routerctl  ·  Keyboard shortcuts', HELP
            return
        self.feed = console.feeds[path[0]] if path else None
        self.title = label(path[1:], row) if path else row['title']
        if row.get('state') == 'ENDED' and get_app().output.get_size().columns <= 92:
            self.title = 'Ended  ' + self.title
        try:
            if self.feed:
                self.version = router.action_revision(self.feed.scope, self.feed.run)
            self.items = actions.menu(self.feed, path[1:], row, console.paused, show_content=show_content)
        except (OSError, ValueError) as error:
            self.mode, self.text = 'result', str(error)

    async def apply(self, app):
        try:
            feed = self.feed
            self.text = await asyncio.to_thread(
                router.execute_action, feed.scope, self.words, self.row, self.version,
                binding=(feed.provider, feed.adapter), run=feed.run, data=feed.data)
            if self.words[0] == 'device':
                reports.apply_names(self.feed.data, self.feed.scope.report_aliases())
            self.console.next_poll = 0
        except (OSError, ValueError, RuntimeError) as error:
            if self.action.prompt and self.words[0] != 'diagnostics' and self.console.popup is self:
                self.mode, self.text = ('info', self.action.note) if self.action.view else ('menu', '')
                if self.action.review:
                    self.confirm()
                self.edit(app)
                self.error = str(error).splitlines()[0]
                app.invalidate()
                return
            self.text = str(error)
        self.mode, self.offset = 'result', 0
        app.invalidate()

    def edit(self, app):
        self.previous = self.mode, self.text, self.offset
        self.mode, self.error = 'edit', ''
        editor = self.console.editor
        editor.text = self.value
        editor.buffer.cursor_position = len(self.value)
        app.layout.focus(editor)

    def start_search(self, app, query):
        self.value = query
        self.mode, self.text = 'busy', 'Loading public blacklist catalogs…'
        app.layout.focus(self.console.window)
        app.create_background_task(self.search_lists(app))

    async def search_lists(self, app):
        catalogs = await asyncio.gather(*(asyncio.to_thread(blocklists.online_catalog, provider, self.value)
                                          for provider in blocklists.PROVIDERS), return_exceptions=True)
        if self.console.popup is not self:
            return
        errors, matches = [], {}
        for provider, catalog in zip(blocklists.PROVIDERS, catalogs):
            if isinstance(catalog, Exception):
                errors.append(actions.Action(provider[0]+' · unavailable', note=str(catalog)))
            else:
                for entry in catalog:
                    matches.setdefault(entry[3], entry)
        try:
            results = tuple(actions.online_choices(blocklists.load(self.feed.scope), self.words[3], matches.values()))
        except (OSError, ValueError) as error:
            self.mode, self.text = 'info', str(error)
        else:
            if not self.action.prompt:
                self.stack.append((self.items, self.index))
            label = self.value or 'Browse all'
            search = actions.Action(f'Search…  {label}  ·  {len(results)} lists', self.words,
                                    'Provider or keywords · blank for all', self.value)
            if not results:
                msg = 'Search unavailable' if len(errors) == len(catalogs) else 'No matches'
                results = (actions.Action(msg, note='Search again or clear the keywords.'),)
            self.items = (search, *results, *errors)
            self.index, self.offset, self.mode, self.text = 0, 0, 'menu', ''
        app.invalidate()

    def finish_edit(self, event):
        app = event.app
        key = event.key_sequence[-1].key
        if key in ('escape', 'c-c'):
            self.mode, self.text, self.offset = self.previous
            app.layout.focus(self.console.window)
            return
        value = self.console.editor.text
        if self.action.words[:3] == ('policy','lists','search'):
            self.start_search(app, value.strip())
            return
        try:
            words = self.action.command(value)
        except ValueError as exc:
            self.error = str(exc).splitlines()[0]
            return
        self.value, self.words = value, words
        app.layout.focus(self.console.window)
        if key == 'c-m' and words[0] != 'diagnostics':
            self.confirm()
        else:
            self.submit(app)

    def confirm(self):
        self.text = ' '.join(self.words)
        if self.action.note and not self.action.view:
            self.text += '\n'+self.action.note
        self.mode, self.offset = 'confirm', 0

    def submit(self, app):
        self.mode, self.text = 'busy', 'Running…' if self.words[0] == 'diagnostics' else 'Applying…'
        app.create_background_task(self.apply(app))

    def key(self, event, key):
        enter = key in ('c-m', 'right')
        if self.mode == 'help' and key in ('?', 'left', 'c-m'):
            self.console.popup = None
        elif key in ('escape', 'c-c') or (key == 'q' and self.mode != 'edit'):
            self.console.popup = None
        elif self.mode == 'busy':
            return
        elif key == 'left':
            self.offset = 0
            if self.mode == 'menu' and self.stack:
                self.items, self.index = self.stack.pop()
            elif self.mode in ('menu', 'result'):
                self.console.popup = None
            elif self.mode == 'confirm' and self.action.prompt and not self.action.review:
                self.edit(event.app)
            else:
                self.mode = 'menu'
        elif self.mode == 'menu':
            if key == '/' and self.items[0].words[:3] == ('policy','lists','search'):
                self.index, enter = 0, True
            if key in ('home','end','pageup','pagedown'):
                page = max(1, self.console.overlay.height-3)
                target = {'home':0, 'end':len(self.items)-1, 'pageup':self.index-page,
                          'pagedown':self.index+page}[key]
                self.index = max(0, min(target, len(self.items)-1))
                if self.items[self.index].separator:
                    self.index += 1 if key == 'pagedown' else -1
            elif key in ('up', 'down'):
                step = 1 if key == 'down' else -1
                self.index = (self.index + step) % len(self.items)
                if self.items[self.index].separator:
                    self.index = (self.index + step) % len(self.items)
            elif enter:
                action = self.action = self.items[self.index]
                self.offset = 0
                self.words, self.value = action.words, action.initial
                if action.items:
                    self.stack.append((self.items, self.index))
                    self.items, self.index = action.items, 0
                elif action.callback:
                    self.console.popup = None
                    action.callback()
                elif action.inspection:
                    self.console.popup = None
                    self.console.inspect(event.app, self.feed.scope, action.inspection)
                elif action.view or not action.words:
                    self.mode, self.text = 'info', action.note
                    if action.history_mac:
                        try:
                            self.text += '\n'+views.device_history(history.device_summary(action.history_mac, self.feed.inventory, self.feed.retained or {}))
                        except (ValueError, OSError, KeyError, TypeError, IndexError, OverflowError) as error:
                            self.text += '\n\nHistory unavailable · '+str(error)
                elif action.words[0] == 'logs':
                    self.mode = 'info'
                    try:
                        self.text = '\n'.join(logs.tail(self.feed.scope, action.words[1])) or 'Empty log.'
                    except OSError as error:
                        self.text = str(error)
                elif action.words[:3] == ('policy','lists','search') and not action.prompt:
                    self.start_search(event.app, '')
                elif action.words[0] == 'diagnostics' and action.prompt:
                    self.edit(event.app)
                elif action.words[0] in ('diagnostics','status'):
                    self.submit(event.app)
                elif action.words == ('wifi', 'password'):
                    try:
                        self.console.terminal.password(event.app, self.feed.scope)
                    except (OSError, ValueError) as error:
                        self.mode, self.text = 'result', str(error)
                elif action.prompt and not action.review:
                    self.edit(event.app)
                else:
                    self.confirm()
        elif key in ('up', 'down'):
            self.offset += 1 if key == 'down' else -1
        elif self.mode == 'info' and self.action.view and self.action.words and self.action.prompt:
            if enter or key in ('e', 'E'):
                self.edit(event.app)
        elif self.mode == 'confirm' and self.action.prompt and key in ('e', 'E'):
            self.edit(event.app)
        elif self.mode == 'confirm' and key in ('y', 'Y'):
            self.submit(event.app)
        elif enter and self.mode == 'result':
            self.console.popup = None

    def place(self, width, height, y):
        box = self.console.overlay
        if self.mode == 'help':
            box.width, box.height = min(52, width), min(len(HELP.splitlines())+3, height)
            box.left, box.top = (width-box.width)//2, (height-box.height)//2
            self.above = False
            return
        box.left = 2*max(0, len(self.path)-1)
        box.width = min(72, width-box.left)
        desired = min(18, len(self.items)+3) if self.mode == 'menu' else 14
        if self.mode == 'confirm':
            desired = min(14, 4 + sum(len(wrap(line, box.width-4)) for line in self.text.splitlines()))
        self.above = height-y < desired and y+1 > height-y
        box.height = min(desired, y+1 if self.above else height-y)
        box.top = y+1-box.height if self.above else y
        if self.mode == 'edit':
            field = self.console.field
            field.left, field.width = box.left+2, box.width-4
            field.height = max(1, min(box.height-4, 6 if self.action.words == ('firewall','rules') else 2))
            field.top = box.top+box.height-2-field.height

    def render(self):
        box = self.console.overlay
        width, height = box.width-4, box.height-3
        footer = '↑↓ scroll   ← back   Esc close'
        if self.mode == 'help':
            rows = HELP.splitlines()
            self.offset = max(0, min(self.offset, len(rows)-height))
            footer = 'Esc close' if height >= len(rows) else '↑↓ scroll   Esc close'
        elif self.mode == 'menu':
            rows = ['─'*width if item.separator else item.title for item in self.items]
            self.offset = max(0, self.index-height+1, min(self.index, self.offset))
            footer = '↑↓ select   → Enter open   ← back   Esc close'
            if self.items[0].words[:3] == ('policy','lists','search'):
                footer = '/ search   PgUp/Dn browse   ★ GitHub project stars   ← back'
            if len(self.path) == 1 and self.console.terminal.secret_scope:
                footer = 'Type below   Enter confirm   Esc cancel'
        elif self.mode == 'edit':
            available = max(0, height-self.console.field.height-1)
            context = self.action.note if self.action.view else self.text
            rows = [part for line in context.splitlines() for part in wrap(line, width) or ['']]
            rows = rows[self.offset:self.offset+available]
            rows += ['']*(available-len(rows)) + [self.error or self.action.prompt]
            self.offset = 0
            footer = ('Enter run   Esc cancel   Ctrl+U clear' if self.action.words[:1] == ('diagnostics',) else
                      'Enter search   Esc cancel   Ctrl+U clear' if self.action.words[:3] == ('policy','lists','search')
                      else 'Ctrl+S / F2 save   Esc discard   Ctrl+U clear')
        else:
            rows = [part for line in self.text.splitlines() for part in wrap(line, width) or ['']]
            self.offset = max(0, min(self.offset, len(rows)-height))
            if self.mode == 'info' and self.action.view and self.action.words and self.action.prompt:
                footer = 'E edit   '+footer
            elif self.mode == 'confirm':
                footer = 'Y apply   '+('E edit   ' if self.action.prompt else '')+'← back   Esc cancel'
            elif self.mode == 'busy':
                footer = 'Esc close' if self.words[:3] == ('policy','lists','search') or self.words[:1] == ('diagnostics',) else 'Applying…   Esc hides this popup'
            elif self.mode == 'result':
                footer = 'Enter close    ↑↓ scroll'
        title = self.title
        if self.mode in ('info', 'edit'):
            title += '  ·  ' + self.action.title
            if self.mode == 'edit':
                title += '  ·  Edit'
        caption = fit(title, width).rstrip()
        border = BAND+DOWN
        edge = '─'+caption+'─'*(width+1-get_cwidth(caption))
        plain = '─'*(width+2)
        result = [(border+' bold', '╭'+(plain if self.above else edge)+'╮\n')]
        for i in range(self.offset, self.offset+height):
            selected = self.mode == 'menu' and i == self.index
            style = 'class:menu-selected bold '+INK if selected else INK
            result.extend([(border, '│'), (style, ('›' if selected else ' ')+fit(rows[i] if i<len(rows) else '', width)+' '),
                           (border, '│\n')])
        result.extend([(border, '│'), (BAND+(WARN if self.mode=='confirm' else MUTED), ' '+fit(footer, width)+' '),
                       (border+' bold', '│\n╰'+(edge if self.above else plain)+'╯')])
        return result


class Console:
    def __init__(self):
        self.feeds = {}
        self.poll_times = {}
        self.viewer = None
        self.popup = None
        self.next_poll = 0
        self.timer = None
        self.paused = self.editing = False
        self.mode = 'All'
        self.theme = 0
        self.notice = ''
        self.query = ''
        self.find_scope = None
        self.expanded = set()
        self.rows = []
        self.positions = {}
        self.selected = ()
        self.offset = 0
        self.page = 1

    async def subscribe(self):
        name = 'admin-'+secrets.token_hex(8)+'.lease'
        leases = set()
        try:
            while True:
                current = {f.scope.out/'state'/name for f in self.feeds.values()
                           if live_provider(f.provider) and f.state == 'RUNNING'}
                for path in leases | current:
                    try:
                        if path in current:
                            path.touch()
                        else:
                            path.unlink(missing_ok=True)
                    except OSError as error:
                        self.notice = str(error)
                leases = current
                await asyncio.sleep(2)
        finally:
            for path in leases:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass  # The controller also expires abandoned leases.

    def inspect(self, app, scope, options):
        from .inspection import Viewer
        try:
            self.viewer = Viewer(scope, options, self.feeds.get(scope.id) if scope.archive == CURRENT.archive else None)
            app.layout.focus(self.viewer.window)
        except (OSError, ValueError, RuntimeError) as error:
            self.notice = str(error)

    def inspect_key(self, event):
        if self.viewer.key(event):
            self.viewer.close()
            self.viewer = None
            self.next_poll = 0
            event.app.layout.focus(self.window)

    async def prepare_history(self, feed, missing):
        for run, index in missing:
            if self.feeds.get(feed.scope.id) is not feed:
                return
            try:
                feed.retained[run] = await asyncio.to_thread(history.cached, feed.scope, run, index, rebuild=True)
            except (OSError, ValueError, KeyError, IndexError, TypeError, OverflowError, RuntimeError):
                continue  # Leave this recording marked incomplete.

    def poll(self, app):
        if self.viewer:
            if self.timer:
                self.timer.cancel()
            self.timer = asyncio.get_running_loop().call_later(.16, app.invalidate)
        if self.paused or monotonic() < self.next_poll:
            return
        now = monotonic()
        force = self.next_poll == 0
        self.next_poll = now + 30
        sources = [CURRENT] if SELECTED else list(scopes())
        if not self.popup:
            available = {scope.id for scope in sources}
            self.feeds = {name: feed for name, feed in self.feeds.items() if name in available}
            self.poll_times = {k:v for k,v in self.poll_times.items() if k in available}
            self.expanded = {path for path in self.expanded if path[0] in available}
        for scope in sources:
            if scope.id not in self.feeds:
                self.feeds[scope.id] = monitor.Monitor(None, scope)
                self.expanded.add((scope.id,))
        for name, feed in self.feeds.items():
            self.poll_times.setdefault(name, 0)
            if not force and now < self.poll_times[name]:
                self.next_poll = min(self.next_poll, self.poll_times[name])
                continue
            try:
                feed, missing, progress = feed.refresh()
                if feed is not self.feeds[name]:
                    self.feeds[name] = feed
                    self.expanded = {p for p in self.expanded if p[0] != name}
                    self.expanded.add((name,))
                self.poll_times[name] = now + feed.settings['refresh']
                if missing:
                    app.create_background_task(self.prepare_history(feed, missing))
                if progress:
                    feed.state = f'Replaying {progress[0]:,} / {progress[1]:,}'
                    self.next_poll = 0
                    app.invalidate()
            except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
                feed.error, feed.state = str(exc), 'RETRYING'
                self.poll_times[name] = now + 2
            self.next_poll = min(self.next_poll, self.poll_times[name])
        if self.viewer:
            feed = self.feeds.get(self.viewer.scope.id) if self.viewer.scope.archive == CURRENT.archive else None
            self.viewer.inspection.update_feed(feed)
            return
        if self.timer:
            self.timer.cancel()
        # Windows timers can wake one clock tick early, before the poll is due.
        delay = max(.05, self.next_poll-monotonic()+.025)
        self.timer = asyncio.get_running_loop().call_later(delay, app.invalidate)

    def selected_feed(self):
        return self.feeds[self.selected[0]] if self.selected else next(iter(self.feeds.values()))

    def cycle(self, key):
        feed = self.selected_feed()
        name, _, choices = CYCLES[key]
        try:
            if feed.scope.archive and name == 'retain_mb':
                self.notice = 'Archives have no live recorder.'
                return
            values = config.load_traffic(feed.scope)
            if name == 'retain_mb':
                self.popup = Popup(self, (feed.scope.id,), {'ssid':feed.ssid or feed.scope.id})
                popup = self.popup
                if popup.mode == 'menu':
                    popup.action = actions.Action('Recording budget', ('recording','set'), 'retain_mb=32 to 65536 MiB')
                    popup.value = 'retain_mb='+str(values[name])
                    popup.edit(get_app())
                return
            values[name] = next((v for v in choices if v > values[name]), choices[0])
            config.save_traffic(feed.scope, values)
            feed.settings = values
            self.next_poll = 0
        except (OSError, ValueError) as exc:
            self.notice = str(exc)

    def key(self, event):
        self.notice = ''
        key = event.key_sequence[-1].key
        if self.popup:
            self.popup.key(event, key)
        elif key in (':', 'c-i') and not self.editing:
            self.terminal.focus(event.app)
        elif key in ('c-c', 'c-d') or (key == 'q' and not self.editing):
            event.app.exit()
        elif self.editing:
            if key == 'c-i' and self.find_scope:
                self.editing = False
                self.terminal.find(event.app, self.find_scope, self.query)
            elif key in ('escape', 'c-m'):
                self.editing = False
                if key == 'escape':
                    self.query = ''
            elif key == 'c-h':
                self.query = self.query[:-1]
            elif event.data.isprintable():
                self.query += event.data
            self.offset = 0
        elif key == '?':
            self.popup = Popup(self)
        elif key == 'T':
            self.theme = (self.theme+1) % len(THEMES)
            self.notice = 'Theme  '+THEMES[self.theme][0]
        elif key.isupper() and key.lower() in CYCLES and self.feeds:
            self.cycle(key.lower())
        elif key in ('b', 'B'):
            self.mode = FILTERS[(FILTERS.index(self.mode)+1) % len(FILTERS)]
        elif key == ' ':
            self.paused = not self.paused
        elif key == '/':
            # Filtering can change the selection or hide every row.
            if self.feeds and (self.selected or not self.query):
                self.find_scope = self.selected_feed().scope
            self.editing = True
        elif key == 'escape':
            self.query = ''
        elif len(key) == 1 and event.data.isprintable():
            self.terminal.focus(event.app)
            self.terminal.prompt.buffer.insert_text(event.data)
        elif self.rows and self.selected in self.positions:
            index = self.positions[self.selected]
            path, row = self.rows[index]
            if key in ('up', 'down', 'home', 'end', 'pageup', 'pagedown'):
                index += {'up': -1, 'down': 1, 'home': -index, 'end': len(self.rows),
                          'pageup': -self.page, 'pagedown': self.page}[key]
                self.selected = self.rows[max(0, min(index, len(self.rows)-1))][0]
            elif key == 'left':
                if path in self.expanded and not self.query:
                    self.expanded = {p for p in self.expanded if p[:len(path)] != path}
                else:
                    self.selected = path[:-1] or path
            elif key == 'c-m':
                self.popup = Popup(self, path, row)
            elif key == 'right' and (row.get('devices') or row.get('flows') or row.get('ended_count') or row.get('denied_count')):
                if index+1 < len(self.rows) and self.rows[index+1][0][:-1] == path:
                    self.selected = self.rows[index+1][0]
                else:
                    self.expanded.add(path)

    def branches(self, old):
        for name, feed in self.feeds.items():
            data, root = feed.visible(), (name,)
            row = root_row(feed, data, self.mode)
            if len(self.feeds) > 1 and name != row['ssid']:
                row['ssid'] += '  ·  '+name
            if root not in old and not self.query and len(data['clients']) == 1:
                self.expanded.add((name, reports.tree_owner(data['clients'][0])))
            if not feed.stamp or (not self.query and root not in self.expanded):
                if not self.query:
                    yield root, row
                continue
            # A flow can move to a named service after the handshake.
            if len(self.selected) == 5 and self.selected[0] == name and not self.query:
                flow = next((f for f in data['sessions'] if f['id'] == self.selected[-1]), None)
                if flow:
                    self.selected = (name, reports.tree_owner(flow), *reports.destination(flow), flow['id'])
                    self.expanded.update(self.selected[:n] for n in range(1, 5))
            positions = {p: i for i, p in enumerate(p[1:] for p in old if p[0] == name)}
            expanded = {p[1:] for p in self.expanded if p[0] == name}
            children = reports.expanded_tree(data, expanded, self.query, positions, self.mode)
            if self.mode != 'All':
                children = list(children)
                row.update(reports.filtered_totals(children))
            if not self.query or (len(self.feeds) > 1 and (children := list(children))):
                yield root, row
            for path, child in children:
                yield (name, *path), child

    def table(self, width, height):
        old = self.positions
        anchor = old.get(self.selected)
        if not self.popup:
            self.rows = list(self.branches(old))
        self.positions = {path: i for i, (path, _) in enumerate(self.rows)}
        # If a connection disappears, prefer its nearest surviving sibling.
        while self.selected and self.selected not in self.positions:
            parent = self.selected[:-1]
            siblings = (p for p in self.positions if p[:-1] == parent)
            previous = old.get(self.selected, 0)
            self.selected = min(siblings, key=lambda p: abs(self.positions[p]-previous), default=parent)
        index = self.positions.get(self.selected, 0)
        if self.rows:
            self.selected = self.rows[index][0]
        # Compensate for inserted or removed rows above the cursor.
        if anchor is not None:
            self.offset += index - anchor
        self.page = height
        self.offset = max(0, min(len(self.rows)-height, max(index-height+1, min(self.offset, index))))
        wide, bars, count = width >= 106, width >= 92, width >= 68
        col = 9 if count else 8
        state_width = min(34, max(23, width-96))
        name_width = width - 4*col - 6*count - (state_width+1)*wide - (monitor.TREND+2)*bars
        title = (' › ' if name_width >= 44 else '›').join(('Archive' if CURRENT.archive else 'Router', 'Device', 'Service', 'Target', 'Flow'))
        if self.query or self.editing:
            title = 'Find  ' + self.query + ('▏' if self.editing else '')
        header = fit('  '+title, name_width) + ('  ' + 'TRAFFIC'.ljust(monitor.TREND) if bars else '')
        header += ('STATE'.rjust(state_width)+' ' if wide else '') + (' FLOWS' if count else '')
        header += ''.join(s.rjust(col) for s in ('↓ DOWN/s', '↑ UP/s', '↓ TOTAL', '↑ TOTAL'))
        yield [(BAND+MUTED, header)]
        for path, row in self.rows[self.offset:self.offset+height]:
            selected = path == self.selected
            branch = row.get('devices') or row.get('flows') or row.get('ended_count') or row.get('denied_count')
            mark = '·' if not branch else '▾' if self.query or path in self.expanded else '▸'
            prefix = '  ' * (len(path)-1) + mark
            state = 'held' if row.get('held') else row.get('state', row.get('access', ''))
            link_change = state in ('Disconnected', 'Reconnected')
            blocked = None if link_change else row.get('blocked')
            reason = block_label(blocked) if blocked else ''
            if blocked:
                state = 'BLOCKED'
                if reason:
                    state += ' ('+fit(reason, state_width-11).rstrip()+')'
            badge = 'HOLD' if row.get('hold_id') else 'STATIC' if row.get('static_rules') else ''
            if row.get('had_hold') and not row.get('hold_id'):
                prefix += ' (H)'
            if badge:
                if not wide:
                    prefix += ' '+badge
                elif state != badge:
                    state = badge+' '+state
            if not wide:
                if state == 'ENDED':
                    prefix += ' Ended'
                elif blocked:
                    prefix += ' ×'
            available = name_width-get_cwidth(prefix)
            title = label(path[1:], row)
            if not wide and link_change:
                title = state+'  ·  '+title
            elif not wide and len(path) == 2 and state and not blocked:
                title += '  ·  '+state
            if not wide and reason:
                title += f' ({reason})'
            name = ' '+fit(title, available-2).rstrip()+' '
            style = MUTED if state == 'ENDED' else (DOWN+' bold', INK, DOWN, UP, MUTED)[len(path)-1]
            if link_change:
                style = WARN
            elif blocked:
                style = BLOCKED
            name_style = 'class:selected '+style+' bold' if selected else style
            cells = [(style, prefix), (name_style, name), ('', ' '*(available-get_cwidth(name)))]
            if bars:
                values = row['trend']
                chart = trace([n or None for n in values for _ in range(2)], 1)[0] if values else ' '*monitor.TREND
                color = MUTED if state == 'ENDED' else DOWN
                events = row.get('denied_trend') or ()
                peak = max(events, default=0)
                cells.append(('', '  '))
                for i, point in enumerate(chart):
                    denied = events[i] if i < len(events) else 0
                    if denied:
                        cells.append(('class:denial', '⣀⠤⠒⠉'[round(3*denied/peak)]))
                    elif point == ' ':
                        cells.append(('class:filler', '·'))
                    else:
                        cells.append((color, point))
            if wide:
                color = BLOCKED if blocked else WARN if link_change or state in ('held', 'offline', 'UNREPLIED', 'SYN_SENT') else MUTED
                cells.append((color, fit(state, state_width).rstrip().rjust(state_width)+' '))
            if count:
                cells.append((INK, f"{row.get('flows', ''):>6}"))
            for field, color in (('down_Bps', DOWN), ('up_Bps', UP), ('down', DOWN), ('up', UP)):
                value = views.size(row[field]) if row[field] is not None else '—'
                cells.append((color, value.rjust(col)))
            yield cells
        if not self.rows:
            yield [(MUTED, '  No matches' if self.query else '  No devices in this sample')]

    def footer(self):
        width = max(1, get_app().output.get_size().columns-1)
        theme_and_help = 'T theme   ? help'
        if get_app().layout.has_focus(self.terminal.prompt):
            text = ' Enter run   Tab complete   ↑↓ history   Esc clear & return'
        elif self.editing:
            text = ' Enter filter tree   Esc clear'
            if self.find_scope:
                text = f' Enter filter tree   Tab search recordings [{self.find_scope.id}]   Esc clear'
        elif self.feeds:
            cfg = self.selected_feed().settings
            mode = self.mode.lower()
            hints = f' B filter ({mode})   Enter actions   / find   Space pause   {theme_and_help}   q quit'
            if self.query:
                hints = f' B filter ({mode})   Enter actions   / edit   Esc clear   {theme_and_help}   q quit'
            if self.paused:
                hints = hints.replace('pause', 'resume')
            timing = '   '.join(f"{k.upper()} {title} {cfg[name]}{'M' if name.endswith('_mb') else 's'}"
                                for k, (name, title, _) in CYCLES.items())
            if len(hints)+len(timing)+4 > width:
                hints = f' B filter ({mode})   Enter actions   / find   {theme_and_help}'
            if len(hints)+len(timing)+4 > width:
                hints = f' B filter ({mode})   {theme_and_help}'
            if len(hints)+len(timing)+4 > width:
                timing = f"G graph {cfg['window']}s"
            if len(hints)+len(timing)+1 <= width:
                return [(BAND+INK, fit(hints, width-len(timing)-1)), (BAND+DOWN, timing+' ')]
            text = hints
        else:
            text = f' {theme_and_help}   q quit'
        return [(BAND+INK, fit(text.replace('pause', 'resume') if self.paused else text, width))]

    def render(self):
        size = get_app().output.get_size()
        width, height = size.columns-1, size.rows-2
        if width < 50 or height < 8:
            return [(WARN, ' Resize to 51 × 10 or larger   q quit')]
        if not self.feeds:
            return []
        first = 5
        table = list(self.table(width, height-first))
        feed = self.selected_feed()
        if not self.terminal.prompt.text and get_app().layout.current_window == self.window:
            self.terminal.scope = feed.scope
        data = feed.data
        router = data.get('router', {})
        stamp = datetime.fromtimestamp(feed.stamp).strftime('%H:%M:%S') if feed.stamp else '—'
        state = 'PAUSED' if self.paused else feed.state
        services = f"WAN {router.get('wan', '—')}  DNS/DHCP {router.get('dns_dhcp', '—')}"
        health = f'  ● {state}  {services}'
        logo = ('  ╭┴┴╮  █▀█ █▀█ █ █ ▀█▀ █▀▀ █▀█ █▀▀ ▀█▀ █  ',
                '  ╰●●╯  █▀▄ █▄█ █▄█  █  ██▄ █▀▄ █▄▄  █  █▄▄')
        if width < 76:
            logo = ('  ╭┴┴╮  ROUTERCTL', '  ╰●●╯  '+state)
            health = '  '+services
        clock = f'{stamp:>10} ' if width >= 88 else ''
        header_width = max(len(logo[0]), len(logo[1]), len(health)+len(clock))
        length = max(3, min(30, (width-header_width-27)//2))
        left = width-2*length-27
        down, up = graph(feed, 1, length), graph(feed, 0, length)
        lines = []
        for i, (a, b) in enumerate(zip(down, up)):
            middle = [(DOWN, ' ↓ '), (UP, '↑ ')] if i == 1 else [(MUTED, '  │  ')]
            banner = logo[i] if i < 2 else health
            style = (DOWN+' bold', INK+' bold', DOWN if state == 'RUNNING' else WARN)[i]
            time = clock if i == 2 else ''
            lines.append([(style, fit(banner, left-len(time))), (MUTED, time)]+a+middle+b)
        message = feed.error or self.notice
        lines.append([(WARN, fit('  '+message, width))] if message else [])
        lines.extend(table)
        lines.extend([[]] * (height-len(lines)))
        if self.popup:
            self.popup.place(width, height, first+self.positions.get(self.selected, 0)-self.offset)
        fragments = []
        for line in lines:
            for style, text in line:
                fragments.append((style, text if text.isprintable() else fit(text, width).rstrip()))
            fragments.append(('', '\n'))
        return fragments[:-1]


def bind_action_editor(keys, current, editing):
    for key in ('escape', 'c-c', 'c-s', 'f2', 'c-m'):
        active = editing
        if key == 'c-m':
            active &= Condition(lambda: current().popup.action.words != ('firewall', 'rules'))
        keys.add(key, filter=active, eager=True)(lambda e: current().popup.finish_edit(e))

    @keys.add('c-u', filter=editing, eager=True)
    def clear(event):
        current().editor.text = ''


def run(prompt_name, completion, inspection_options):
    from .terminal import Terminal
    console = Console()
    keys = KeyBindings()
    tree = FormattedTextControl(console.render, focusable=True, show_cursor=False)
    window = console.window = Window(tree, wrap_lines=False, style='class:surface '+INK)
    terminal = console.terminal = Terminal(window, keys, console, prompt_name, completion, inspection_options)
    editor = console.editor = TextArea(multiline=True, wrap_lines=True, style='class:editor class:input')
    for key in ('escape', 'c-s', 'c-i', '<any>'):
        keys.add(key, filter=has_focus(window), eager=True)(console.key)
    from .inspection import bind_inspect
    bind_inspect(keys, lambda: console.viewer, console.inspect_key)
    bind_action_editor(keys, lambda: console, has_focus(editor))

    popup = Window(FormattedTextControl(lambda: console.popup.render() if console.popup else [], show_cursor=False),
                   style='class:popup '+INK, wrap_lines=False)
    overlay = ConditionalContainer(popup, filter=Condition(lambda: console.popup is not None))
    field = ConditionalContainer(editor, filter=Condition(lambda: bool(console.popup and console.popup.mode == 'edit')))
    console.overlay = Float(content=overlay, width=1, height=1)
    console.field = Float(content=field, width=1, height=1, z_index=2)
    tree = FloatContainer(window, [console.overlay, console.field])
    layout = HSplit([ConditionalContainer(tree, filter=~terminal.visible),
                     ConditionalContainer(terminal.output, filter=terminal.visible), terminal.bar,
                     ConditionalContainer(Window(), filter=terminal.visible),
                     Window(FormattedTextControl(console.footer, show_cursor=False), height=1, style=BAND)])
    layout = FloatContainer(layout, [Float(xcursor=True, ycursor=True, content=CompletionsMenu(max_height=6))])
    root = DynamicContainer(lambda: console.viewer.layout if console.viewer else layout)
    style = DynamicStyle(lambda: THEMES[console.theme][1])
    app = Application(layout=Layout(root, focused_element=window), key_bindings=keys, full_screen=True, style=style,
                      mouse_support=Condition(lambda: bool(console.viewer and console.viewer.panel == 'Captures')),
                      before_render=console.poll)
    app.ttimeoutlen = .03
    app.timeoutlen = .05
    try:
        app.run(pre_run=lambda: app.create_background_task(console.subscribe()))
    finally:
        if console.viewer:
            console.viewer.close()


def root_row(feed, data, mode):
    name = feed.scope.id if feed.scope.archive else feed.ssid or feed.scope.id
    if not feed.ssid and feed.scope.manages_wifi(feed.provider):
        try:
            name = feed.scope.saved_ssid()
        except (ValueError, OSError) as error:
            feed.error = str(error)
    rates = feed.rate if feed.stamp else (None, None)
    return dict(ssid=name, state=feed.state, **reports.router_totals(data, rates, mode))

"""Bottom command line and CLI output share the traffic console's event loop."""
import asyncio
from collections import deque
import shlex
from textwrap import wrap

from prompt_toolkit.application import get_app
from prompt_toolkit.filters import Condition, has_focus
from prompt_toolkit.history import FileHistory
from prompt_toolkit.layout import ConditionalContainer, FormattedTextControl, Window
from prompt_toolkit.widgets import TextArea

from app.router import CURRENT, Scope
from app import router


class Terminal:
    def __init__(self, tree, keys, console, prompt_name, completion, inspection_options):
        self.prompt_name = prompt_name
        self.tree, self.console = tree, console
        self.open = False
        self.visible = Condition(lambda: self.open)
        self.lines = deque(maxlen=3000)
        self.offset = 0
        self.task = None
        self.scope = CURRENT
        self.output = Window(FormattedTextControl(self.render, show_cursor=False),
                             wrap_lines=False, dont_extend_height=True)
        router.STATE.mkdir(parents=True, exist_ok=True)
        self.prompt = TextArea(multiline=False, height=1, wrap_lines=False,
                               prompt=lambda: self.prompt_name(self.scope) if self.open else
                               [('class:down bold', f' routerctl [{self.scope.id}] › ')],
                               completer=completion, complete_while_typing=False,
                               history=FileHistory(str(router.STATE/'cli_history')))
        self.prompt.window.style = lambda: '' if self.open else 'class:popup class:input'
        active = has_focus(self.prompt)
        self.secret_scope = self.first = None
        self.secret = TextArea(multiline=False, password=True, height=1,
                               prompt=lambda: ' Confirm password › ' if self.first is not None else ' New Wi-Fi password › ',
                               style='class:popup class:input')
        changing = Condition(lambda: self.secret_scope is not None)
        self.bar = ConditionalContainer(self.secret, changing, alternative_content=self.prompt)

        @keys.add('escape', filter=has_focus(self.secret), eager=True)
        @keys.add('c-c', filter=has_focus(self.secret), eager=True)
        @keys.add('c-m', filter=has_focus(self.secret), eager=True)
        async def password_key(event):
            change = None
            message = ''
            if event.key_sequence[-1].key == 'c-m':
                if self.first is None:
                    self.first = self.secret.text
                    self.secret.buffer.reset()
                    return
                change = self.secret_scope, self.first, self.secret.text
            self.secret.buffer.reset()
            self.secret_scope = self.first = None
            event.app.layout.focus(self.previous)
            if change:
                try:
                    message = await asyncio.to_thread(router.edit_wifi, *change)
                except (ValueError, OSError, RuntimeError) as error:
                    message = str(error)
            if message and console.popup:
                console.popup.mode, console.popup.text, console.popup.offset = 'result', message, 0
            elif message:
                self.open, self.offset = True, 0
                self.lines.append(message)

        @keys.add('escape', filter=active, eager=True)
        def back(event):
            self.prompt.buffer.reset()
            self.open = False
            event.app.layout.focus(tree)

        @keys.add('c-d', filter=active, eager=True)
        def quit_cli(event):
            if self.prompt.text:
                self.prompt.buffer.delete()
            else:
                event.app.exit()

        @keys.add('pageup', filter=active)
        @keys.add('pagedown', filter=active)
        def scroll(event):
            rows = event.app.output.get_size().rows-2
            self.offset += rows if event.key_sequence[-1].key == 'pageup' else -rows

        @keys.add('c-c', filter=active, eager=True)
        def interrupt(event):
            if self.task and not self.task.done():
                self.task.cancel()
            else:
                self.prompt.text = ''

        @keys.add('c-m', filter=active, eager=True)
        def submit(event):
            if self.task and not self.task.done():
                return
            line = self.prompt.text.strip()
            try:
                words = shlex.split(line)
            except ValueError as error:
                self.open = True
                self.lines.append(str(error))
                return
            if not words:
                return
            if words in (['admin'], ['exit'], ['quit']):
                self.prompt.text = ''
                back(event)
                return
            targeted = words[0] in ('--router', '--archive')
            cmd = words[2:] if targeted else words
            if cmd == ['live'] or (cmd[:1] == ['inspection'] and cmd[1:2] in (
                    ['live'], ['open'], ['proxy']) and '--json' not in cmd):
                try:
                    scope = Scope(words[1], words[0] == '--archive') if targeted else self.scope
                    options = dict(mode='live', target=None) if cmd == ['live'] else inspection_options(cmd[1:])
                except ValueError as error:
                    self.open = True
                    self.lines.append(str(error))
                    return
                self.prompt.buffer.reset()
                self.open = False
                event.app.layout.focus(tree)
                self.console.inspect(event.app, scope, options)
                return
            if cmd[:2] == ['wifi', 'password']:
                self.prompt.buffer.reset()
                try:
                    if len(cmd) != 2:
                        raise ValueError('Use wifi password without arguments.')
                    scope = Scope(words[1], words[0] == '--archive') if targeted else self.scope
                    self.password(event.app, scope)
                except (ValueError, OSError) as error:
                    self.open = True
                    self.lines.append(str(error))
                return
            self.prompt.buffer.append_to_history()
            self.prompt.buffer.reset()
            self.run_command(event.app, words, line)

    def find(self, app, scope, query):
        self.scope = scope
        app.layout.focus(self.prompt)
        words = ['traffic', 'search', '--', query]
        self.run_command(app, words, shlex.join(words))

    def run_command(self, app, words, line):
        self.open, self.offset = True, 0
        if self.task and not self.task.done():
            self.lines.append('Command still running. Ctrl+C to interrupt.')
            return
        if words == ['clear']:
            self.lines.clear()
            return
        self.lines.append(self.prompt_name(self.scope)+line)
        args = words if words[0] in ('--router', '--archive') else [self.scope.selector, self.scope.id, *words]
        self.task = app.create_background_task(self.execute(args, app))

    def password(self, app, scope):
        if not Scope.manages_wifi(scope.provider):
            raise ValueError('This router does not manage Wi-Fi credentials.')
        self.previous = app.layout.current_window
        self.secret_scope, self.first = scope, None
        app.layout.focus(self.secret)

    def focus(self, app):
        if self.console.selected and not self.prompt.text:
            self.scope = self.console.feeds[self.console.selected[0]].scope
        app.layout.focus(self.prompt)

    async def execute(self, args, app):
        try:
            proc = await asyncio.create_subprocess_exec(
                *router.cli_command(args),
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT, limit=2**22)
            try:
                async for line in proc.stdout:
                    self.lines.append(line.decode(errors='replace').rstrip())
                    app.invalidate()
                await proc.wait()
            finally:
                if proc.returncode is None:
                    proc.terminate()
                    await proc.wait()
                    self.lines.append('Interrupted')
        except (OSError, ValueError) as error:
            self.lines.append(str(error))
        finally:
            self.console.next_poll = 0
            app.invalidate()

    def render(self):
        size = get_app().output.get_size()
        rows = []
        for line in reversed(self.lines):
            rows.extend(reversed(wrap(line, max(1, size.columns-1), drop_whitespace=False) or ['']))
            if len(rows) >= self.offset+size.rows:
                break
        self.offset = max(0, min(self.offset, len(rows)-size.rows+2))
        return '\n'.join(reversed(rows[self.offset:self.offset+size.rows-2]))

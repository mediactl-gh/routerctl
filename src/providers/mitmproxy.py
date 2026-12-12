"""Manage the local inspection proxy process and its router lifecycle."""
import asyncio
import hmac
import http.client
import json
import secrets
import os
from pathlib import Path
import socket
import subprocess
import threading
import time

from core.lan import lan_host

PROJECT = Path(__file__).resolve().parents[2]


def probe_tls(port):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=1)
    try:
        conn.request('GET', '/', headers={'Host':'10.73.0.1:8080'})
        response = conn.getresponse()
        return response.status == 200 and b'/routerctl.crt' in response.read()
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


TLS_PYTHON = PROJECT/'.out/tls-env/Scripts/python.exe'
TLS_BOOT = """
import os, sys, threading
def watch():
    sys.stdin.buffer.read()
    os._exit(0)
threading.Thread(target=watch, daemon=True).start()
from mitmproxy.tools.main import mitmdump
mitmdump()
"""


class TLSInspection:
    """Manage the per-device proxy until the viewer ends inspection."""

    def __init__(self, session):
        if not session.client:
            raise ValueError('Waiting for the device IP. Try again after the next packet.')
        if not TLS_PYTHON.exists():
            raise ValueError('Install mitmproxy in the .out/tls-env virtual environment for TLS inspection.')
        self.request = session.request
        backend = session.scope.backend
        self.client = str(lan_host(session.client, backend.LAN, backend.LAN_ADDRESS))
        self.mac, self.scope = session.target, session.scope
        self.root = self.scope.out/'tls-ca'/self.mac.replace(':', '')
        self.stop = threading.Event()
        self.status = 'Starting proxy…'
        self.ready = False
        self.active = False

    def route(self, action, port):
        self.request(['tls-proxy', action, self.client, self.mac, str(port)])

    def run(self):
        # The guest selects the peer before QEMU translates it to loopback.
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        env = dict(os.environ, ROUTERCTL_ROUTER=self.scope.id, ROUTERCTL_TLS_CLIENT=self.client)
        cmd = [str(TLS_PYTHON), '-I', '-B', '-c', TLS_BOOT, '-q', '--listen-host', '127.0.0.1',
               '--listen-port', str(port), '--set', 'confdir='+str(self.root),
               '--mode', 'reverse:https://10.73.0.1', '--set', 'keep_host_header=true',
               '--set', 'onboarding=false',
               '--set', 'connection_strategy=lazy', '--set', 'upstream_cert=false',
               '-s', str(PROJECT/'src/providers/mitm_addon.py'), '--set', 'routerctl_client=127.0.0.1']
        with subprocess.Popen(cmd, env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW) as proc:
            routed = False
            try:
                deadline = time.monotonic()+25
                while not self.stop.wait(.15):
                    if proc.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError('Could not start TLS inspection.')
                    if probe_tls(port):
                        break
                if self.stop.is_set():
                    return
                self.status = 'Connecting router…'
                self.route('setup', port)
                routed = True
                self.ready = True
                self.status = 'Waiting for certificate approval'
                cert = (self.root/'mitmproxy-ca-cert.pem').read_bytes()
                approval = self.root/'approved'
                while not self.stop.wait(.3):
                    if proc.poll() is not None:
                        raise RuntimeError('TLS inspection stopped.')
                    if not self.active and approval.exists() and approval.read_bytes() == cert:
                        self.route('active', port)
                        self.active = True
                        self.status = 'Active · HTTPS over TCP'
            finally:
                self.ready = self.active = False
                try:
                    if routed:
                        self.route('off', port)
                finally:
                    proc.terminate()


async def receive_events(path, receive_row, ready, dropped):
    token = secrets.token_hex(32)

    async def receive(reader, writer):
        try:
            async with asyncio.timeout(2):
                nonce = await reader.readexactly(32)
                writer.write(hmac.digest(token.encode(), nonce, 'sha256'))
                while line := await reader.readline():
                    sig, data = line[:64], line[64:-1]
                    if not hmac.compare_digest(sig, hmac.digest(token.encode(), data, 'sha256').hex().encode()):
                        return
                    receive_row(json.loads(data))
        except (ValueError, OSError, asyncio.IncompleteReadError):
            dropped()
        finally:
            writer.close()

    path.parent.mkdir(parents=True, exist_ok=True)
    async with await asyncio.start_server(receive, '127.0.0.1', 0) as server:
        descriptor = json.dumps([server.sockets[0].getsockname()[1], token])
        path.write_text(descriptor, encoding='ascii')
        ready()
        try:
            await server.serve_forever()
        finally:
            if path.exists() and path.read_text('ascii') == descriptor:
                path.unlink(missing_ok=True)

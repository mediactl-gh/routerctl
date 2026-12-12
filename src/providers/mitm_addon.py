"""mitmproxy addon for a managed, opted-in device or an existing explicit proxy.

Load with -s src/providers/mitm_addon.py --set routerctl_client=IP. No routing,
certificate changes, traffic modification or flow files. Same host as viewer.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import time
from collections import Counter, OrderedDict
from ipaddress import ip_address

pending = set()
managed = os.environ.get('ROUTERCTL_TLS_CLIENT')
approval = secrets.token_urlsafe(24)
gateway = '10.73.0.1'
counts = Counter()
connections = OrderedDict()
started = time.time()


def count(event):
    """Session totals only. Never persist destinations, URLs, headers or bodies."""
    if not managed:
        return
    counts[event] += 1
    path = endpoint(managed).with_suffix('.counts')
    try:
        tmp = path.with_suffix('.counts.tmp')
        tmp.write_text(json.dumps(dict(started=started, updated=time.time(), **counts)), 'ascii')
        tmp.replace(path)
    except OSError:
        pass


def running():
    count('ready')


def tls_established_client(data):
    if data.context.client.sni:
        count('client_tls_ok')


def tls_failed_client(data):
    if data.context.client.sni:
        reason = str(data.context.client.error).lower()
        category = next((s for s in ('unknown ca', 'certificate unknown', 'bad certificate',
                                     'certificate expired', 'disconnect', 'closed', 'reset')
                         if s in reason), 'other')
        count('client_tls_failed_'+category.replace(' ', '_'))
        if managed:
            failure(data.context.client, 'Client TLS failed · '+category)


def tls_failed_server(data):
    count('upstream_tls_failed')
    if managed and data.context.client.sni:
        failure(data.context.client, 'Upstream TLS failed')


def error(flow):
    if managed and flow.client_conn.sni:
        count('http_error')


def tls_clienthello(data):
    if managed and data.client_hello.sni:
        count('named_hello')
        # QEMU rewrites source ports, but preserves the ClientHello random.
        hello = data.client_hello.raw_bytes(wrap_in_record=False)
        connections[data.context.client.id] = hello[2:34].hex()
        if len(connections) > 1024:
            connections.popitem(last=False)
        # QEMU translates the destination. Only named HTTPS sites are supported.
        data.context.server.address = (data.client_hello.sni, 443)


def requestheaders(flow):
    if not managed:
        return
    from mitmproxy import ctx, http
    req = flow.request
    root = Path(ctx.options.confdir)
    allowed = root/'approved'
    if flow.client_conn.sni:
        if allowed.exists() and req.host == flow.client_conn.sni and flow.client_conn.tls:
            count('decoded_requests')
            return
        count('local_rejection')
        flow.response = http.Response.make(403)
        return

    # Local setup never opens an upstream connection or enters the timeline.
    flow.metadata['setup'] = True
    headers = {'Cache-Control':'no-store', 'X-Frame-Options':'DENY',
               'Referrer-Policy':'no-referrer'}
    if req.method != 'GET' or req.host_header not in (gateway+':8080', gateway+':8443'):
        flow.response = http.Response.make(404)
    elif req.path == '/' and not flow.client_conn.tls:
        headers['Content-Type'] = 'text/html; charset=utf-8'
        page = """<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">
<title>RouterCTL</title><style>body{font:18px/1.5 system-ui;margin:10vw auto;padding:1em;max-width:26em}</style>
<h2>Allow TLS inspection?</h2>
<p>This router can read HTTPS content from compatible apps on this device
when inspection is enabled, including future sessions.</p>
<a href="/routerctl.crt" download id="allow">Allow and download certificate</a>
<p id="status">Install as a CA certificate in Android Settings, then return here.</p>
<button id="verify" style="font:inherit;padding:.5em">Verify installed certificate</button>
<script>
let timer, busy=false;
const statusLine=document.getElementById('status');
async function check(){
  if(busy || document.hidden) return;
  busy=true;
  try {
    const result = await fetch('https://10.73.0.1:8443/check/TOKEN',{cache:'no-store'});
    if(result.ok){
      clearInterval(timer);
      timer=null;
      sessionStorage.removeItem('checking');
      document.body.textContent='Browser trust verified. You can close this tab.';
    } else {
      statusLine.textContent='Setup link expired. Refresh this page.';
    }
  } catch {
    statusLine.textContent='Trust check failed. After installing the CA, return here and tap Verify.';
  } finally { busy=false; }
}
function start(){
  clearInterval(timer);
  timer=setInterval(check,2500);
  sessionStorage.setItem('checking','TOKEN');
}
document.getElementById('allow').onclick=start;
document.getElementById('verify').onclick=()=>{start();check()};
document.addEventListener('visibilitychange',()=>{if(timer) check()});
if(sessionStorage.getItem('checking')==='TOKEN'){start();check()}
</script>"""
        flow.response = http.Response.make(200, page.replace('TOKEN', approval), headers)
    elif req.path == '/routerctl.crt' and not flow.client_conn.tls:
        headers['Content-Type'] = 'application/x-x509-ca-cert'
        headers['Content-Disposition'] = 'attachment; filename=routerctl.crt'
        flow.response = http.Response.make(200, (root/'mitmproxy-ca-cert.cer').read_bytes(), headers)
    elif (flow.client_conn.tls and req.path == '/check/'+approval
          and req.headers.get('origin') == 'http://10.73.0.1:8080'):
        headers['Access-Control-Allow-Origin'] = 'http://10.73.0.1:8080'
        allowed.write_bytes((root/'mitmproxy-ca-cert.pem').read_bytes())
        flow.response = http.Response.make(200, b'OK', headers)
    else:
        flow.response = http.Response.make(404)


async def server_connect(data):
    if not managed:
        return
    # Never turn the router PC into a gateway to its own local services.
    host, port = data.server.address
    try:
        answers = await asyncio.get_running_loop().getaddrinfo(host, port, socket.AF_INET,
                                                               socket.SOCK_STREAM)
        for *_, address in answers:
            ip = ip_address(address[0])
            if ip.is_global and not ip.is_multicast:
                data.server.address = address
                return
    except OSError:
        pass
    data.server.error = 'Inspection requires a public destination'


def endpoint(client):
    scope = os.environ.get('ROUTERCTL_ROUTER', 'default')
    if not re.fullmatch('[a-z0-9][a-z0-9_-]{0,30}', scope):
        raise ValueError('Invalid router ID')
    root = Path(__file__).resolve().parents[2]/'.out'
    if scope != 'default':
        legacy = root.parent/'.config'/'hotspots'/scope/'provider.conf'
        group = 'hotspots' if legacy.is_file() and legacy.read_text(encoding='utf-8-sig').strip() != 'recording' else 'routers'
        root = root/group/scope
    return root/'state'/('proxy-'+client+'.json')


def load(loader):
    loader.add_option('routerctl_client', str, '', 'Single enrolled peer IP to share with routerctl')


def failure(client, title):
    queue(client, [[time.time(), client.peername[1], client.sni, 443, client.id,
                    False, '', connections.get(client.id, ''), title]])


def messages(flow):
    req = flow.request
    for up, msg in ((True, req), (False, flow.response)):
        if msg is None:
            continue
        title = req.method+' '+req.path if up else str(msg.status_code)+' '+msg.reason
        if msg.is_http2:
            title = 'HTTP/2 '+title
        headers = [f'{k}: {v}' for k, v in msg.headers.items()
                   if k.lower() in ('content-type', 'content-encoding', 'content-length')]
        body = (msg.raw_content or b'')[:32768]
        raw = ('\r\n'.join([title[:512], *headers])[:2048]+'\r\n\r\n').encode()+body
        record = [msg.timestamp_start, flow.client_conn.peername[1], req.host, req.port,
                  flow.id, up, base64.b64encode(raw).decode()]
        if managed:
            record.extend([connections.get(flow.client_conn.id, ''), ''])
        yield record


async def publish(client, records):
    from mitmproxy import ctx
    peer = client.peername
    if not peer or peer[0] != ctx.options.routerctl_client:
        return
    writer = None
    try:
        port, token = json.loads(endpoint(managed or peer[0]).read_text('ascii'))
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        nonce = secrets.token_bytes(32)
        writer.write(nonce)
        proof = await reader.readexactly(32)
        if not hmac.compare_digest(proof, hmac.digest(token.encode(), nonce, hashlib.sha256)):
            return
        sent = 'sent_to_viewer'
        for record in records:
            if len(record) > 7 and record[-1]:
                sent = 'failure_sent'
            payload = json.dumps(record).encode()
            writer.write(hmac.digest(token.encode(), payload, 'sha256').hex().encode()+payload+b'\n')
        await writer.drain()
        count(sent)
    finally:
        if writer:
            writer.close()


async def send(client, records):
    try:
        await asyncio.wait_for(publish(client, records), .2)
    except (OSError, ValueError, asyncio.IncompleteReadError):
        pass


def response(flow):
    if flow.metadata.get('setup') or (managed and not flow.server_conn.timestamp_start):
        return
    if managed and flow.client_conn.sni and flow.server_conn.timestamp_start:
        count('http_'+str(flow.response.status_code//100)+'xx')
        if flow.request.raw_content:
            count('requests_with_body')
        if flow.response.raw_content:
            count('responses_with_body')
    queue(flow.client_conn, messages(flow))


def queue(client, records):
    # A slow or absent viewer must never hold up the enrolled client's traffic.
    if len(pending) < 16:
        task = asyncio.create_task(send(client, records))
        pending.add(task)
        task.add_done_callback(pending.discard)

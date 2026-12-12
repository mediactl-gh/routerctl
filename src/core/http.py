"""HTTP/1 start lines, headers and message framing."""
from ipaddress import ip_address
import re
import zlib
from urllib.parse import urlsplit

from .dns import domain


def parse_request_line(line):
    match = re.fullmatch(rb'(GET|HEAD|POST|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE) [!-~]+ HTTP/1\.[01]', line)
    if not match:
        raise ValueError('Invalid request line')
    return match[1].decode('ascii'), line.split()[1].partition(b'?')[0]


def parse_status_line(line):
    match = re.fullmatch(rb'HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?', line)
    if not match:
        raise ValueError('Invalid status line')
    return int(match[1])


def http_headers(prefix, outbound):
    """Return parsed fields, or None until the first header is complete."""
    end = prefix.find(b'\r\n\r\n')
    if end < 0:
        return None
    line, *headers = bytes(prefix[:end]).split(b'\r\n')
    if outbound:
        method, path = parse_request_line(line)
        result = dict(method=method, path=path)
        name, key = b'host', 'host'
    else:
        result = dict(status=parse_status_line(line))
        name, key = b'content-type', 'content_type'
    values = []
    for header in headers:
        k, sep, v = header.partition(b':')
        if sep and k.lower() == name:
            values.append(v.strip())
    if len(values) == 1:
        value = values[0].lower()
        if outbound and re.fullmatch(rb'[a-z0-9._-]{1,253}(?::[0-9]{1,5})?', value):
            result[key] = value.decode('ascii')
        if not outbound:
            mime = value.partition(b';')[0].strip()
            if re.fullmatch(rb'[a-z0-9.+_-]{1,64}/[a-z0-9.+_-]{1,64}', mime):
                result[key] = mime.decode('ascii')
    return result


def http_message(buf, *, limit):
    """Return one complete, bounded HTTP/1 message and the bytes consumed."""
    end = buf.find(b'\r\n\r\n')
    if end < 0:
        return
    head, pos = bytes(buf[:end]), end+4
    if not re.search(rb'(?im)^transfer-encoding:\s*chunked', head):
        length = re.search(rb'(?im)^content-length:\s*(\d{1,10})', head)
        size = pos+(int(length[1]) if length else 0)
        if size <= min(limit, len(buf)):
            return bytes(buf[:size]), size
        return
    body = bytearray()
    while pos < min(len(buf), limit):
        end = buf.find(b'\r\n', pos)
        if end < 0:
            return
        value = buf[pos:end].partition(b';')[0]
        if not re.fullmatch(rb'[0-9a-fA-F]{1,8}', value):
            return
        size, pos = int(value, 16), end+2
        if not size:
            trailer = buf.find(b'\r\n\r\n', end)
            if trailer >= 0:
                return head+b'\r\n\r\n'+body, trailer+4
            return
        if buf[pos+size:pos+size+2] != b'\r\n':
            return
        body.extend(buf[pos:pos+size])
        pos += size+2


HTTP = re.compile(rb'(?:GET|POST|PUT|PATCH|HEAD|DELETE|OPTIONS|CONNECT|HTTP/1\.[01]) ')
PRIVATE = re.compile(rb'(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key):[^\r\n]*')


def safe_header(match):
    name = match[1]
    if name.lower() != b'set-cookie':
        return name+b': [hidden]'
    pair, *attrs = match[0].partition(b':')[2].strip().split(b';')
    cookie, _, value = pair.partition(b'=')
    flags = [a.strip() for a in attrs if a.strip().lower().partition(b'=')[0] in
             (b'path', b'domain', b'secure', b'httponly', b'samesite', b'expires', b'max-age', b'partitioned')]
    return name+b': '+b'; '.join([cookie[:80]+f'=[{len(value)} bytes]'.encode(), *flags])


def request_host(data):
    match = re.search(rb'(?im)^Host:[ \t]*([a-z0-9_.-]+)(?::\d+)?[ \t]*\r?$', data.partition(b'\r\n\r\n')[0])
    return match[1].decode().lower().rstrip('.') if match else ''


def redact(data):
    return PRIVATE.sub(safe_header, data)


def response_status(data):
    if data.startswith(b'HTTP/'):
        return data.partition(b'\r\n')[0][:160].partition(b' ')[2].decode('utf8', 'replace')
    return ''


FRAMING = {'content-length', 'connection', 'keep-alive', 'proxy-connection', 'trailer', 'upgrade'}


def request_target(value, method):
    url = urlsplit(value)
    if (not re.fullmatch(r'[!-~]+', value) or '#' in value or url.scheme != 'http'
            or not url.hostname or url.username is not None or url.port == 0):
        raise ValueError('Expected an HTTP URL over TCP')
    try:
        host = str(ip_address(url.hostname))
    except ValueError:
        host = domain(url.hostname)
    if method is not None and not re.fullmatch(r'[A-Z][A-Z0-9_-]*', method):
        raise ValueError('Expected an uppercase HTTP method')
    target = (url.path or '/') + ('?' + url.query if '?' in value else '')
    return host, url.port or 80, target


def parse_response(raw, *, header_limit):
    boundary = re.search(rb'\r?\n\r?\n', raw[:header_limit+4])
    if not boundary:
        raise ValueError('Expected a blank line before the HTTP response body')
    head, body = raw[:boundary.start()], raw[boundary.end():]
    lines = head.splitlines()
    if not lines:
        raise ValueError('Expected an HTTP status line')
    first, *fields = lines
    match = re.fullmatch(rb'HTTP/1\.[01] ([0-9]{3})(?: [ -~]*)?', first)
    if len(head) > header_limit or not match:
        raise ValueError('Expected an HTTP/1.x response with a status line and blank line before the body')
    return int(match[1]), [field.decode('latin-1') for field in fields], body


def response_headers(status, headers, body):
    if not 200 <= status <= 599:
        raise ValueError('Use a status code from 200 to 599')
    if status in (204, 205, 304) and body:
        raise ValueError(f'HTTP {status} takes no body')
    fields = []
    for header in headers:
        name, colon, value = header.partition(':')
        if (not colon or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)
                or not re.fullmatch(r'[\t\x20-\x7e\x80-\xff]*', value)):
            raise ValueError('Expected an HTTP header in Name: Value form')
        if name.lower() == 'transfer-encoding':
            raise ValueError('Supply the decoded body without Transfer-Encoding')
        if name.lower() not in FRAMING:
            fields.append((name, value.strip()))
    return fields


def format_response(status, headers, body):
    head = '\r\n'.join([f'HTTP/1.1 {status}', *(f'{key}: {value}' for key, value in headers)])
    return head.encode('latin-1') + b'\r\n\r\n' + body


def decode_content(body, limit):
    """Return the original HTTP header prefix and bounded decoded content."""
    head, sep, data = body.partition(b'\r\n\r\n')
    if not sep:
        head, data = b'', body
    encoding = re.search(rb'(?im)^content-encoding:\s*(gzip|deflate)', head)
    if encoding:
        try:
            data = zlib.decompressobj(31 if encoding[1].lower() == b'gzip' else 15).decompress(data, limit)
        except zlib.error:
            pass
    return head + sep, data

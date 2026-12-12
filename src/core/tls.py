"""TLS Hello records, fingerprints and identifier names."""
import hashlib
import re


class _TLSReader:
    def __init__(self, data):
        self.data = memoryview(data)

    def take(self, size):
        if size > len(self.data):
            raise ValueError('Short TLS field')
        value = self.data[:size]
        self.data = self.data[size:]
        return value

    def number(self, width=2):
        return int.from_bytes(self.take(width), 'big')

    def vector(self, width=2):
        return self.take(self.number(width))

    def codes(self, width=2):
        values = _TLSReader(self.vector(width))
        return [values.number() for _ in range(0, len(values.data), 2)]


def is_grease(code):
    return (code >> 8) == (code & 255) and (code & 15) == 10


def _fingerprints(legacy, suites, extensions, groups, points, versions, signatures, alpn):
    # JA3 preserves wire order. JA4 sorts only cipher and extension IDs.
    def clean(values):
        return [v for v in values if not is_grease(v)]

    def hexes(values):
        return ','.join(f'{v:04x}' for v in values)

    def digest(text):
        return hashlib.sha256(text.encode()).hexdigest()[:12] if text else '0'*12

    ciphers, kinds = clean(suites), clean(extensions)
    raw = ','.join([str(legacy), *('-'.join(map(str, ids)) for ids in
                                   (ciphers, kinds, clean(groups), points))])
    ja3 = hashlib.md5(raw.encode(), usedforsecurity=False).hexdigest()
    highest = max(clean(versions), default=legacy)
    version = {0x0300:'s3', 0x0301:'10', 0x0302:'11', 0x0303:'12', 0x0304:'13'}.get(highest, '00')
    protocol = '00'
    if alpn:
        edge = alpn[:1]+alpn[-1:]
        protocol = edge.decode('ascii') if edge.isalnum() else alpn.hex()[0]+alpn.hex()[-1]
    host = 'd' if 0 in kinds else 'i'
    prefix = f't{version}{host}{min(99,len(ciphers)):02}{min(99,len(kinds)):02}{protocol}'
    ext = hexes(sorted(v for v in kinds if v not in (0, 16)))
    sig = hexes(clean(signatures))
    if ext and sig:
        ext += '_'+sig
    return dict(ja3=ja3, ja4=f'{prefix}_{digest(hexes(sorted(ciphers)))}_{digest(ext)}')


def _extensions(body, fields):
    hello = _TLSReader(body)
    legacy = hello.number()
    hello.take(32)
    hello.vector(1)
    suites = hello.codes()
    if not suites:
        raise ValueError('Missing cipher suites')
    hello.vector(1)
    result = {}
    details = 'details' in fields
    fingerprint = details or 'fingerprints' in fields
    kinds, groups, points, versions, signatures, shares = [], [], [], [], [], []
    first_alpn = b''
    items = _TLSReader(hello.vector() if hello.data else b'')
    if hello.data:
        raise ValueError('Trailing ClientHello data')
    while items.data:
        kind = items.number()
        kinds.append(kind)
        field = _TLSReader(items.vector())
        if kind == 0 and 'sni' in fields:
            names = _TLSReader(field.vector())
            if names.number(1) == 0:
                name = bytes(names.vector())
                if re.fullmatch(rb'[A-Za-z0-9._-]{1,253}', name):
                    result['sni'] = name.decode('ascii').lower()
        elif kind == 16 and (fingerprint or 'alpn' in fields):
            protocols = _TLSReader(field.vector())
            offered = []
            while protocols.data:
                protocol = bytes(protocols.vector(1))
                if not offered:
                    first_alpn = protocol
                offered.append(protocol.decode() if protocol.isascii() and protocol.decode().isprintable()
                               else '0x'+protocol.hex())
            if offered and 'alpn' in fields:
                result['alpn'] = offered if details else [v[:64] for v in offered[:8]]
        elif kind == 43 and (fingerprint or 'versions' in fields):
            versions = field.codes(1)
        elif kind == 10 and fingerprint:
            groups = field.codes()
        elif kind == 11 and fingerprint:
            points = list(field.vector(1))
        elif kind == 13 and fingerprint:
            signatures = field.codes()
        elif kind == 51 and details:
            keys = _TLSReader(field.vector())
            while keys.data:
                shares.append(keys.number())
                keys.vector()  # Never retain key material.
        elif kind == 0xfe0d:
            result['ech_extension'] = True
    if 'versions' in fields:
        result['versions'] = [_version(v) for v in (versions or [legacy]) if not is_grease(v)][:8]
    if fingerprint:
        result.update(_fingerprints(legacy, suites, kinds, groups, points, versions, signatures, first_alpn))
    if details:
        result.update(legacy_version=legacy, version_ids=versions, cipher_suites=suites,
                      extensions=kinds, groups=groups, point_formats=points, signature_algorithms=signatures,
                      key_shares=shares, psk=41 in kinds, ech_extension=0xfe0d in kinds)
    return result


def _version(code):
    return f'1.{code-769}' if 769 <= code <= 772 else f'0x{code:04x}'


CIPHERS = {
    0x1301:'TLS_AES_128_GCM_SHA256', 0x1302:'TLS_AES_256_GCM_SHA384',
    0x1303:'TLS_CHACHA20_POLY1305_SHA256', 0x1304:'TLS_AES_128_CCM_SHA256',
    0x1305:'TLS_AES_128_CCM_8_SHA256', 0x00ff:'TLS_EMPTY_RENEGOTIATION_INFO_SCSV',
    0xc02b:'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', 0xc02c:'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
    0xc02f:'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 0xc030:'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
    0xcca8:'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256', 0xcca9:'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
    0xc013:'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA', 0xc014:'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA',
    0x009c:'TLS_RSA_WITH_AES_128_GCM_SHA256', 0x009d:'TLS_RSA_WITH_AES_256_GCM_SHA384',
    0x002f:'TLS_RSA_WITH_AES_128_CBC_SHA', 0x0035:'TLS_RSA_WITH_AES_256_CBC_SHA',
}
EXTENSIONS = {
    0:'server_name', 5:'status_request', 10:'supported_groups', 11:'ec_point_formats',
    13:'signature_algorithms', 16:'application_layer_protocol_negotiation', 18:'signed_certificate_timestamp',
    21:'padding', 22:'encrypt_then_mac', 23:'extended_master_secret', 27:'compress_certificate',
    28:'record_size_limit', 35:'session_ticket', 41:'pre_shared_key', 42:'early_data',
    43:'supported_versions', 44:'cookie', 45:'psk_key_exchange_modes', 47:'certificate_authorities',
    49:'post_handshake_auth', 50:'signature_algorithms_cert', 51:'key_share', 57:'quic_transport_parameters',
    0x4469:'application_settings', 0xfe0d:'encrypted_client_hello', 0xff01:'renegotiation_info',
}
SIGNATURES = {
    0x0201:'rsa_pkcs1_sha1', 0x0203:'ecdsa_sha1', 0x0401:'rsa_pkcs1_sha256',
    0x0501:'rsa_pkcs1_sha384', 0x0601:'rsa_pkcs1_sha512', 0x0403:'ecdsa_secp256r1_sha256',
    0x0503:'ecdsa_secp384r1_sha384', 0x0603:'ecdsa_secp521r1_sha512', 0x0804:'rsa_pss_rsae_sha256',
    0x0805:'rsa_pss_rsae_sha384', 0x0806:'rsa_pss_rsae_sha512', 0x0807:'ed25519', 0x0808:'ed448',
    0x0809:'rsa_pss_pss_sha256', 0x080a:'rsa_pss_pss_sha384', 0x080b:'rsa_pss_pss_sha512',
}


def cipher_name(code):
    return CIPHERS.get(code, f'0x{code:04x}')


def group_name(code):
    return {23:'P-256', 24:'P-384', 25:'P-521', 29:'X25519', 30:'X448',
            4588:'X25519MLKEM768'}.get(code, f'0x{code:04x}')


def _server_hello(body, details):
    hello = _TLSReader(body)
    version = hello.number()
    random = hello.take(32)
    retry = random.hex() == 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c'
    hello.vector(1)
    cipher = hello.number()
    hello.take(1)
    kinds = []
    result = {}
    extensions = _TLSReader(hello.vector() if hello.data else b'')
    if hello.data:
        raise ValueError('Trailing ServerHello data')
    while extensions.data:
        kind = extensions.number()
        kinds.append(kind)
        data = _TLSReader(extensions.vector())
        if kind == 43:
            version = data.number()
        elif kind == 51 and details:
            result['key_share'] = data.number()
        elif kind == 16:
            protocol = bytes(_TLSReader(data.vector()).vector(1))
            if protocol.isascii() and protocol.decode().isprintable():
                result['selected_alpn'] = protocol.decode()
    if retry:
        result['hello_retry_request'] = True
    else:
        result.update(selected_version=_version(version), selected_cipher=cipher)
    if details:
        result.update(extensions=kinds, psk_selected=41 in kinds)
    return result


def read_hello(prefix, client, fields, *, limit):
    """Decode the first handshake and return its record boundary, or wait for more bytes."""
    expected = 1 if client else 2
    handshake = bytearray()
    pos = 0
    while pos + 5 <= len(prefix):
        if prefix[pos:pos+2] != b'\x16\x03':
            raise ValueError('Expected handshake record')
        size = int.from_bytes(prefix[pos+3:pos+5], 'big')
        pos += 5
        if not size or pos + size > limit:
            raise ValueError('Invalid or oversized record')
        if pos + size > len(prefix):
            return None, 0
        handshake.extend(prefix[pos:pos+size])
        pos += size
        if handshake[0] != expected:
            raise ValueError('Unexpected handshake type')
        if len(handshake) >= 4:
            end = 4 + int.from_bytes(handshake[1:4], 'big')
            if end > limit:
                raise ValueError('Oversized handshake')
            if len(handshake) >= end:
                body = handshake[4:end]
                facts = _extensions(body, fields) if client else _server_hello(body, 'details' in fields)
                return facts, pos
    return None, 0


def client_random(record):
    return record[11:43].hex() if len(record) >= 43 else ''


def is_record(buf):
    return buf[0] in (20, 21, 22, 23) and (len(buf) < 2 or buf[1] == 3)


def decode_record(buf, *, limit, final):
    """Return kind, facts and consumed length once a complete record is available."""
    if len(buf) < 5:
        return
    size = 5 + int.from_bytes(buf[3:5], 'big')
    if size > len(buf):
        return
    kind = {20:'change_cipher', 21:'alert', 22:'handshake', 23:'application_data'}[buf[0]]
    facts = {}
    if buf[0] == 22 and size > 5 and buf[5] in (1, 2):
        kind = 'client_hello' if buf[5] == 1 else 'server_hello'
        try:
            parsed, consumed = read_hello(buf, buf[5] == 1, ('sni','alpn','versions','details'), limit=limit)
            if parsed is None and not final and len(buf) < limit:
                return
            facts = parsed or {}
            size = consumed or size
        except ValueError:
            pass
    return kind, facts, size


PREFIX_LIMIT = 8192

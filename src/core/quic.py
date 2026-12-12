"""QUIC long header parsing."""


def read_varint(data, pos):
    if not 0 <= pos < len(data):
        return
    width = 1 << (data[pos] >> 6)
    if pos + width > len(data):
        return
    value = int.from_bytes(data[pos:pos+width], 'big') & ((1 << (8*width-2))-1)
    return value, pos + width


def quic_initial(data):
    """Recognize a client Initial header without retaining IDs, tokens or ciphertext."""
    if len(data) < 1200:
        return
    version = {(0xc0, 1): 'v1', (0xd0, 0x6b3343cf): 'v2'}.get(
        (data[0] & 0xf0, int.from_bytes(data[1:5], 'big')))
    if not version:
        return
    pos = 5
    for _ in range(2):
        if data[pos] > 20:
            return
        pos += 1 + data[pos]
    # Token length and protected packet length use QUIC variable integers.
    for _ in range(2):
        parsed = read_varint(data, pos)
        if parsed is None:
            return
        size, pos = parsed
        pos += size
        if pos > len(data):
            return
    if size >= 20:
        return version


def transaction(data, up, initial):
    """Match the client's source connection ID with the server's destination ID."""
    if len(data) < 7 or data[0] & 0xc0 != 0xc0 or (up and not initial):
        return ()
    pos = 6 + data[5]
    if data[5] > 20 or pos >= len(data) or data[pos] > 20 or pos+1+data[pos] > len(data):
        return ()
    cid = data[pos+1:pos+1+data[pos]] if up else data[6:pos]
    if cid and data[1:5] in (b'\0\0\0\1', b'\x6b\x33\x43\xcf'):
        return data[1:5], cid
    return ()


def possible_initial(frame, offset):
    return len(frame) >= offset+1200 and frame[offset] & 0xc0 == 0xc0

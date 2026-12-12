"""TCP flags and contiguous segment handling."""
from collections import OrderedDict

FIN, SYN, RST, ACK = 1, 2, 4, 16


def sequence_offset(seq, base):
    """Signed distance in the 32-bit TCP sequence space."""
    return (seq - base + 2**31) % 2**32 - 2**31


def append_segment(prefix, initial, seq, payload, limit):
    """Append only new contiguous bytes, starting after the SYN."""
    offset = sequence_offset(seq, initial + 1)
    if not 0 <= offset <= len(prefix):
        raise ValueError('Missing TCP segment')
    extra = payload[len(prefix)-offset:]
    if not extra:
        return False
    prefix.extend(extra[:limit-len(prefix)])
    return True


class Handshakes:
    """Track expected final ACKs, bounded by the number of pending handshakes."""
    def __init__(self, limit=256):
        self.replies = OrderedDict()
        self.limit = limit

    def observe(self, stream, up, flags, seq, ack):
        if flags & SYN:
            if up:
                self.replies.pop(stream, None)
                return 'syn'
            if flags & ACK:
                self.replies[stream] = (ack, (seq+1) % 2**32)
                if len(self.replies) > self.limit:
                    self.replies.popitem(last=False)
                return 'syn_ack'
        elif up and flags & ACK and self.replies.get(stream) == (seq, ack):
            self.replies.pop(stream)
            return 'ack'


class Streams:
    """Reassemble contiguous bytes by direction. The consumer drains complete messages."""
    def __init__(self, limit):
        self.parts = OrderedDict()
        self.limit = limit

    def feed(self, key, up, flags, seq, data):
        gap = None
        direction = key, up
        if flags & SYN:
            self.parts.pop(direction, None)
            if up:
                self.parts.pop((key, False), None)
            seq = (seq+1) % 2**32
        if not data and not flags & (FIN | RST | SYN):
            return
        expected, buf = self.parts.pop(direction, (seq, bytearray()))
        end_seq = (seq+len(data)) % 2**32
        delta = sequence_offset(seq, expected)
        if delta > 0:
            gap = delta, bytes(buf)
            buf.clear()
        elif delta < 0:
            data = data[-delta:]
        if data:
            expected = end_seq
            buf.extend(data)
        if not flags & (FIN | RST):
            self.parts[direction] = expected, buf
            if len(self.parts) > self.limit:
                self.parts.popitem(last=False)
        return buf, gap, seq

from hashlib import sha256
import json
import struct


def encode(data):
    return sha256(data).hexdigest().encode() + b'\n' + data + b'.\n'


def read_json(stream, limit):
    return json.loads(stream.readline(limit))


def write_json(stream, value):
    stream.write(json.dumps(value).encode('ascii') + b'\n')


def read_frame(stream):
    def exact(n):
        data=bytearray()
        while len(data)<n:
            chunk=stream.recv(n-len(data))
            if not chunk:raise EOFError
            data.extend(chunk)
        return bytes(data)
    size=int.from_bytes(exact(4),'big')
    if not 14<=size<=1518:raise ValueError(f'Invalid Ethernet size {size}')
    return exact(size)

def write_frame(stream,data):
    stream.sendall(struct.pack('!I',len(data))+data)

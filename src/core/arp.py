"""Ethernet/IPv4 ARP requests and replies."""
from socket import inet_ntoa


def is_valid(frame):
    return (len(frame) >= 42 and frame[12:20] == b'\x08\x06\0\1\x08\0\6\4' and
            frame[20:22] in (b'\0\1', b'\0\2'))


def decode_message(data):
    return dict(sender=inet_ntoa(data[14:18]), sender_mac=data[8:14].hex(':'),
                target=inet_ntoa(data[24:28]), request=data[7] == 1)

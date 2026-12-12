import secrets

ACTIONS = ('show',)


def ssid(value):
    if not (1 <= len(value.encode('utf-8')) <= 32 and value.isprintable()):
        raise ValueError('Use 1-32 printable UTF-8 bytes for the SSID.')
    return value


def password(value):
    if not (8 <= len(value) <= 63 and value.isascii() and value.isprintable()):
        raise ValueError('Use 8–63 printable ASCII characters.')
    return value


def generate_password():
    def group():
        return ''.join(secrets.choice(pool) for pool in ('bcdfghkmnprstw', 'aeiou') * 2)
    return '-'.join(group() for _ in range(3))

def route(network, gateway):
    return f'{network} via {gateway}'


def neighbors(raw):
    return {row[0]: row[-1] for row in map(str.split, raw.splitlines()) if row}

import re


def render(name, rule, lan, wan, lan_address):
    opts, param = rule.matches, rule.parameter
    incoming, outgoing = (lan, wan) if rule.direction == 'out' else (wan, lan)
    fields = [f'iifname "{incoming}" oifname "{outgoing}"']
    for key, field in [('mac', 'ether saddr'), ('src', 'ip saddr'), ('dst', 'ip daddr')]:
        if key in opts:
            fields.append(f'{field} {opts[key]}')
    proto = opts.get('proto')
    if 'sport' in opts or 'dport' in opts:
        for key in ('sport', 'dport'):
            if key in opts:
                value = opts[key]
                if ',' in value:
                    value = '{ ' + value.replace(',', ', ') + ' }'
                fields.append(f'{proto} {key} {value}')
    elif proto:
        fields.append('ip protocol ' + proto)
    if rule.action == 'redirect':
        fields[0] = f'iifname "{lan}"'
        fields.append(f'counter dnat to {lan_address}:{param} comment "{name}"')
        return ('add rule ip router redirects ' + ' '.join(fields) +
                f'\nfirewall add rule ip router redirected_input {proto} dport {param} accept')
    verdict = 'accept' if rule.action == 'allow' else 'drop'
    if rule.action == 'rate-limit':
        amount, unit = re.fullmatch(r'([0-9]+)(.+)', param).groups()
        if unit == 'cps':
            fields.append('ct state new')
        suffix = {'B/s':' bytes','kB/s':' kbytes','MB/s':' mbytes'}.get(unit, '')
        fields.append(f'limit rate over {amount}{suffix}/second')
    if rule.action == 'mark':
        verdict = f'meta mark set {int(param)}'
    if rule.action == 'drop' and rule.direction == 'out':
        match = ' '.join(fields)
        fields.append(f'limit rate 3/second log prefix "DENY rule {name} "\nfirewall add rule ip router managed {match}')
    fields.append(f'counter {verdict} comment "{name}"')
    return 'add rule ip router managed ' + ' '.join(fields)


def state(raw):
    rules, _, egress = raw.partition('table netdev forwarded')
    defaults = {}
    for hook in ('input', 'forward'):
        match = re.search(rf'chain {hook}\s*\{{\s*type filter hook {hook} [^;]+;\s*policy (\w+);', rules)
        defaults[hook] = match[1] if match else 'unknown'
    held = re.search(r'set held\s*\{(.*?)\n\s*\}', rules, re.S)
    addresses = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', held[1]) if held else []
    forwarded = {}
    for direction, packets, size in re.findall(r'chain (up|down)\s*\{[^}]*?counter packets (\d+) bytes (\d+)', egress):
        forwarded[direction + '_packets'] = int(packets)
        forwarded[direction] = int(size)
    denies = re.findall(r'ether saddr [^\n]*?drop comment "(deny-[a-z0-9_-]+)"', rules)
    return dict(firewall_policy=defaults, held=addresses, deny_rules=denies,
                forwarded=forwarded if len(forwarded) == 4 else None)


FLOW=re.compile(r' (FLOW|REPLY|HOLD) IN=')


def endpoints(line, kind):
    data = dict(re.findall(r'\b(SRC|DST|PROTO|SPT|DPT)=(\S+)', line))
    if not all(k in data for k in ('SRC', 'DST', 'PROTO', 'SPT', 'DPT')):
        return
    src, dst, sport, dport = (data[k] for k in ('SRC', 'DST', 'SPT', 'DPT'))
    if kind != 'FLOW':
        src, dst, sport, dport = dst, src, dport, sport
    if re.fullmatch(r'[0-9]{1,5}', sport) and re.fullmatch(r'[0-9]{1,5}', dport):
        return src, data['PROTO'], int(sport), dst, int(dport)


def flow_event(line):
    match = FLOW.search(line)
    if match and (peer := endpoints(line, match[1])):
        return match[1], peer


def denied_flow(line, lan_if):
    match = re.search(rf' DENY rule (\S+) IN={re.escape(lan_if)} ', line)
    if match and (peer := endpoints(line, 'FLOW')):
        frame = re.search(r' MAC=(?:[a-fA-F0-9]{2}:){6}([a-fA-F0-9:]{17})', line)
        return match[1], peer, frame[1].lower() if frame else None

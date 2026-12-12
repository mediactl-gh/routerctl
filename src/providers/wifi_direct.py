import sys, subprocess, json, time, threading
from contextlib import contextmanager
from xml.etree import ElementTree

from core.lan import mac
from .runtime import winrt

sys.path.insert(0, str(winrt()))
from winrt.system import unbox_string
from winrt.windows.devices.enumeration import DeviceInformation
from winrt.windows.devices.wifidirect import (WiFiDirectAdvertisementPublisher,
    WiFiDirectConnectionListener, WiFiDirectConnectionStatus, WiFiDirectDevice)
from winrt.windows.security.credentials import PasswordCredential


def recent_peers(ssid):
    """Read hosted-network joins for this SSID. Event 20019 carries the peer MAC."""
    peers = set()
    try:
        xml = subprocess.check_output([
            'wevtutil.exe', 'qe', 'Microsoft-Windows-WLAN-AutoConfig/Operational',
            '/q:*[System[EventID=20019 and TimeCreated[timediff(@SystemTime) <= 30000]]]', '/rd:true', '/c:128', '/f:xml',
            '/e:Events', '/uni:true'], timeout=3, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW)
        for event in ElementTree.fromstring(xml.decode('utf-16')):
            fields = {n.get('Name'): n.text for n in event.findall('./{*}EventData/{*}Data')}
            if fields.get('SSID') == ssid and fields.get('PeerMAC'):
                peers.add(mac(fields['PeerMAC']))
    except (OSError, subprocess.SubprocessError, ElementTree.ParseError, ValueError):
        return set()
    return peers


def peer_address(info, ssid, log):
    key = 'System.Devices.Aep.DeviceAddress'
    try:
        details = info
        if not info.properties.get(key):
            details = DeviceInformation.create_from_id_async(info.id, [key], info.kind).get()
        if details and details.properties.get(key):
            return mac(unbox_string(details.properties[key]).replace('-', ':'))
    except (OSError, ValueError, TypeError):
        pass
    # Some legacy interfaces omit the address. Only accept a unique match
    # against actual station MACs reported by WLAN for this hotspot.
    matches = [peer for peer in recent_peers(ssid) if peer in info.id.lower().replace('-', ':')]
    if len(matches) == 1:
        log('Wi-Fi Direct client MAC resolved from the WLAN event log')
        return matches[0]


@contextmanager
def sessions(ssid, log, emit):
    listener = WiFiDirectConnectionListener()
    peers = {}
    lock = threading.Lock()

    def requested(sender, args):
        try:
            request = args.get_connection_request()
            info = request.device_information
            device = WiFiDirectDevice.from_id_async(info.id).get()
            if device is None:
                log('Wi-Fi Direct could not open the client session')
                return
        except OSError as error:
            log(f'Wi-Fi Direct connection failed: {error}')
            return
        address = peer_address(info, ssid, log)
        key = address or info.id
        if not address:
            log('Wi-Fi Direct client connected without a known MAC')

        def report(up):
            if address:
                emit(dict(protocol='Wi-Fi', mac=address, timestamp=time.time(),
                    ssid=ssid, up=up, message='Associated' if up else 'Disconnected'))

        def changed(client, _):
            with lock:
                if not peers or peers.get(key) is not device:
                    return
                if client.connection_status != WiFiDirectConnectionStatus.DISCONNECTED:
                    return
                del peers[key]
                report(False)
            device.close()

        # Windows requires an open device for the lifetime of each session.
        device.add_connection_status_changed(changed)
        with lock:
            if peers is not None:
                old = peers.get(key)
                peers[key] = device
                report(True)
            else:  # Shutdown while FromIdAsync was pending.
                old = device
        if old is not None:
            old.close()
        changed(device, None)

    token = listener.add_connection_requested(requested)
    try:
        yield
    finally:
        listener.remove_connection_requested(token)
        with lock:
            devices, peers = peers, None
        for device in devices.values():
            device.close()


def active():
    ps="""$ErrorActionPreference='Stop'
    Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -like '*Wi-Fi Direct*' -and $_.Status -eq 'Up' } | ForEach-Object {
    [PSCustomObject]@{guid=$_.InterfaceGuid;mac=$_.MacAddress;ip=@((Get-NetIPAddress -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue).IPAddress)} | ConvertTo-Json -Compress }"""
    data=subprocess.check_output(['powershell.exe','-NoProfile','-Command',ps])
    return [json.loads(x) for x in data.splitlines() if x]


@contextmanager
def access_point(log, emit, credentials):
    if active():
        raise RuntimeError('Stop Windows Mobile hotspot or other Wi-Fi Direct sessions first.')
    ssid, passphrase = credentials
    ap = WiFiDirectAdvertisementPublisher()
    ap.advertisement.is_autonomous_group_owner_enabled = True
    legacy = ap.advertisement.legacy_settings
    legacy.is_enabled = True
    legacy.ssid = ssid
    password = PasswordCredential()
    password.password = passphrase
    legacy.passphrase = password
    with sessions(ssid, log, emit):
        try:
            ap.start()
            time.sleep(4)
            adapters = active()
            if len(adapters) != 1 or ap.status.name != 'STARTED':
                raise RuntimeError('No dedicated Wi-Fi Direct adapter')
            yield adapters[0], ssid
        finally:
            ap.stop()

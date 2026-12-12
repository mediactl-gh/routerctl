"""Npcap Ethernet link for Wi-Fi Direct or a dedicated LAN adapter."""
from functools import partial
import json
import subprocess
import ctypes as c
from pathlib import Path
import os, uuid, threading

from .channel import read_frame, write_frame
from .linkqueue import LinkQueue


def dedicated(guid):
    """Never select the uplink automatically or change Windows bindings."""
    # The GUID has been canonicalized by UUID. Require an isolated Ethernet NIC.
    script = """
    $ErrorActionPreference = 'Stop'
    $nic = @(Get-NetAdapter -Physical | Where-Object { [guid]$_.InterfaceGuid -eq [guid]'%s' })
    if ($nic.Count -ne 1 -or $nic[0].Status -ne 'Up' -or $nic[0].ifType -ne 6) {
        throw 'Expected one connected physical Ethernet adapter.'
    }
    $bindings = @(Get-NetAdapterBinding -Name $nic[0].Name -ComponentID ms_tcpip,ms_tcpip6)
    if ($bindings.Count -ne 2 -or $bindings.Enabled -contains $true) {
        throw 'Use a dedicated LAN adapter with IPv4 and IPv6 unbound.'
    }
    [PSCustomObject]@{guid=$nic[0].InterfaceGuid; mac=$nic[0].MacAddress} | ConvertTo-Json -Compress
    """ % guid
    return json.loads(subprocess.check_output(['powershell.exe', '-NoProfile', '-Command', script]))


def capture_link(adapter, lan):
    return Capture(adapter, partial(LinkQueue, lan=lan))


class Capture:
    def __init__(self, adapter, queue_factory):
        self.queue_factory = queue_factory
        self.read_lock = threading.Lock()
        self.write_lock = threading.Lock()
        self.open(adapter)

    def open(self, adapter):
        directory=Path(os.environ['SystemRoot'])/'System32'/'Npcap'
        with os.add_dll_directory(str(directory)):
            dll=c.CDLL(str(directory/'wpcap.dll'))
        self.dll=dll
        self.mac=bytes.fromhex(adapter['mac'].replace('-',''))
        device='\\Device\\NPF_{'+str(uuid.UUID(adapter['guid'])).upper()+'}'
        ptr=c.c_void_p
        for name,ret,args in [
            ('open_live',ptr,[c.c_char_p,c.c_int,c.c_int,c.c_int,c.c_char_p]),
            ('next_ex',c.c_int,[ptr,c.POINTER(ptr),c.POINTER(ptr)]),
            ('sendpacket',c.c_int,[ptr,c.c_char_p,c.c_int]),
            ('datalink',c.c_int,[ptr]),('close',None,[ptr]),
            ('geterr',c.c_char_p,[ptr])]:
            fn=getattr(dll,'pcap_'+name)
            fn.restype=ret
            fn.argtypes=args
        err=c.create_string_buffer(512)
        self.handle=dll.pcap_open_live(device.encode(),2048,0,10,err)
        if not self.handle:raise OSError(err.value.decode(errors='replace'))
        if dll.pcap_datalink(self.handle)!=1:
            self.close_adapter()
            raise RuntimeError('Adapter driver does not provide Ethernet frames')
        print('Dedicated Ethernet link opened')
    def receive(self):
        head,data=c.c_void_p(),c.c_void_p()
        while True:
            rc=self.dll.pcap_next_ex(self.handle,c.byref(head),c.byref(data))
            if rc<0:raise OSError(self.dll.pcap_geterr(self.handle))
            if rc==0:return None
            length=c.c_uint32.from_address(head.value+8).value
            if not 14<=length<=1518:continue
            frame=c.string_at(data,length)
            if frame[6:12]==self.mac or frame[:6] not in (self.mac,b'\xff'*6):continue
            # VID 0 carries priority on the untagged LAN. Keep numbered VLANs out.
            if frame[12:14] == b'\x81\x00' and length >= 18 and not (int.from_bytes(frame[14:16], 'big') & 0xfff):
                frame = frame[:12] + frame[16:]
            if frame[12:14] in (b'\x08\x00',b'\x08\x06'):return frame
    def send(self,frame):
        if frame[6:12]!=self.mac:raise ValueError('Unexpected source address')
        if self.dll.pcap_sendpacket(self.handle,frame,len(frame)):
            raise OSError(self.dll.pcap_geterr(self.handle))
    def connect(self, conn, vm, settings, observe, log):
        self.conn=conn
        self.stopped=threading.Event()
        queues = {up:self.queue_factory(settings, 'up' if up else 'down', self.stopped) for up in (True,False)}
        self.queues = queues
        def pump(inbound,drain):
            queue = queues[inbound]
            try:
                while not self.stopped.is_set():
                    if drain:
                        packet = queue.take()
                        if packet is None:return
                    else:
                        if inbound:
                            with self.read_lock:
                                packet = self.receive()
                        else:
                            packet = read_frame(conn)
                        if not packet or queue.submit(packet):continue
                    with sends[inbound]:
                        observe(packet, inbound)
                        if inbound:write_frame(conn,packet)
                        else:
                            with self.write_lock:
                                if packet[6:12] == self.mac:
                                    self.send(packet)
            except (EOFError,OSError,ValueError) as error:
                if not self.stopped.is_set() and vm.poll() is None:
                    log('Radio disconnected '+str(error))
                    vm.terminate()
        sends = {up:threading.Lock() for up in queues}
        self.workers=[threading.Thread(target=pump,args=(up,drain),daemon=True)
                      for up in queues for drain in (False,True)]
        for thread in self.workers:thread.start()

    def close(self):
        if hasattr(self,'workers'):
            self.stopped.set()
            self.conn.close()
            for thread in self.workers:thread.join(.5)
            if any(t.is_alive() for t in self.workers):return
        self.close_adapter()

    def close_adapter(self):
        if self.handle:
            self.dll.pcap_close(self.handle)
            self.handle = None

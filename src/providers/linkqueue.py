from collections import deque
import random
import threading
from time import monotonic

from core.qos import PRIORITIES


class LinkQueue:
    """Pace one direction before upload NAT or after download NAT, where MACs are visible."""
    def __init__(self, settings, direction, stopped, *, lan):
        self.network = int(lan.network_address)
        self.mask = int(lan.netmask)
        self.get_settings = settings
        self.direction = direction
        self.stopped = stopped
        self.ready = threading.Condition()
        self.queues = {}
        self.count = 0
        self.deadlines = {}
        self.settings = None
        self.drops = {}

    def counters(self):
        with self.ready:
            return {key: counts.copy() for key, counts in self.drops.items()}

    def submit(self, packet):
        settings = self.get_settings()
        if not any(settings.values()) and not self.count:
            return False
        upload = self.direction == 'up'
        remote = packet[30:34] if upload else packet[26:30]
        if (packet[12:14] != b'\x08\x00' or len(remote) != 4 or remote[0] >= 224
                or (int.from_bytes(remote, 'big') & self.mask) == self.network):
            return False
        device = (packet[6:12] if upload else packet[:6]).hex(':')
        with self.ready:
            loss = settings['loss_percent'].get(device, 0)
            if loss and random.random()*100 < loss:
                reason = 'loss'
            elif self.count >= 2048 or len(self.queues.get(device, ())) >= 256:
                reason = 'overflow'
            else:
                self.queues.setdefault(device, deque()).append((monotonic(), packet))
                self.count += 1
                self.ready.notify()
                return True
            stats = self.drops.setdefault(device, {'loss': 0, 'overflow': 0})
            stats[reason] += 1
        return True

    def take(self):
        with self.ready:
            while not self.stopped.is_set():
                if not self.count:
                    self.ready.wait(.2)
                    continue
                settings = self.get_settings()
                if settings is not self.settings:
                    self.deadlines.clear()
                    self.settings = settings
                now = monotonic()
                wan = self.deadlines.get('wan', 0)
                # Delay from enqueue time, independently of bandwidth pacing.
                latency = settings['latency_ms']
                due_at = {key:max(self.deadlines.get(key, 0), queue[0][0]+latency.get(key, 0)/2000)
                          for key,queue in self.queues.items()}
                available = [key for key,due in due_at.items() if due <= now]
                if wan > now or not available:
                    due = max(wan, min(due_at.values()))
                    self.ready.wait(min(.1, due-now))
                    continue
                # Reinsert at the tail to alternate devices at the same priority.
                priority = settings['priority']
                device = min(available, key=lambda key: PRIORITIES[priority.get(key, 'normal')])
                queue = self.queues.pop(device)
                _, packet = queue.popleft()
                self.count -= 1
                if queue:
                    self.queues[device] = queue
                for key in ('wan', device):
                    rates = settings['bytes_per_second'].get(key)
                    if rates:
                        # Allow a short burst to absorb Windows timer jitter.
                        start = max(now-.002, self.deadlines.get(key, now))
                        self.deadlines[key] = start + len(packet) / rates[self.direction]
                return packet

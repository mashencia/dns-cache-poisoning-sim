import threading, time
from .message import DnsMessage
from typing import Callable, Dict, List, Set
from .message import DnsMessage

Handler = Callable[[DnsMessage], None]


class BaseFabric:
    def send(self, msg: DnsMessage) -> None: raise NotImplementedError
    def bind(self, port: int, handler: Handler) -> None: raise NotImplementedError
    def reserve_port(self, port: int) -> bool: raise NotImplementedError
    def free_port(self, port: int) -> None: raise NotImplementedError
    def observe(self, callback: Handler) -> None: raise NotImplementedError
    def free_ports(self) -> List[int]: raise NotImplementedError


class FakeFabric(BaseFabric):

    def __init__(self, port_range=range(49152, 65536)):
        self._handlers: Dict[int, Handler] = {}
        self._observers: List[Handler] = []
        self._reserved: Set[int] = set()
        self._port_range = port_range

    def send(self, msg: DnsMessage) -> None:
        for obs in self._observers:      # detector sees everything
            obs(msg)
        h = self._handlers.get(msg.dst_port)
        if h:
            h(msg)                        # deliver immediately (order = call order)

    def bind(self, port: int, handler: Handler) -> None:
        self._handlers[port] = handler

    def reserve_port(self, port: int) -> bool:
        if port in self._reserved:
            return False
        self._reserved.add(port)
        return True

    def free_port(self, port: int) -> None:
        self._reserved.discard(port)

    def observe(self, callback: Handler) -> None:
        self._observers.append(callback)

    def free_ports(self) -> List[int]:
        return [p for p in self._port_range if p not in self._reserved]


class RealFabric(BaseFabric):
    """Same frozen API as FakeFabric, but with timing so the TXID race is real.

    The one subtlety that makes the race faithful: a real spoofed reply is
    byte-for-byte indistinguishable from the resolver's reply (both claim to
    come from 203.0.113.53:53 — that is the whole vulnerability). So we must
    NOT tell them apart by looking at the packet. Instead we tell them apart by
    *where they come from in the simulation*:

      - The genuine resolver reply is produced *while the fabric is delivering
        the client's query to the resolver* (MockResolver._on_query calls
        send() from inside that delivery). That reply has made a round trip, so
        it pays the RTT delay.
      - The off-path attacker's flood is injected from outside any delivery
        (the runner/malware calls send() directly). It has not made a round
        trip, so it is delivered immediately.

    We detect "inside a delivery" with a per-thread recursion flag, so no new
    field is added to the frozen DnsMessage contract.
    """

    def __init__(self, rtt_ms=20, attacker_pps=10000, port_range=range(49152, 65536)):
        self._handlers = {}            # port -> who receives there
        self._observers = []           # detector callbacks
        self._reserved = set()         # reserved ports
        self._port_range = port_range
        self.rtt = rtt_ms / 1000       # ms -> seconds
        self.pps = attacker_pps
        self._tokens = attacker_pps
        self._last = time.monotonic()
        self._lock = threading.Lock()
        self._delivering = threading.local()   # recursion depth, per thread

    def bind(self, port, handler): self._handlers[port] = handler
    def observe(self, cb): self._observers.append(cb)
    def reserve_port(self, port):
        if port in self._reserved: return False
        self._reserved.add(port); return True
    def free_port(self, port): self._reserved.discard(port)
    def free_ports(self): return [p for p in self._port_range if p not in self._reserved]

    def _depth(self):
        return getattr(self._delivering, "n", 0)

    def _deliver(self, msg):
        """Hand the message to whoever is bound on its destination port, marking
        that we are now *inside a delivery* (so a reply sent from the handler is
        recognised as the resolver answering, and gets the RTT delay)."""
        h = self._handlers.get(msg.dst_port)
        if not h:
            return
        self._delivering.n = self._depth() + 1
        try:
            h(msg)
        finally:
            self._delivering.n = self._depth() - 1

    def _deliver_after(self, delay, msg):
        # delay <= 0 is delivered synchronously (no thread) so a full flood does
        # not spawn tens of thousands of timers.
        if delay <= 0:
            self._deliver(msg)
        else:
            threading.Timer(delay, self._deliver, args=(msg,)).start()

    def _take_token(self):
        """Token bucket: caps the attacker's spoofed-reply bandwidth."""
        with self._lock:
            now = time.monotonic()
            self._tokens = min(self.pps, self._tokens + (now - self._last) * self.pps)
            self._last = now
            if self._tokens >= 1:
                self._tokens -= 1
                return True
            return False   # bandwidth exceeded -> packet dropped

    def send(self, msg):
        for obs in self._observers:
            obs(msg)

        # The genuine resolver reply: produced while delivering the query to the
        # resolver (depth > 0). It made a round trip, so it arrives after RTT.
        if msg.is_response and self._depth() > 0:
            self._deliver_after(self.rtt, msg)
            return

        # The off-path attacker's spoofed flood: injected from outside a
        # delivery. No round trip -> immediate, but rate-limited by bandwidth.
        if msg.is_response:
            if self._take_token():
                self._deliver_after(0, msg)
            return

        # A query from the client to the resolver: delivered immediately.
        self._deliver_after(0, msg)

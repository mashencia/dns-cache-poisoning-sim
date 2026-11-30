"""M4 OWNS THIS. The Detector sniffs the Fabric via observe().

Contract:
  - subscribe(fabric): fabric.observe(self._on_traffic)
  - two attack signatures:
      1. many responses with the WRONG txid for a pending query (the flood)
      2. the port-reservation signature (almost all ports reserved)
  - attack_detected() -> bool, so the Mitigator can react.
"""
import threading
import time
from ..fabric.fabric import BaseFabric


class Detector:
    def __init__(self, wrong_txid_threshold: int = 10,
                 window_s: float = 5.0,
                 port_reserved_ratio: float = 0.9,
                 total_ports: int = None):
                 # 90% of all ports reserved -> suspicious.
                 # total_ports=None means "measure it": subscribe() snapshots the fabric's
                 # free-port count, so the size always matches the Fabric's port range.

        self.wrong_txid_threshold = wrong_txid_threshold  # wrong-TXID replies 
        self.window_s = window_s  #only wrong replies from the last N seconds count

        self.port_reserved_ratio = port_reserved_ratio  # amount of ports reserved that will be considered as suspisious
        self.total_ports = total_ports  # the size of the part must match the Fabric's!!!

        self._fabric = None            
        self._lock = threading.Lock()  
        self._pending = {}             
        self._wrong_times = []         
        self._wrong_count = 0         
        self._tripped = False          
        self.reason = None           

    def subscribe(self, fabric: BaseFabric) -> None:
      # "hooking" the detector into the network
      # stores the fabric reference, and registers _on_traffic as an observer (the fabric will push every packet to the detector)
        self._fabric = fabric              # keep it so we can check the port table later
        if self.total_ports is None:

            self.total_ports = len(fabric.free_ports())
        fabric.observe(self._on_traffic)   # fabric will call _on_traffic for every message

    def _on_traffic(self, msg) -> None:
        # called by the Fabric for EVERY message, decides if it looks like an attack
        with self._lock:  # one message at a time so our counters don't get corrupted

          # seperates each packet as a query or as a response

            # a QUERY from a client 
            if not msg.is_response:
                self._pending[(msg.src_ip, msg.src_port)] = (msg.txid, msg.qname)  # remembers what this client is waiting for 
                self._check_port_reservation() # check for port reservation 
                return  # nothing more to analyze for a query

            # a RESPONSE
            # a response is sent TO the client, client's address is in dst
            key = (msg.dst_ip, msg.dst_port)
            pending = self._pending.get(key)
            if pending is None:
                return  
            txid, qname = pending  # what the client is actually expecting

            # Case A: TXID and domain match, a valid reply (real or lucky guess)
            if msg.txid == txid and msg.qname == qname:
                del self._pending[key]  # query finished, stop tracking it
                return

            # Case B: addressed to a waiting client but WRONG TXID
            now = time.monotonic()
            self._wrong_times.append(now)
            self._wrong_times = [t for t in self._wrong_times # keep timestamps from the last 5 seconds, delete anything older
                                 if now - t <= self.window_s]
            self._wrong_count = len(self._wrong_times)

            # enough wrong replies in a short time, declare an attack
            if self._wrong_count >= self.wrong_txid_threshold:
                self._trip(f"wrong-TXID flood: {self._wrong_count} bad "
                           f"replies in {self.window_s}s for {qname}")

    def _check_port_reservation(self) -> None:
        # asking the fabric how many ports are reserved, if it is 90% or more, trip the alarm
        # has the malware reserved almost all of the ports
        if self._tripped or self._fabric is None:
            return

        if not self.total_ports:
            return

        # free_ports() is part of the frozen Fabric API, so use it to count reservations
        n = self.total_ports - len(self._fabric.free_ports())
        # trip when reserved ports reach 90% of the whole port space
        if n >= self.port_reserved_ratio * self.total_ports:
            self._trip(f"port-reservation signature: {n}/{self.total_ports} "
                       f"ports reserved")

    def _trip(self, reason: str) -> None:
        if not self._tripped:
            self._tripped = True
            self.reason = reason
            print(f"[DETECTOR] ATTACK DETECTED - {reason}")

    def attack_detected(self) -> bool:
        return self._tripped

    def reset(self) -> None:
        with self._lock:
            self._pending.clear()
            self._wrong_times.clear()
            self._wrong_count = 0
            self._tripped = False
            self.reason = None

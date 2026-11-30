"""WORKED EXAMPLE (M1). This is the pattern every other module copies:
  1. take a Fabric in __init__
  2. bind to your port
  3. react to DnsMessage objects, send DnsMessage objects back
  4. never import another teammate's module

The Mock Resolver answers .example queries with the "legit" IP after
(in RealFabric) an RTT delay.
"""
from ..fabric.message import DnsMessage
from ..fabric.fabric import BaseFabric

RESOLVER_IP = "203.0.113.53"
RESOLVER_PORT = 53
LEGIT_IP = "203.0.113.10"      # the real answer for www.bank.example
DEFAULT_TTL = 30


class MockResolver:
    def __init__(self, fabric: BaseFabric, zone=None):
        self.fabric = fabric
        self.zone = zone or {"www.bank.example": LEGIT_IP}
        fabric.bind(RESOLVER_PORT, self._on_query)

    def _on_query(self, msg: DnsMessage) -> None:
        if msg.is_response:
            return                      # resolver only answers queries
        answer = self.zone.get(msg.qname)
        if answer is None:
            return
        self.fabric.send(msg.reply(answer_ip=answer, ttl=DEFAULT_TTL))

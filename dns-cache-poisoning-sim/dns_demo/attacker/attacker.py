"""M3 OWNS THIS. The off-path attacker (spoofs the resolver's IP in-sim).

Contract:
  - flood(qname, client_port, count): send `count` spoofed responses, each a
    DnsMessage with src_ip = resolver, dst_port = client_port, answer_ip =
    attacker IP, and a DIFFERENT txid each time (brute-forcing the 16-bit TXID).
There is no real spoofing — src_ip is just a field we set on a simulated
DnsMessage (see fabric/message.py and the README's "Legal & safety scope").
Every actor here only ever talks to the in-memory Fabric; nothing goes over
a real socket or a real network interface.

--fast dev mode (project plan, section 10 "Risks & mitigations"):
  The real attack brute-forces a 16-bit TXID (65,536 possibilities), which is
  realistic but slow to demo live. FAST_TXID_SPACE shrinks the search space
  for on-stage runs / local dev so the race resolves in a handful of guesses
  instead of tens of thousands — pass it as `txid_space` when constructing
  OffPathAttacker. It changes nothing about the *logic* of the attack, only
  how big the guessing space is, so it's safe to use for a snappy live demo.
"""
from ..fabric.message import DnsMessage
from ..fabric.fabric import BaseFabric

ATTACKER_IP = "198.51.100.66"      # where we want the victim redirected (RFC 5737 doc range)
RESOLVER_IP = "203.0.113.53"       # must match resolver/resolver.py's RESOLVER_IP
CLIENT_IP = "203.0.113.77"         # must match client/stub.py's CLIENT_IP
POISON_TTL = 86400                 # large TTL so the poisoned entry doesn't expire mid-demo

# Real TXIDs are a 16-bit field -> 65,536 possible values. That's the
# faithful, "paper-accurate" default. For a live demo or quick local test,
# construct OffPathAttacker(fabric, txid_space=FAST_TXID_SPACE) instead so
# the on-stage flood only needs to try a couple hundred guesses.
FULL_TXID_SPACE = 65536
FAST_TXID_SPACE = 256


class OffPathAttacker:
    def __init__(self, fabric: BaseFabric, txid_space: int = FULL_TXID_SPACE):
        if not 1 <= txid_space <= FULL_TXID_SPACE:
            raise ValueError("txid_space must be between 1 and 65536")
        self.fabric = fabric
        self.txid_space = txid_space  # use FAST_TXID_SPACE (or smaller) for a quick demo

    def flood(self, qname: str, client_port: int, count: int) -> None:
        """Send `count` spoofed replies, one per TXID guess, to client_port.

        Each reply claims to be from the real resolver (src_ip = RESOLVER_IP)
        answering with our own IP (answer_ip = ATTACKER_IP). The client stub
        (M2's module) is the one that decides whether any of these land
        before the real resolver's reply — this method's only job is to
        generate the flood, not to race it.
        """
        if not 0 <= count <= self.txid_space:
            raise ValueError("count cannot exceed the unique TXID space")
        for txid in range(count):
            reply = DnsMessage(
                src_ip=RESOLVER_IP, dst_ip=CLIENT_IP,
                src_port=53, dst_port=client_port,
                txid=txid, qname=qname, is_response=True,
                answer_ip=ATTACKER_IP, ttl=POISON_TTL,
            )
            self.fabric.send(reply)   # Fabric fans this out to the Detector too (observe())



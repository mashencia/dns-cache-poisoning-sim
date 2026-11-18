"""M3 tests: no real DNS or sockets are used."""
import pytest
from dns_demo.fabric.fabric import FakeFabric
from dns_demo.attacker.attacker import OffPathAttacker, ATTACKER_IP, RESOLVER_IP, POISON_TTL
from dns_demo.attacker.malware import MalwareAgent

QNAME = "www.bank.example"


def test_flood_sends_unique_simulated_replies():
    fabric = FakeFabric(port_range=range(49152, 49156))
    replies = []
    fabric.bind(49152, replies.append)
    OffPathAttacker(fabric, txid_space=16).flood(QNAME, 49152, 8)
    assert len(replies) == 8
    assert len({msg.txid for msg in replies}) == 8
    assert all(msg.is_response and msg.src_ip == RESOLVER_IP
               and msg.dst_port == 49152 and msg.answer_ip == ATTACKER_IP
               and msg.ttl == POISON_TTL for msg in replies)


def test_flood_rejects_duplicate_range():
    with pytest.raises(ValueError):
        OffPathAttacker(FakeFabric(), txid_space=16).flood(QNAME, 49152, 17)


def test_reserve_leaves_one_port_and_cleans_up():
    fabric = FakeFabric(port_range=range(49152, 49156))
    malware = MalwareAgent(fabric)
    malware.reserve_ports(49153)
    assert fabric.free_ports() == [49153]
    malware.release_ports()
    assert fabric.free_ports() == list(range(49152, 49156))


def test_trigger_and_signal():
    fabric = FakeFabric(port_range=range(49152, 49156))
    malware = MalwareAgent(fabric)
    class Client:
        def resolve(self, name):
            return "203.0.113.10" if name == QNAME else ""
    assert malware.trigger(Client(), QNAME) == "203.0.113.10"
    received = []
    fabric.bind(49153, received.append)
    malware.signal(OffPathAttacker(fabric, txid_space=16), QNAME, 49153)
    assert len(received) == 16
    assert {m.txid for m in received} == set(range(16))


def test_matching_txid_can_poison_simulated_cache():
    """Model only the response acceptance rule; M2 owns the real client."""
    fabric = FakeFabric(port_range=range(49152, 49156))
    cache = {}
    expected_txid = 7
    def receive(msg):
        if msg.txid == expected_txid:
            cache[msg.qname] = msg.answer_ip
    fabric.bind(49153, receive)
    OffPathAttacker(fabric, txid_space=16).flood(QNAME, 49153, 16)
    assert cache[QNAME] == ATTACKER_IP

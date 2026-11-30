"""PASSES TODAY. Proves the shared core (DnsMessage + FakeFabric) works, so
every teammate has a trusted base to build on. Run: pytest -q
"""
from dns_demo.fabric.message import DnsMessage
from dns_demo.fabric.fabric import FakeFabric


def q(dst_port=53, txid=1):
    return DnsMessage("203.0.113.77", "203.0.113.53", 49152, dst_port, txid,
                      "www.bank.example")


def test_bind_and_send_delivers():
    fab = FakeFabric()
    got = []
    fab.bind(53, got.append)
    fab.send(q())
    assert len(got) == 1 and got[0].qname == "www.bank.example"


def test_observer_sees_all_traffic():
    fab = FakeFabric()
    seen = []
    fab.observe(seen.append)
    fab.send(q(txid=1)); fab.send(q(txid=2))
    assert len(seen) == 2


def test_port_reservation_leaves_one_free():
    fab = FakeFabric(port_range=range(49152, 49155))  # tiny range for the test
    for p in (49152, 49154):
        assert fab.reserve_port(p)
    assert fab.free_ports() == [49153]


def test_reply_swaps_src_and_dst():
    r = q().reply(answer_ip="203.0.113.10", ttl=30)
    assert r.is_response and r.dst_port == 49152 and r.answer_ip == "203.0.113.10"

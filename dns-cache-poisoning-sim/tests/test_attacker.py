"""M3's tests for the off-path attacker. Pattern copied from
test_resolver.py: build a FakeFabric, bind a fake "client" port to a list so
we can inspect what the attacker actually sent, and assert on that. No real
network is touched anywhere in this file -- FakeFabric is pure in-memory.
"""
from dns_demo.fabric.fabric import FakeFabric
from dns_demo.attacker.attacker import (
    OffPathAttacker, ATTACKER_IP, RESOLVER_IP, FAST_TXID_SPACE,
)


def test_flood_sends_one_reply_per_txid():
    fab = FakeFabric()
    received = []
    fab.bind(49152, received.append)          # pretend to be the client

    attacker = OffPathAttacker(fab)
    attacker.flood("www.bank.example", client_port=49152, count=10)

    assert len(received) == 10
    # every guess is a distinct txid in 0..9, all spoofing the resolver
    assert sorted(r.txid for r in received) == list(range(10))
    assert all(r.src_ip == RESOLVER_IP for r in received)
    assert all(r.answer_ip == ATTACKER_IP for r in received)
    assert all(r.is_response for r in received)


def test_flood_only_targets_the_given_port():
    fab = FakeFabric()
    client_port_msgs, other_port_msgs = [], []
    fab.bind(49152, client_port_msgs.append)
    fab.bind(49999, other_port_msgs.append)

    OffPathAttacker(fab).flood("www.bank.example", client_port=49152, count=5)

    assert len(client_port_msgs) == 5
    assert len(other_port_msgs) == 0


def test_txid_space_bounds_are_enforced():
    fab = FakeFabric()
    attacker = OffPathAttacker(fab, txid_space=16)
    # can't ask for more guesses than the configured space allows
    try:
        attacker.flood("www.bank.example", client_port=49152, count=17)
        assert False, "expected a ValueError"
    except ValueError:
        pass


def test_fast_mode_shrinks_the_search_space():
    """--fast dev mode (project plan, risks section): a live demo shouldn't
    need to try tens of thousands of TXID guesses on stage."""
    fab = FakeFabric()
    received = []
    fab.bind(49152, received.append)

    attacker = OffPathAttacker(fab, txid_space=FAST_TXID_SPACE)
    attacker.flood("www.bank.example", client_port=49152, count=FAST_TXID_SPACE)

    assert len(received) == FAST_TXID_SPACE
    assert attacker.txid_space == 256

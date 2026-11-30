"""PASSES TODAY. The worked example: resolver answers a query with the legit
IP. Copy this test's shape for your own module.
"""
from dns_demo.fabric.message import DnsMessage
from dns_demo.fabric.fabric import FakeFabric
from dns_demo.resolver.resolver import MockResolver, LEGIT_IP


def test_resolver_answers_known_name():
    fab = FakeFabric()
    MockResolver(fab)
    replies = []
    fab.bind(49152, replies.append)          # pretend to be the client
    fab.send(DnsMessage("203.0.113.77", "203.0.113.53", 49152, 53, 42,
                        "www.bank.example"))
    assert len(replies) == 1
    assert replies[0].answer_ip == LEGIT_IP and replies[0].txid == 42

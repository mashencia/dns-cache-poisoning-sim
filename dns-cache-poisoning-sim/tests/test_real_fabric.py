"""Tests for RealFabric's timing model.

RealFabric must reproduce the attack's key asymmetry: the genuine resolver
reply pays a round-trip (RTT) delay, while the off-path attacker's spoofed
flood -- injected from outside any delivery -- arrives immediately, even though
it also claims to come from the resolver's port 53. The fabric tells them apart
by *where the reply is produced* (inside a query delivery = the resolver), not
by inspecting the packet (which would be impossible -- that's the whole point
of a spoofing attack).

NOTE (integration change, M5): the original RealFabric delayed ANY reply whose
src_port was 53. Because the attacker spoofs src_port 53 too, that delayed the
flood just like the real reply and the race could never be won. These tests
encode the corrected model.
"""
import time
from dns_demo.fabric.message import DnsMessage
from dns_demo.fabric.fabric import RealFabric

RESOLVER_PORT = 53
CLIENT_PORT = 49152


def _query(txid=1):
    return DnsMessage("203.0.113.77", "203.0.113.53", CLIENT_PORT, RESOLVER_PORT,
                      txid, "a.example")


def _spoofed_reply(txid=7):
    # Looks exactly like a resolver reply (src port 53) -- the off-path forgery.
    return DnsMessage("203.0.113.53", "203.0.113.77", RESOLVER_PORT, CLIENT_PORT,
                      txid, "a.example", is_response=True,
                      answer_ip="198.51.100.66", ttl=86400)


def test_resolver_reply_is_delayed_by_rtt():
    """A reply produced by the bound resolver reacting to a delivered query has
    made a round trip, so it arrives only after RTT."""
    fab = RealFabric(rtt_ms=40)
    got = []

    def resolver(msg):
        if not msg.is_response:
            fab.send(msg.reply(answer_ip="203.0.113.10", ttl=30))

    fab.bind(RESOLVER_PORT, resolver)
    fab.bind(CLIENT_PORT, got.append)

    fab.send(_query())        # query delivered now; the resolver's reply is deferred
    assert got == []          # not here yet -- still "in flight"
    time.sleep(0.1)
    assert len(got) == 1 and got[0].answer_ip == "203.0.113.10"


def test_offpath_flood_is_immediate():
    """A spoofed reply injected from outside any delivery (the off-path
    attacker) has made no round trip, so it is delivered immediately."""
    fab = RealFabric(rtt_ms=40)
    got = []
    fab.bind(CLIENT_PORT, got.append)

    fab.send(_spoofed_reply())
    assert len(got) == 1      # already delivered, no wait


def test_attacker_flood_is_rate_limited():
    """The token bucket caps how many spoofed replies get through."""
    fab = RealFabric(attacker_pps=100)
    got = []
    fab.bind(CLIENT_PORT, got.append)

    for _ in range(500):
        fab.send(_spoofed_reply())

    # ~100 tokens to start and almost no time elapsed -> far fewer than 500 pass
    assert len(got) <= 120


def test_query_is_delivered_immediately():
    """The client's query to the resolver is not a reply, so it is delivered at
    once (no RTT, no rate limit)."""
    fab = RealFabric(rtt_ms=40)
    got = []
    fab.bind(RESOLVER_PORT, got.append)

    fab.send(_query())
    assert len(got) == 1

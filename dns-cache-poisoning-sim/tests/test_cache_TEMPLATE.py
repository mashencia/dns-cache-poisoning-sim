"""TEMPLATE for M2. Remove the skip once DnsCache is implemented — these are
your module's contract. Same pattern for M3 (attack) and M4 (defense):
copy test_resolver.py's shape, test ONLY your module against FakeFabric.
"""
import pytest

from dns_demo.client.cache import DnsCache


def test_put_then_get():
    clock = [0.0]
    c = DnsCache(time_fn=lambda: clock[0])
    c.put("www.bank.example", "203.0.113.10", ttl=30)
    assert c.get("www.bank.example") == "203.0.113.10"


def test_expires_after_ttl():
    clock = [0.0]
    c = DnsCache(time_fn=lambda: clock[0])
    c.put("www.bank.example", "203.0.113.10", ttl=30)
    clock[0] = 31
    assert c.get("www.bank.example") is None


def test_flush_empties():
    c = DnsCache()
    c.put("a.example", "203.0.113.1", ttl=30)
    c.flush()
    assert c.get("a.example") is None

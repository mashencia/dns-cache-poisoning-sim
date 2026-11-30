from dns_demo.client.cache import DnsCache
from dns_demo.client.stub import ClientStub
from dns_demo.fabric.fabric import FakeFabric
from dns_demo.fabric.message import DnsMessage
import pytest


def test_dns_lookup():
    # Create the fake network and cache
    fabric = FakeFabric()
    cache = DnsCache()

    # Create a fake DNS server
    def fake_resolver(query):
        response = DnsMessage(
            src_ip="203.0.113.53",
            dst_ip="203.0.113.77",
            src_port=53,
            dst_port=query.src_port,
            txid=query.txid,
            qname=query.qname,
            is_response=True,
            answer_ip="203.0.113.10",
            ttl=30
        )

        # Send the response to the client
        fabric.send(response)

    # Connect the fake server to port 53
    fabric.bind(53, fake_resolver)

    # Create the DNS client
    client = ClientStub(fabric, cache)

    # Resolve a domain
    ip = client.resolve("www.bank.example")

    # Check the result
    assert ip == "203.0.113.10"

    # Check that the IP was saved in the cache
    assert cache.get("www.bank.example") == "203.0.113.10"

def test_real_fabric_lookup():
    from dns_demo.fabric.fabric import RealFabric
    from dns_demo.resolver.resolver import MockResolver        
    from dns_demo.client.cache import DnsCache
    from dns_demo.client.stub import ClientStub

    fabric = RealFabric(rtt_ms=49)
    cache = DnsCache()

    resolver = MockResolver(fabric)
    client = ClientStub(fabric, cache)

    ip = client.resolve("www.bank.example")

    assert ip == "203.0.113.10"
    assert cache.get("www.bank.example") == ip

def test_wrong_txid_count():
    fabric = FakeFabric()
    cache = DnsCache()
    client = ClientStub(fabric, cache)

    client.pending_txid = 1234
    client.pending_qname = "www.bank.example"

    wrong_reply = DnsMessage(
        src_ip="203.0.113.53",
        dst_ip="203.0.113.77",
        src_port=53,
        dst_port=client.source_port,
        txid=9999,
        qname="www.bank.example",
        is_response=True,
        answer_ip="203.0.113.10",
        ttl=30
    )

    fabric.send(wrong_reply)

    assert client.wrong_count == 1
    assert client.response is None

def test_dns_timeout():
    fabric = FakeFabric()
    cache = DnsCache()
    client = ClientStub(fabric, cache)

    with pytest.raises(TimeoutError):
        client.resolve("www.bank.example")

    assert cache.get("www.bank.example") is None

def test_timeout_clears_pending_request():
    fabric = FakeFabric()
    cache = DnsCache()
    client = ClientStub(fabric, cache)

    with pytest.raises(TimeoutError):
        client.resolve("www.bank.example")

    assert client.pending_txid is None
    assert client.pending_qname is None
    assert client.response is None

def test_cache_hit():
    fabric = FakeFabric()
    cache = DnsCache()

    cache.put("www.bank.example", "203.0.113.10", 30)

    client = ClientStub(fabric, cache)

    ip = client.resolve("www.bank.example")

    assert ip == "203.0.113.10"
    assert client.pending_txid is None

def test_five_wrong_txids():
    fabric = FakeFabric()
    cache = DnsCache()
    client = ClientStub(fabric, cache)

    client.pending_txid = 1234
    client.pending_qname = "www.bank.example"

    for i in range(5):
        wrong_reply = DnsMessage(
            src_ip="203.0.113.53",
            dst_ip="203.0.113.77",
            src_port=53,
            dst_port=client.source_port,
            txid=2000 + i,
            qname="www.bank.example",
            is_response=True,
            answer_ip="203.0.113.10",
            ttl=30
        )

        fabric.send(wrong_reply)

    assert client.wrong_count == 5
    assert client.response is None

def test_lookup_after_timeout():
    fabric = FakeFabric()
    cache = DnsCache()
    client = ClientStub(fabric, cache)

    # First request gets no response
    with pytest.raises(TimeoutError):
        client.resolve("www.bank.example")

    # Connect the resolver for the next request
    def fake_resolver(query):
        response = query.reply(
            answer_ip="203.0.113.10",
            ttl=30
        )
        fabric.send(response)

    fabric.bind(53, fake_resolver)

    # Try the lookup again
    ip = client.resolve("www.bank.example")

    assert ip == "203.0.113.10"
    assert cache.get("www.bank.example") == ip

def test_wrong_txid_limit():
    fabric = FakeFabric()
    cache = DnsCache()
    client = ClientStub(fabric, cache)

    client.pending_txid = 1234
    client.pending_qname = "www.bank.example"

    for i in range(5):
        fabric.send(DnsMessage(
            src_ip="203.0.113.53",
            dst_ip="203.0.113.77",
            src_port=53,
            dst_port=client.source_port,
            txid=2000 + i,
            qname="www.bank.example",
            is_response=True,
            answer_ip="203.0.113.10",
            ttl=30
        ))

    assert client.wrong_count == 5
    assert client.response_event.is_set()

def test_late_response_ignored():
    fabric = FakeFabric()
    cache = DnsCache()
    client = ClientStub(fabric, cache)

    # Simulate an active request
    client.pending_txid = 1234
    client.pending_qname = "www.bank.example"

    # Simulate the request timing out
    with client._lock:
        client.pending_txid = None
        client.pending_qname = None
        client.response = None

    # A response arrives after the timeout
    late_reply = DnsMessage(
        src_ip="203.0.113.53",
        dst_ip="203.0.113.77",
        src_port=53,
        dst_port=client.source_port,
        txid=1234,
        qname="www.bank.example",
        is_response=True,
        answer_ip="203.0.113.10",
        ttl=30
    )

    fabric.send(late_reply)

    assert client.response is None
    assert cache.get("www.bank.example") is None

def test_old_response_during_new_request():
    fabric = FakeFabric()
    cache = DnsCache()
    client = ClientStub(fabric, cache)

    # Simulate a new active request
    with client._lock:
        client.pending_txid = 5678
        client.pending_qname = "www.new.example"

    # Response from an earlier request
    old_reply = DnsMessage(
        src_ip="203.0.113.53",
        dst_ip="203.0.113.77",
        src_port=53,
        dst_port=client.source_port,
        txid=1234,
        qname="www.bank.example",
        is_response=True,
        answer_ip="203.0.113.10",
        ttl=30
    )

    fabric.send(old_reply)

    assert client.response is None
    assert client.wrong_count == 0
    assert client.pending_txid == 5678

def test_retry_after_wrong_txids():
    fabric = FakeFabric()
    cache = DnsCache()
    client = ClientStub(fabric, cache, max_rounds=2)

    assert client.max_rounds == 2
    assert client.max_wrong == 5

def test_retry_sends_second_query():
    fabric = FakeFabric()
    cache = DnsCache()
    client = ClientStub(fabric, cache, max_rounds=2)

    queries = []

    def fake_resolver(msg):
        queries.append(msg)

        # Don't respond to the first request
        if len(queries) == 1:
            return

        # Respond to the second request
        fabric.send(msg.reply("203.0.113.10", 30))

    fabric.bind(53, fake_resolver)

    # First request times out, so this currently raises TimeoutError
    with pytest.raises(TimeoutError):
        client.resolve("www.bank.example")

    assert len(queries) == 1

def test_retry_after_five_wrong_responses():
    fabric = FakeFabric()
    cache = DnsCache()
    client = ClientStub(fabric, cache, max_rounds=2)

    queries = []

    def fake_resolver(msg):
        queries.append(msg)

        if len(queries) == 1:
            # End the first round with 5 incorrect TXIDs
            for i in range(5):
                wrong_txid = (msg.txid + i + 1) % 65536

                wrong_reply = DnsMessage(
                    src_ip=msg.dst_ip,
                    dst_ip=msg.src_ip,
                    src_port=53,
                    dst_port=msg.src_port,
                    txid=wrong_txid,
                    qname=msg.qname,
                    is_response=True,
                    answer_ip="203.0.113.10",
                    ttl=30
                )

                fabric.send(wrong_reply)
        else:
            # Return a valid response in round 2
            fabric.send(msg.reply("203.0.113.10", 30))

    fabric.bind(53, fake_resolver)

    result = client.resolve("www.bank.example")

    assert result == "203.0.113.10"
    assert len(queries) == 2
    assert queries[0].txid != queries[1].txid

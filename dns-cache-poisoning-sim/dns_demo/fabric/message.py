"""THE FROZEN CONTRACT. Agree on this Day 1, hour 1. Do not change a field
name without telling the whole group — every module depends on this shape.

A DnsMessage is the ONLY thing modules pass to each other. Nobody imports
another teammate's module; they just build and read DnsMessage objects and
hand them to the Fabric.
"""
from dataclasses import dataclass
from typing import Optional


@dataclass
class DnsMessage:
    src_ip: str            # documentation IPs only (RFC 5737), e.g. "203.0.113.5"
    dst_ip: str
    src_port: int
    dst_port: int          # 53 for a query going to the resolver
    txid: int              # 0..65535
    qname: str             # e.g. "www.bank.example"
    is_response: bool = False
    answer_ip: Optional[str] = None   # set on responses
    ttl: Optional[int] = None         # set on responses (seconds)

    def reply(self, answer_ip: str, ttl: int) -> "DnsMessage":
        """Helper: build the matching response to this query (swaps src/dst)."""
        return DnsMessage(
            src_ip=self.dst_ip, dst_ip=self.src_ip,
            src_port=self.dst_port, dst_port=self.src_port,
            txid=self.txid, qname=self.qname,
            is_response=True, answer_ip=answer_ip, ttl=ttl,
        )

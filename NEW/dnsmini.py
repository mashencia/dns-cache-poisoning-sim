"""
dnsmini.py  --  Tiny dependency-free DNS message parser/builder.

Only enough of RFC 1035 to run the classroom DNS-cache-poisoning lab:
parse a single-question query, and build an A-record (or empty) response.
No external packages -- pure standard library.
"""

TYPE_A = 1
TYPE_AAAA = 28


def parse_query(data: bytes):
    """Return (txid, qname, qtype, qclass, raw_question_bytes)."""
    txid = int.from_bytes(data[0:2], "big")
    # bytes 2-3 flags, 4-5 QDCOUNT, 6-7 ANCOUNT, 8-9 NSCOUNT, 10-11 ARCOUNT
    i = 12
    labels = []
    while True:
        length = data[i]
        if length == 0:
            i += 1
            break
        labels.append(data[i + 1 : i + 1 + length].decode("ascii", "replace"))
        i += length + 1
    qname = ".".join(labels)
    qtype = int.from_bytes(data[i : i + 2], "big")
    qclass = int.from_bytes(data[i + 2 : i + 4], "big")
    raw_question = data[12 : i + 4]  # echo verbatim into the answer
    return txid, qname, qtype, qclass, raw_question


def build_response(txid: int, raw_question: bytes, qtype: int,
                   ip: str | None = None, ttl: int = 3600) -> bytes:
    """
    Build a standard DNS response.
    If ip is given and qtype == A, include one A answer; otherwise NODATA.
    """
    give_answer = ip is not None and qtype == TYPE_A
    ancount = 1 if give_answer else 0
    flags = 0x8180  # QR=1 (response), RD=1, RA=1, RCODE=0 (NOERROR)

    header = b"".join([
        txid.to_bytes(2, "big"),
        flags.to_bytes(2, "big"),
        (1).to_bytes(2, "big"),         # QDCOUNT
        ancount.to_bytes(2, "big"),     # ANCOUNT
        (0).to_bytes(2, "big"),         # NSCOUNT
        (0).to_bytes(2, "big"),         # ARCOUNT
    ])

    body = raw_question
    if give_answer:
        octets = bytes(int(o) for o in ip.split("."))
        body += b"".join([
            b"\xc0\x0c",                 # name: pointer to the question name
            TYPE_A.to_bytes(2, "big"),   # TYPE  = A
            (1).to_bytes(2, "big"),      # CLASS = IN
            ttl.to_bytes(4, "big"),      # TTL
            (4).to_bytes(2, "big"),      # RDLENGTH
            octets,                      # RDATA = the IPv4 address
        ])
    return header + body


def qtype_name(qtype: int) -> str:
    return {TYPE_A: "A", TYPE_AAAA: "AAAA"}.get(qtype, str(qtype))

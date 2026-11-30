"""Instrumented run of the simulation for the frontend.

This mirrors dns_demo/harness/runner.py step for step, but records an event for
everything that happens. It does NOT modify anyone's module: it only uses the
public pieces (fabric.observe(), the detector/client attributes, a cache
subclass) to watch what the code is doing.

run_traced(cfg, seed) -> {"config": {...}, "events": [...], "summary": {...}}
"""
import random
import threading
import time

from dns_demo.harness.config import Config
from dns_demo.harness.runner import _GuardedCache
from dns_demo.fabric.fabric import RealFabric
from dns_demo.resolver.resolver import MockResolver, LEGIT_IP, RESOLVER_IP
from dns_demo.client.cache import DnsCache
from dns_demo.client.stub import ClientStub, CLIENT_IP
from dns_demo.attacker.malware import MalwareAgent
from dns_demo.attacker.attacker import OffPathAttacker, ATTACKER_IP
from dns_demo.defense.detector import Detector
from dns_demo.defense.mitigator import Mitigator


class Recorder:
    def __init__(self):
        self.events = []
        self._lock = threading.Lock()
        self._t0 = time.monotonic()
        self.attempt = 0

    def emit(self, type_, **data):
        with self._lock:
            self.events.append({
                "seq": len(self.events),
                "t_ms": round((time.monotonic() - self._t0) * 1000, 3),
                "type": type_,
                "attempt": self.attempt,
                **data,
            })


class _TracedCache(_GuardedCache):
    """Same behaviour as the runner's cache wrapper, plus events."""

    def __init__(self, cache, mitigator, rec, client_ref):
        super().__init__(cache, mitigator)
        self._rec = rec
        self._raw = cache

    def put(self, qname, ip, ttl):
        before = self.withheld
        super().put(qname, ip, ttl)
        if self.withheld > before:
            self._rec.emit("cache_write_withheld", qname=qname, ip=ip, ttl=ttl,
                           actor="mitigator")
        else:
            self._rec.emit("cache_write", qname=qname, ip=ip, ttl=ttl,
                           poisoned=(ip == ATTACKER_IP))

    def flush(self):
        super().flush()
        self._rec.emit("cache_flush")


# The client and the attacker run on different threads, so the raw arrival order
# inside one lookup is a race (e.g. the flood can be logged before the query).
# For display we order each lookup's events by the order the protocol implies.
_RANK = {"cache_flush": 0, "lookup_start": 1, "query": 2, "resolver_reply": 3,
         "detector_tripped": 4, "client_pending": 5, "flood_start": 6,
         "spoofed_reply": 7, "cache_write": 8, "cache_write_withheld": 8,
         "lookup_end": 9, "verdict": 10}


def _logical_order(events):
    head = [e for e in events if e["type"] in ("start", "ports_reserved")]
    rest = [e for e in events if e["type"] not in ("start", "ports_reserved")]
    rest.sort(key=lambda e: (e["attempt"], _RANK.get(e["type"], 5), e["seq"]))
    out = head + rest
    for i, e in enumerate(out):
        e["seq"] = i
    return out


def run_traced(cfg: Config, seed=None) -> dict:
    if seed is not None:
        random.seed(seed)
    rec = Recorder()
    flood_flag = threading.local()   # True on the thread that is flooding

    fabric = RealFabric(rtt_ms=cfg.rtt_ms, attacker_pps=cfg.attacker_pps)
    MockResolver(fabric)

    detector = mitigator = None
    if cfg.defense_on:
        detector = Detector()
        detector.subscribe(fabric)
        mitigator = Mitigator(detector)

    cache = _TracedCache(DnsCache(), mitigator, rec, None)
    client = ClientStub(fabric, cache, source_port=cfg.source_port,
                        txid_space=cfg.txid_space, max_rounds=1)
    malware = MalwareAgent(fabric)
    attacker = OffPathAttacker(fabric, txid_space=cfg.txid_space)

    state = {"attempt": 0, "detector_tripped": False}

    def detector_snapshot():
        if detector is None:
            return None
        return {"tripped": detector.attack_detected(), "reason": detector.reason,
                "wrong_count": detector._wrong_count,
                "threshold": detector.wrong_txid_threshold}

    def check_detector():
        if detector and detector.attack_detected() and not state["detector_tripped"]:
            state["detector_tripped"] = True
            rec.emit("detector_tripped", reason=detector.reason, actor="detector")

    # Registered AFTER the detector so the detector has already looked at the
    # packet when we record it.
    def on_packet(msg):
        base = {"src_ip": msg.src_ip, "dst_ip": msg.dst_ip,
                "src_port": msg.src_port, "dst_port": msg.dst_port,
                "txid": msg.txid, "qname": msg.qname, "attempt": state["attempt"]}
        if not msg.is_response:
            rec.emit("query", **base)
        else:
            spoofed = bool(getattr(flood_flag, "on", False))
            pending = client.pending_txid
            rec.emit("spoofed_reply" if spoofed else "resolver_reply",
                     answer_ip=msg.answer_ip, ttl=msg.ttl,
                     txid_match=(pending is not None and msg.txid == pending),
                     expected_txid=pending, **base)
        check_detector()
    fabric.observe(on_packet)

    rec.emit("start", config={
        "rtt_ms": cfg.rtt_ms, "attacker_pps": cfg.attacker_pps,
        "txid_space": cfg.txid_space, "defense_on": cfg.defense_on,
        "target": cfg.target, "source_port": cfg.source_port,
        "max_attempts": cfg.max_attempts},
        ips={"client": CLIENT_IP, "resolver": RESOLVER_IP,
             "attacker": ATTACKER_IP, "legit": LEGIT_IP},
        seed=seed)

    # 1. port reservation
    total = len(fabric.free_ports())
    malware.reserve_ports(keep_free=cfg.source_port)
    free_after = len(fabric.free_ports())
    rec.emit("ports_reserved", total=total, reserved=total - free_after,
             free=free_after, kept_free=cfg.source_port, actor="malware")

    # 2. lookups
    accepted = None
    attempts = 0
    while attempts < cfg.max_attempts:
        attempts += 1
        state["attempt"] = attempts
        rec.attempt = attempts
        cache.flush()
        outcome = {}

        def one_lookup():
            try:
                outcome["ip"] = malware.trigger(client, cfg.target)
            except Exception as e:
                outcome["ip"] = None
                outcome["err"] = type(e).__name__

        worker = threading.Thread(target=one_lookup, name=f"victim-{attempts}")
        rec.emit("lookup_start", attempt=attempts, target=cfg.target, actor="malware")
        worker.start()

        deadline = time.monotonic() + 2.0
        while client.pending_txid is None and worker.is_alive() \
                and time.monotonic() < deadline:
            time.sleep(0.0002)
        rec.emit("client_pending", attempt=attempts, txid=client.pending_txid,
                 max_wrong=client.max_wrong, actor="client")

        flood_flag.on = True
        rec.emit("flood_start", attempt=attempts, count=client.max_wrong,
                 port=cfg.source_port, actor="attacker")
        attacker.flood(cfg.target, cfg.source_port, count=client.max_wrong)
        flood_flag.on = False

        worker.join(timeout=5)
        rec.emit("lookup_end", attempt=attempts, ip=outcome.get("ip"),
                 error=outcome.get("err"), wrong_count=client.wrong_count,
                 detector=detector_snapshot(), actor="client")
        if outcome.get("ip") is not None:
            accepted = outcome["ip"]
            break

    final_ip = cache.get(cfg.target)
    poisoned = final_ip == ATTACKER_IP
    if poisoned:
        verdict = "CACHE POISONED"
    elif accepted == ATTACKER_IP:
        verdict = "ATTACK BLOCKED"
    elif accepted is None:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "ATTACK FAILED"

    rec.attempt = attempts
    summary = {"verdict": verdict, "attempts": attempts,
               "guesses": attempts * client.max_wrong, "accepted": accepted,
               "final_ip": final_ip, "withheld": cache.withheld,
               "detected": bool(detector and detector.attack_detected()),
               "detector_reason": detector.reason if detector else None}
    rec.emit("verdict", **summary)
    return {"events": _logical_order(rec.events), "summary": summary}

"""M5 OWNS THIS. Wires every module onto one Fabric and runs a scenario.

This is the INTEGRATION POINT (Day 2). Each import below is a teammate's
finished module; this file is the only place everything meets.

What run() does, end to end:
  1. stand up the fake network (RealFabric) + the mock resolver,
  2. (defense on) subscribe the Detector and build the Mitigator,
  3. have the malware reserve every ephemeral port but the client's, so the
     client's source port is predictable (the paper's port-reservation trick),
  4. drive the victim through repeated lookups (each one a getaddrinfo the
     malware triggers; the client picks a fresh TXID and the attacker re-floods
     spoofed replies at the known port each time), because Windows aborts a
     lookup after 5 wrong replies -- so the attacker only lands ~5 guesses per
     lookup and the victim must retry until one guess matches,
  5. read the cache and print the verdict (CACHE POISONED / ATTACK BLOCKED).

Each lookup is run in its own short-lived thread: resolve() blocks while it
waits for a reply, so the attacker must flood *while* it waits. We wait until
the client's query is pending, flood once, then join -- one clean round per
attempt, no cross-round interference.
"""
import threading
import time
from types import SimpleNamespace

from .config import Config
from ..fabric.fabric import RealFabric
from ..resolver.resolver import MockResolver, LEGIT_IP
from ..client.cache import DnsCache
from ..client.stub import ClientStub
from ..attacker.malware import MalwareAgent
from ..attacker.attacker import OffPathAttacker, ATTACKER_IP
from ..defense.detector import Detector
from ..defense.mitigator import Mitigator


class _GuardedCache:
    """Wraps the real DnsCache so the Mitigator can veto a write.

    This is how the defense plugs into the client WITHOUT touching the client's
    code: the client still just calls cache.get()/cache.put(). When an attack
    is in progress the mitigator says "don't cache until verified" (the paper's
    primary client-side defense), so the forged answer never reaches the cache.
    With no mitigator (attack-only run) it is a transparent pass-through.
    """

    def __init__(self, cache: DnsCache, mitigator=None):
        self._cache = cache
        self._mitigator = mitigator
        self.withheld = 0

    def get(self, qname):
        return self._cache.get(qname)

    def put(self, qname, ip, ttl):
        if self._mitigator is not None:
            response = SimpleNamespace(qname=qname, answer_ip=ip, ttl=ttl)
            if not self._mitigator.dont_cache_until_verified(response):
                self.withheld += 1
                return                      # withheld: under attack, do not cache
        self._cache.put(qname, ip, ttl)

    def flush(self):
        self._cache.flush()


def run(cfg: Config) -> dict:
    fabric = RealFabric(rtt_ms=cfg.rtt_ms, attacker_pps=cfg.attacker_pps)
    MockResolver(fabric)

    # --- defense wiring (optional) --------------------------------------
    # Subscribe the detector BEFORE the malware reserves ports, so its
    # total-ports baseline is the full table (otherwise the port-reservation
    # signature can't be measured).
    detector = mitigator = None
    if cfg.defense_on:
        detector = Detector()
        detector.subscribe(fabric)
        mitigator = Mitigator(detector)

    cache = _GuardedCache(DnsCache(), mitigator)
    # max_rounds=1: each resolve() is ONE getaddrinfo (one query, then success
    # or the Windows 5-wrong abort). The retry loop below is the victim being
    # driven to call getaddrinfo again and again.
    client = ClientStub(fabric, cache, source_port=cfg.source_port,
                        txid_space=cfg.txid_space, max_rounds=1)

    malware = MalwareAgent(fabric)
    attacker = OffPathAttacker(fabric, txid_space=cfg.txid_space)

    # --- the attack ------------------------------------------------------
    # 1. starve every ephemeral port but the client's -> predictable source port
    malware.reserve_ports(keep_free=cfg.source_port)

    # 2. drive repeated lookups; re-flood each one until a TXID guess lands
    t0 = time.monotonic()
    accepted = None
    attempts = 0
    while attempts < cfg.max_attempts:
        attempts += 1
        cache.flush()          # attacker can flush the OS cache to retry instantly (paper)

        outcome = {}

        def one_lookup():
            try:
                outcome["ip"] = malware.trigger(client, cfg.target)
            except Exception:          # Windows 5-wrong abort -> this lookup missed
                outcome["ip"] = None

        worker = threading.Thread(target=one_lookup, name=f"victim-{attempts}")
        worker.start()

        # wait until the client's query is pending, then flood this round.
        # The malware signals the off-path attacker to fire its spoofed replies
        # at the (now predictable) source port. We fire exactly max_wrong of
        # them: Windows aborts the lookup after that many wrong replies, so any
        # extra packets are wasted bandwidth and never get examined.
        deadline = time.monotonic() + 2.0
        while client.pending_txid is None and worker.is_alive() \
                and time.monotonic() < deadline:
            time.sleep(0.0002)
        attacker.flood(cfg.target, cfg.source_port, count=client.max_wrong)

        worker.join(timeout=5)
        if outcome.get("ip") is not None:   # a reply was accepted -> race resolved
            accepted = outcome["ip"]
            break

    elapsed_ms = (time.monotonic() - t0) * 1000
    final_ip = cache.get(cfg.target)
    poisoned = (final_ip == ATTACKER_IP)
    guesses = attempts * client.max_wrong      # ~5 guesses land per lookup

    # --- report ----------------------------------------------------------
    print(f"target         : {cfg.target}")
    print(f"legit IP       : {LEGIT_IP}  (resolver)")
    print(f"attacker IP    : {ATTACKER_IP}  (where poisoning redirects)")
    print(f"TXID space     : {cfg.txid_space}  (real 16-bit field = 65536)")
    print(f"RTT / pps      : {cfg.rtt_ms} ms / {cfg.attacker_pps}")
    print(f"defense        : {'ON' if cfg.defense_on else 'off'}")
    print(f"victim lookups : {attempts}  (~{guesses} TXID guesses at {client.max_wrong}/lookup)")
    print(f"reply accepted : {accepted}" + ("  <- attacker's forgery" if accepted == ATTACKER_IP else ""))
    print(f"cached answer  : {final_ip}")
    if detector is not None:
        state = f"TRIPPED ({detector.reason})" if detector.attack_detected() else "quiet"
        print(f"detector       : {state}")
        print(f"writes withheld: {cache.withheld}")
    print(f"elapsed        : {elapsed_ms:.0f} ms")
    print()
    if poisoned:
        print("CACHE POISONED")
    elif accepted == ATTACKER_IP:
        # The forgery won the race but is not in the cache -- only the defense
        # does that (without defense, an accepted forgery would be cached).
        print("ATTACK BLOCKED  (forgery accepted in the race, but withheld from cache)")
    elif accepted is None:
        # The attack simply ran out of lookups; it was NOT blocked.
        print(f"INCONCLUSIVE  (no guess landed within {cfg.max_attempts} lookups; "
              f"raise --max-attempts or lower --txid-space)")
    else:
        print("ATTACK FAILED  (the legitimate reply won the race)")

    return {
        "poisoned": poisoned,
        "final_ip": final_ip,
        "accepted": accepted,
        "attempts": attempts,
        "detected": bool(detector and detector.attack_detected()),
        "withheld": cache.withheld,
        "elapsed_ms": elapsed_ms,
    }

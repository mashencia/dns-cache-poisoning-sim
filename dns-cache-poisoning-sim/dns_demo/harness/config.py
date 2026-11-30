"""M5 OWNS THIS. The scenario knobs the runner sweeps."""
from dataclasses import dataclass


@dataclass
class Config:
    os_profile: str = "windows"   # windows (unix = out of scope for 2 days)
    rtt_ms: int = 20
    attacker_pps: int = 10000     # spoofed packets per second
    ttl_s: int = 30
    defense_on: bool = False
    target: str = "www.bank.example"
    source_port: int = 49152
    # TXID guessing space for a demo run. The real field is 16-bit (65536); we
    # scale it down so the on-stage brute force resolves in a few hundred
    # guesses instead of tens of thousands. The client and the attacker both
    # read this, so they stay in step. simulate.py reproduces the honest
    # full-16-bit cost separately.
    txid_space: int = 256
    # Safety cap on how many victim lookups (getaddrinfo retries) the attack
    # will drive before giving up. Windows aborts each lookup after 5 wrong
    # replies, so the attacker only lands ~5 guesses per lookup and the victim
    # must retry many times (paper, Sec. V-C). With txid_space=256 the poison
    # lands in ~50 lookups on average; this cap is just a backstop.
    max_attempts: int = 5000

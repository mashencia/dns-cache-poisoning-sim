"""One command to run the demo.

    python run.py                # attack, no defense  -> CACHE POISONED
    python run.py --defense      # defense on          -> ATTACK BLOCKED

Flags: --rtt, --pps, --txid-space. For the brute-force cost chart see
`python -m dns_demo.harness.charts`.
"""
import argparse
from dns_demo.harness.config import Config
from dns_demo.harness.runner import run

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--defense", action="store_true")
    ap.add_argument("--rtt", type=int, default=20)
    ap.add_argument("--pps", type=int, default=10000)
    ap.add_argument("--txid-space", type=int, default=256,
                    help="TXID guessing space (256 = snappy scaled brute force; "
                         "larger = harder. Full 16-bit (65536) needs a much "
                         "bigger --max-attempts to land; see simulate.py for the "
                         "honest full cost)")
    ap.add_argument("--max-attempts", type=int, default=5000,
                    help="max victim lookups before giving up (default 5000; "
                         "enough for txid-space up to ~1000)")
    args = ap.parse_args()
    run(Config(defense_on=args.defense, rtt_ms=args.rtt, attacker_pps=args.pps,
               txid_space=args.txid_space, max_attempts=args.max_attempts))

"""
simulate.py  --  Honest brute-force cost model for the TXID guess.

Part 2 of the live demo uses a known TXID so the stage result is deterministic.
This script shows what the attack REALLY costs when the attacker must guess the
16-bit TXID, reproducing the paper's analysis (Section V-C) -- no spoofing, just
math + Monte Carlo. Good for the slides.

    python simulate.py                 # Windows + Mac/Linux summary
    python simulate.py --trials 20000  # more Monte-Carlo samples
"""
import argparse
import random
import statistics

TXID_SPACE = 65536  # 16-bit transaction ID


def windows_model(trials, ms_per_call=2.0):
    """
    Windows DNS Client aborts after 5 wrong-TXID replies and retransmits with a
    NEW txid. So each getaddrinfo() call gives the attacker 5 guesses:
        P(success per call) = 5 / 65536
    getaddrinfo() is not rate-limited, ~2 ms per call.
    """
    z = 5
    p = z / TXID_SPACE
    expected_calls = 1 / p
    samples = []
    for _ in range(trials):
        calls = 0
        while True:
            calls += 1
            if random.random() < p:     # one of the 5 guesses hit
                break
        samples.append(calls)
    med = statistics.median(samples)
    return {
        "name": "Windows",
        "guesses_per_try": z,
        "p_per_try": p,
        "expected_tries": expected_calls,
        "median_tries": med,
        "expected_seconds": expected_calls * ms_per_call / 1000,
        "median_seconds": med * ms_per_call / 1000,
        "note": f"{ms_per_call} ms per getaddrinfo(); guest can flush cache to retry instantly",
    }


def mac_linux_model(bandwidth_pps, rtt_ms, ttl_s, trials):
    """
    Mac/Linux keep waiting for the correct TXID until timeout -> the attacker's
    window is ONE RTT, giving z = bandwidth * RTT guesses. But a failed try must
    wait for the cached authentic answer's TTL to expire before retrying.
        P(success per try) = z / 65536
        time per try       = TTL (dominates)
    """
    z = max(1, int(bandwidth_pps * rtt_ms / 1000))
    p = min(1.0, z / TXID_SPACE)
    expected_tries = 1 / p
    samples = []
    for _ in range(trials):
        tries = 0
        while True:
            tries += 1
            if random.random() < p:
                break
        samples.append(tries)
    med = statistics.median(samples)
    return {
        "name": f"Mac/Linux  (BW={bandwidth_pps}/s, RTT={rtt_ms}ms, TTL={ttl_s}s)",
        "guesses_per_try": z,
        "p_per_try": p,
        "expected_tries": expected_tries,
        "median_tries": med,
        "expected_seconds": expected_tries * ttl_s,
        "median_seconds": med * ttl_s,
        "note": "each failed try waits one TTL; DoS on the resolver shrinks tries toward ~1",
    }


def show(m):
    print(f"  {m['name']}")
    print(f"    guesses per try (z)     : {m['guesses_per_try']}")
    print(f"    P(success) per try      : {m['p_per_try']:.6f}  "
          f"(~{m['p_per_try']*100:.4f}%)")
    print(f"    expected tries          : {m['expected_tries']:.0f}")
    print(f"    median tries (Monte C.) : {m['median_tries']:.0f}")
    print(f"    expected time to poison : {m['expected_seconds']:.1f} s "
          f"({m['expected_seconds']/60:.1f} min)")
    print(f"    note                    : {m['note']}")
    print()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=5000, help="Monte-Carlo samples")
    ap.add_argument("--bandwidth", type=int, default=10000, help="attacker packets/sec")
    ap.add_argument("--rtt", type=float, default=92.0, help="uncached RTT in ms")
    ap.add_argument("--ttl", type=float, default=30.0, help="record TTL in seconds")
    args = ap.parse_args()

    print("=" * 66)
    print(" TXID brute-force cost  (port already known via reservation)")
    print(" 16-bit TXID -> 65,536 possibilities")
    print("=" * 66)
    print()
    show(windows_model(args.trials))
    show(mac_linux_model(args.bandwidth, args.rtt, args.ttl, args.trials))
    print("Compare with the paper (Alharbi et al., Sec. V-C):")
    print("  Windows      ~13,000 tries, ~26 s  (2 ms/call, z=5)")
    print("  Mac/Linux    RTT=92ms,BW=10k -> z=920, ~70 tries, ~35 min at TTL=30s")
    print("  + DoS on resolver -> tries drop to <5 (window = full RTT)")


if __name__ == "__main__":
    main()

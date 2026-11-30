"""M5: result charts for the DNS cache-poisoning demo.

Sweeps the harness over a parameter and plots how expensive the attack is.
The default chart shows how many victim lookups the poison takes as the TXID
guessing space grows -- i.e. the brute-force cost scaling. Because the attacker
only lands ~max_wrong guesses per lookup (Windows aborts after that many wrong
replies), the cost grows roughly linearly with the TXID space.

matplotlib is only needed to draw the PNG; the sweep and the printed table work
without it.

    python -m dns_demo.harness.charts
    python -m dns_demo.harness.charts --repeats 25 --out poison_cost.png
    python -m dns_demo.harness.charts --defense        # sweep with the defense on
"""
import argparse
import io
import statistics
from contextlib import redirect_stdout
from dataclasses import replace

from .config import Config
from .runner import run


def _run_quiet(cfg: Config) -> dict:
    """run() prints a per-scenario report; silence it during a sweep."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        return run(cfg)


def sweep_txid_space(spaces, repeats, base, defense=False):
    """For each TXID space, run the scenario `repeats` times and average the
    number of victim lookups needed. Returns one row dict per space."""
    rows = []
    for space in spaces:
        lookups = []
        poisoned = 0
        for _ in range(repeats):
            cfg = replace(base, txid_space=space, defense_on=defense)
            result = _run_quiet(cfg)
            lookups.append(result["attempts"])
            poisoned += 1 if result["poisoned"] else 0
        rows.append({
            "txid_space": space,
            "mean_lookups": statistics.mean(lookups),
            "stdev_lookups": statistics.pstdev(lookups),
            "poison_rate": poisoned / repeats,
        })
    return rows


def print_table(rows, defense):
    mode = "defense ON" if defense else "attack, no defense"
    print(f"\nTXID brute-force cost ({mode}, averaged):")
    print(f"  {'txid_space':>10}  {'mean lookups':>12}  {'stdev':>7}  {'poison rate':>11}")
    for r in rows:
        print(f"  {r['txid_space']:>10}  {r['mean_lookups']:>12.1f}  "
              f"{r['stdev_lookups']:>7.1f}  {r['poison_rate']:>10.0%}")


def plot(rows, out_path, defense=False):
    """Draw the sweep to a PNG. Returns False (with guidance) if matplotlib is
    not installed, so a sweep is still useful without it."""
    try:
        import matplotlib
        matplotlib.use("Agg")                 # no display needed; write a file
        import matplotlib.pyplot as plt
    except Exception:
        print("\n[charts] matplotlib is not installed, so no PNG was drawn.")
        print("         install it with:  pip install matplotlib")
        print(f"         then re-run to write {out_path}")
        return False

    xs = [r["txid_space"] for r in rows]
    ys = [r["mean_lookups"] for r in rows]
    es = [r["stdev_lookups"] for r in rows]

    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.errorbar(xs, ys, yerr=es, marker="o", capsize=4)
    ax.set_xlabel("TXID guessing space")
    ax.set_ylabel("victim lookups to poison (mean)")
    mode = "defense on" if defense else "no defense"
    ax.set_title(f"Client-side DNS poisoning: brute-force cost vs TXID space ({mode})")
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(out_path, dpi=120)
    print(f"\n[charts] wrote {out_path}")
    return True


def main():
    ap = argparse.ArgumentParser(description="Result charts for the poisoning demo.")
    ap.add_argument("--spaces", type=int, nargs="+", default=[64, 128, 256, 512],
                    help="TXID spaces to sweep")
    ap.add_argument("--repeats", type=int, default=15, help="runs per point (averaged)")
    ap.add_argument("--defense", action="store_true", help="sweep with the defense on")
    ap.add_argument("--out", default="poison_cost.png")
    ap.add_argument("--rtt", type=int, default=20)
    ap.add_argument("--pps", type=int, default=10000)
    args = ap.parse_args()

    base = Config(rtt_ms=args.rtt, attacker_pps=args.pps)
    rows = sweep_txid_space(args.spaces, args.repeats, base, defense=args.defense)
    print_table(rows, args.defense)
    plot(rows, args.out, defense=args.defense)


if __name__ == "__main__":
    main()

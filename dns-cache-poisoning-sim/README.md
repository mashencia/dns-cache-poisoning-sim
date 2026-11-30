# DNS Cache Poisoning — Local Simulation & Defense Demo

Academic demo (5 members, 2-day build) based on Alharbi et al., *Collaborative
Client-Side DNS Cache Poisoning Attack* (IEEE 2018). We reproduce the attack in
a **fully local simulation** and show the paper's client-side defense stopping it.

## Legal & safety scope — read first
- **Loopback / in-memory only.** No real network, no real spoofing. "Spoofed"
  source IPs are just fields on a `DnsMessage` object.
- **Our own cache model**, not the real Windows DNS cache. We never touch
  `dnsapi.dll` or the OS resolver.
- **Documentation IPs** (RFC 5737: 203.0.113.x, 198.51.100.x) and `.example`
  names (RFC 2606) only. No real bank, no real resolver.
- No DoS against anything real. Do not point this at real infrastructure.
- Scope for 2 days: **Windows profile, no NAT.** NAT and Mac/Linux are out of scope (the NAT module has been removed).

## How to work separately (the whole point)
1. **Freeze the contract first.** `dns_demo/fabric/message.py` (`DnsMessage`)
   and the four Fabric methods in `fabric.py` are frozen Day 1, hour 1. Nobody
   changes a field name without telling the group.
2. **Build against `FakeFabric`, not each other.** It's done and tested. Every
   module takes a Fabric in `__init__`, binds to a port, and only passes
   `DnsMessage` objects. No module imports another teammate's module.
3. **Copy the worked example.** `resolver/resolver.py` + `tests/test_resolver.py`
   show the exact pattern. Make your own module + test pass against FakeFabric.
4. **Day 2 = plug in.** `harness/runner.py` is the only place everything meets.
   If the contract held, it just connects.

## Who owns what
| Folder | Owner | Status |
| --- | --- | --- |
| `fabric/` + `resolver/` | M1 (Maria) | done — `FakeFabric`, `RealFabric` (timing), resolver |
| `client/` (cache, stub) | M2 (Natalie) | done — cache + stub with 5-retry window |
| `attacker/` (malware, attacker) | M3 (Anika) | done — off-path flood, port reservation |
| `defense/` (detector, mitigator) | M4 (Izzi) | done — flood + port-reservation signatures, withhold-cache |
| `harness/` (config, runner) | M5 (Allen) | done — full attack/defense runner |

On this branch all modules are merged and wired together. See
[`INTEGRATION.md`](INTEGRATION.md) for what was merged and the changes that were
needed to make the pieces run together.

## Run
```
pytest -q                # 47 tests pass (pytest optional; see INTEGRATION.md)
python run.py            # attack, no defense  -> CACHE POISONED
python run.py --defense  # defense on          -> ATTACK BLOCKED
```
Useful flags: `--rtt`, `--pps`, `--txid-space` (256 = snappy scaled brute force,
65536 = full 16-bit; see `simulate.py` for the honest full cost).

Charts (optional, needs `matplotlib`): `python -m dns_demo.harness.charts`
sweeps the TXID space and plots the brute-force cost (victim lookups to poison)
to `poison_cost.png`. The printed table works even without matplotlib.

## Visualizer (frontend)
```
python -m viz.server     # then open http://localhost:8000 and click "Run simulation"
```
Replays a recorded run of the real simulation: animated network diagram, live
cache/detector state, and an event log mapping each step to the function in the
code. See `viz/README.md`. Run it from the repo root.

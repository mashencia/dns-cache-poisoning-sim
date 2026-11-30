# Integration notes (M5)

This branch brings the four finished modules together on top of `main` and
finishes the harness so the demo runs end to end:

```
python run.py            -> CACHE POISONED
python run.py --defense  -> ATTACK BLOCKED
```

Up to now the finished code lived on separate branches and `main` still had the
stub versions, so nothing could actually run. This branch merges them and wires
them up.

## What was merged

Merged onto `main` in this order (each person stayed in their own files, so
there were no conflicts):

- `MariaFabric` -> `RealFabric` (timing) + `tests/test_real_fabric.py`
- `NatalieClient` -> `DnsCache`, `ClientStub` + `tests/test_stub.py`
- `IzzyDefence` -> `Detector`, `Mitigator`

The attacker and malware modules were already on `main`. (The NAT module has since been removed; it is out of scope.)

## The harness (my part)

`dns_demo/harness/runner.py` and `dns_demo/harness/config.py`.

`run()` now does the whole scenario:

1. Stand up `RealFabric` and the mock resolver.
2. (defense on) subscribe the `Detector` and build the `Mitigator`.
3. Have the malware reserve every ephemeral port except the client's, so the
   client's source port is predictable (the paper's port-reservation step).
4. Drive the victim through repeated lookups. Each lookup is one `getaddrinfo`:
   the client picks a fresh TXID, sends its query, and the attacker floods
   spoofed replies at the known port. Windows aborts a lookup after 5 wrong
   replies, so the attacker only lands about 5 guesses per lookup and the victim
   has to keep retrying until a guess matches. The cache is flushed between
   lookups, which models the fact that any user can flush the Windows DNS cache
   to retry immediately.
5. Read the cache and print the verdict plus some metrics (lookups, guesses,
   detector state, timing).

Each lookup runs in its own short-lived thread because `resolve()` blocks while
it waits for a reply, so the flood has to happen while it is waiting. Waiting
for `pending_txid` to be set, flooding once, then joining keeps each round
clean with no interference between rounds.

The defense is wired in with a small wrapper, `_GuardedCache`, instead of
changing the client. The client still just calls `cache.get()` / `cache.put()`;
when the detector has tripped, the mitigator tells the wrapper to withhold the
write, so the forged answer never reaches the cache ("don't cache until
verified"). With no mitigator it is a transparent pass-through.

`dns_demo/harness/charts.py` sweeps the harness over the TXID space and plots
how many victim lookups the poison takes (the brute-force cost), saving a PNG.
It averages several runs per point. matplotlib is imported lazily, so the sweep
and the printed table work without it; only the PNG needs matplotlib installed.
Run it with `python -m dns_demo.harness.charts`.

New config knobs (`dns_demo/harness/config.py`):

- `txid_space` (default 256) - the TXID guessing space for a demo run. The real
  field is 16-bit (65536); scaling it down lets the brute force resolve in a few
  hundred guesses instead of tens of thousands. The client and the attacker both
  read it, so they stay in step. `simulate.py` reproduces the honest full 16-bit
  cost separately.
- `max_attempts` (default 5000) - a backstop on how many lookups the attack will
  drive before giving up.

## Changes I had to make outside the harness

Wiring the modules together surfaced three things that had to change in files I
do not own. They are called out here so the owners can review them.

### `dns_demo/fabric/fabric.py` - `RealFabric` timing

The original delayed any reply whose `src_port` was 53. The problem is the
off-path attacker spoofs `src_port` 53 as well (it has to, or the client
rejects the reply), so the flood was delayed exactly like the genuine resolver
reply and the race could never be won - the real answer always arrived at the
same time.

A spoofed reply and the real reply are meant to be indistinguishable by
content; that is the whole point of the attack. So the fabric can no longer tell
them apart by looking at the packet. It now tells them apart by where the reply
comes from:

- The resolver's reply is produced while the fabric is delivering the client's
  query to the resolver. It has made a round trip, so it pays the RTT delay.
- The attacker's flood is injected from outside any delivery. It has not made a
  round trip, so it is delivered immediately.

"Inside a delivery" is tracked with a per-thread recursion flag, so no field was
added to the frozen `DnsMessage` contract.

Two smaller fixes in the same file:

- Packets with no delay are now delivered synchronously instead of through a
  `threading.Timer`. A full flood was creating one timer (one thread) per
  packet, which does not scale.
- The token bucket now rate-limits the attacker's flood rather than the client's
  query, which is what it was meant to cap.

### `dns_demo/client/stub.py` - optional `txid_space`

Added an optional `txid_space` argument (default 65536). The client draws its
random TXID from `0 .. txid_space - 1`. With the default it behaves exactly as
before (full 16-bit), so the existing client tests are unaffected; the demo
passes a smaller value so the scaled-down brute force can actually land.

### `tests/test_real_fabric.py`

Updated to match the corrected timing model (resolver reply delayed, off-path
flood immediate, flood rate-limited, query immediate). The original also had a
test defined inside another test, so it never ran; that is fixed.

## Tests

All 47 tests pass (fabric, resolver, cache, client/stub, attacker, malware,
and the updated real-fabric tests).

## Known simplifications

- The demo scales the TXID space down (`txid_space`) for speed. The honest full
  16-bit cost is modelled separately in `simulate.py`.
- Under defense the forged reply is still accepted during the race but withheld
  from the cache. That is enough to stop the poisoning (the cache is never
  poisoned); verifying and then caching the real answer is left as the stretch
  goal the mitigator already sketches.

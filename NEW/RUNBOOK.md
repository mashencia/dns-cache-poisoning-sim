# Lab Demo Runbook — Client-Side DNS Cache Poisoning

A contained, single-laptop demo of *Collaborative Client-Side DNS Cache Poisoning
Attack* (Alharbi, Chang, Zhou, Qian, Qian, Abu-Ghazaleh — IEEE).

Everything runs on **loopback (127.0.0.1)** against a **fake `.test` domain**
(RFC 6761 — it can never resolve on the real internet). You poison **your own
laptop's** Windows DNS cache only. No spoofed packets ever leave the machine.

---

## 0. What you're proving (map to the paper)

| Part | Shows | Paper section |
|------|-------|---------------|
| 1 | Port reservation removes the 16-bit source-port entropy | §IV-C "Source Port Reservation" |
| 2 | The OS-wide Windows cache really gets poisoned | §III, §IV-A, §VI |
| 3 | What the remaining 16-bit TXID guess actually costs | §V-C "Performance Analysis" |

**The honesty slide (say this out loud):** On a real network the off-path
attacker *cannot see the TXID* and must brute-force it — on Windows ~13,000
`getaddrinfo()` calls, ~26 s, because Windows aborts after **5** wrong replies.
Part 2 makes the local resolver reveal the TXID so the stage result is a clean
one-shot; Part 3 (`simulate.py`) reproduces the real brute-force cost honestly.

---

## 1. Prerequisites (once, before the talk)

- Windows 10/11, **Python 3** on PATH (`python --version`).
- **Admin** PowerShell for the DNS-server change and flushing.
- **Wireshark + Npcap** (optional, for the visual). Capture on the *Adapter for
  loopback traffic / Npcap Loopback*, display filter: `udp.port == 53`.
- Confirm nothing already owns `127.0.0.1:53`:
  `Get-Process -Id (Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue).OwningProcess`
  (Disable Internet Connection Sharing / any local DNS proxy if it does.)
- Make sure the **DNS Client service** is running (default) — it's what holds the
  OS-wide cache that `ipconfig /displaydns` shows.

Put all the lab files in one folder and `cd` there in every window.

---

## 2. Live demo script

Use **three** windows:
`A` = lab resolver, `B` = elevated PowerShell (DNS control + triggers),
`C` = reservation. (Wireshark optional on the side.)

### Part 1 — Port reservation kills the source-port entropy

1. **A:** start the resolver in observe mode:
   ```
   python lab_resolver.py --mode observe
   ```
2. **B (admin):** point Windows at it and flush:
   ```
   .\setup_dns.ps1 -Action set
   ```
3. **B:** trigger a few lookups *without* reservation and watch window A print
   **different, unpredictable source ports** each time:
   ```
   ipconfig /flushdns ; ping -4 -n 1 free1.test
   ipconfig /flushdns ; ping -4 -n 1 free2.test
   ```
4. **C:** now reserve every ephemeral port but one:
   ```
   python reserve_ports.py --free-port 50000
   ```
   It prints `Leaving open : 50000`.
5. **B:** trigger again:
   ```
   ipconfig /flushdns ; ping -4 -n 1 free3.test
   ```
   Window A now shows **`SOURCE PORT = 50000`** — the DNS client was *forced*
   onto the one open port. Entropy from 16 bits → 0. **This is the key slide.**

> If A does not show exactly 50000, the service grabbed a port outside your
> dynamic range in the race. Re-run step 5, or set `--free-port` to a value you
> confirmed is inside `netsh int ipv4 show dynamicportrange udp`.

### Part 2 — Poison the real Windows cache

6. **A:** stop observe (Ctrl-C), start poison mode:
   ```
   python lab_resolver.py --mode poison --domain www.bank.test --evil-ip 6.6.6.6 --delay 2
   ```
7. **B (admin):** flush, then trigger the victim lookup:
   ```
   ipconfig /flushdns ; ping -4 -n 1 www.bank.test
   ```
   Window A logs the forged `ATTACKER` reply (6.6.6.6) winning the race, and the
   `LEGIT` reply arriving "too late".
8. **B:** show the poisoned OS-wide cache:
   ```
   ipconfig /displaydns | findstr /C:"bank.test" /C:"6.6.6.6"
   ```
   `www.bank.test` now resolves to **6.6.6.6** for *every* app and user on the
   box. Drive it home:
   ```
   ping -4 -n 1 www.bank.test        # note it pings 6.6.6.6
   ```

   Optional — show Windows' 5-retry abort (paper's reverse-engineering finding):
   ```
   # in A:  python lab_resolver.py --mode poison --strategy flood
   # in B:  ipconfig /flushdns ; ping -4 -n 1 www.bank.test
   ```
   The wrong-TXID replies make the client reset and retransmit with a new TXID.

### Part 3 — The honest brute-force cost

9. Any window:
   ```
   python simulate.py
   ```
   Shows Windows (~13k tries, ~26 s) vs Mac/Linux (TTL-bound), matching §V-C.
   Tweak: `python simulate.py --rtt 92 --bandwidth 10000 --ttl 30`.

---

## 3. CLEANUP (do this immediately after — don't skip)

```
.\setup_dns.ps1 -Action restore     # DNS back to DHCP + flush
```
Ctrl-C the resolver (A) and press Enter in the reservation window (C) to release
the ports. Confirm normal browsing works again. `www.bank.test` should now fail
to resolve (it's a reserved TEST domain with no real record).

---

## 4. Troubleshooting

- **A shows nothing on `ping`:** `ping` may have hit the HOSTS file or an AAAA
  path — always use `ping -4`, and `ipconfig /flushdns` before each trigger.
- **`displaydns` empty:** the DNS Client service is stopped; start it
  (`Start-Service Dnscache`). Note `nslookup` bypasses the cache — use `ping`.
- **Can't bind :53:** another resolver/ICS owns it. Use `--port 5353` on the
  resolver and set the adapter DNS to `127.0.0.1` anyway *only if* you also run a
  forwarder on 53 — simplest is to free port 53 instead.
- **Reserved port not forced:** your dynamic range differs; pass matching
  `--start/--count/--free-port` from `netsh int ipv4 show dynamicportrange udp`.

---

## 5. Safety / ethics (one slide)

- Loopback only; fake reserved `.test` domain; your own machine; your own
  resolver. No packet is spoofed onto any real network, no real resolver or third
  party is touched.
- The lab deliberately does **not** build an off-path spoofer against real
  infrastructure — the TXID brute-force is shown as a *simulation*.
- Mitigations to mention (paper §VII): detect the port-reservation signature +
  flood of wrong-TXID replies; verify responses (repeat query / reverse PTR) and
  don't cache under attack; enforce per-user socket limits; give each user an
  isolated DNS cache. Resolver-side defenses (SPR, 0x20, DNSSEC) do **not** help,
  because this attack lives *behind* the resolver.

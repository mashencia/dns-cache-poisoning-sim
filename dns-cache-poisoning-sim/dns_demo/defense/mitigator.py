"""M4 OWNS THIS. The Mitigator reacts once the Detector trips.

Contract (the paper's defenses — start with the LAST one, it's the safest):
  - dont_cache_until_verified(response): under attack, do not cache the answer
    until it's confirmed. This alone stops poisoning -> build this first.
  - verify_by_repeat(client, qname): accept only if two lookups agree.
  - verify_by_ptr(ip, qname): reverse-lookup check (opportunistic).
  - kill_and_retry(malware): stop the port-reserving process, free ports, resend.
For the 2-day demo, dont_cache_until_verified is the must-have; the rest are
stretch.
"""


class Mitigator:
    def __init__(self, detector):
        self.detector = detector  # we ask this whether an attack is in progress
        self.withheld = 0         # how many answers we refused to cache (for demo/metrics)

    def dont_cache_until_verified(self, response) -> bool:
    
        if self.detector.attack_detected():
            # checks if the detectors alarm is on
            self.withheld += 1
            print(f"[MITIGATOR] withholding {response.qname} -> "
                  f"{response.answer_ip} (unverified, under attack)")
            return False  # tells the client, do NOT cache
        return True       # no attack detected, safe to cache


    def verify_by_repeat(self, client, qname) -> bool:
      # asks the network what is the IP address for domain name (qname) twice (basically a DNS lookup)
      # this makes it harder for the attacker since it is harder for them to get the ip address correct a second time 

      # if attacker does not get IP address both times, then reject
        a = client.resolve_uncached(qname)  # attacker tries to get IP first time
        b = client.resolve_uncached(qname)  # attacker has to get the IP again correct (independent lookup from the first time)
        return a is not None and a == b     # both succeeded and gave the same IP

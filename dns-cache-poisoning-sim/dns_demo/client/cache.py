"""M2 OWNS THIS. The OS-wide DNS cache MODEL (not the real Windows cache)."""

from typing import Optional, Callable
import time

class DnsCache:
    def __init__(self, time_fn: Callable[[], float] = time.monotonic):      #initialize the cache
        self._now = time_fn                                                 #returns current time
        self._store = {}                                                    #dictionary containing cached DNS records

    def put(self, qname: str, ip: str, ttl: int) -> None:                   #store a domain and its ip address
        if ttl <= 0:
            self._store.pop(qname, None)                                    #remove the record if ttl is invalid
            return
        
        expires_at = self._now() + ttl                                      #calculate when record expires
        self._store[qname] = (ip, expires_at)                               #save ip and expiration time

    def get(self, qname: str) -> Optional[str]:                             #retrieve the ip address for a domain
        if qname not in self._store:                                        #check if domain is in cache
            return None

        ip, expires_at = self._store[qname]                                 #get stored ip and expiration time

        if self._now() >= expires_at:                                       #check if record has expired
            del self._store[qname]                                          #delete expired record
            return None

        return ip                                                           #return valid ip address

    def flush(self) -> None:                                                #clear all DNS records from the cache
        self._store.clear()

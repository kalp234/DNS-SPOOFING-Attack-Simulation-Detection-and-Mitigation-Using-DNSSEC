from scapy.all import rdpcap, DNS, DNSRR, DNSQR, IP
from collections import defaultdict
import time

# ─── CONFIG ───────────────────────────────────────────────
WHITELIST_IPS = {
    "google.com.":      ["142.250.0.0/16", "8.8.8.8"],
    "facebook.com.":    ["157.240.0.0/16"],
    "youtube.com.":     ["142.250.0.0/16"],
}

TRUSTED_DNS_SERVERS = ["8.8.8.8", "8.8.4.4", "1.1.1.1"]
TTL_THRESHOLD       = 10       # flag if TTL below this (seconds)
TIMING_THRESHOLD    = 0.01     # flag if response arrives suspiciously fast (seconds)
KNOWN_SPOOFED_IPS   = ["1.2.3.4"]   # from your attack phase
# ──────────────────────────────────────────────────────────

import ipaddress

def ip_in_whitelist(ip, domain):
    allowed = WHITELIST_IPS.get(domain, [])
    for entry in allowed:
        try:
            if ipaddress.ip_address(ip) in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            if ip == entry:
                return True
    return False

def analyze_pcap(pcap_file):
    print(f"\n{'='*60}")
    print(f"  DNS Spoof Detector — analyzing: {pcap_file}")
    print(f"{'='*60}\n")

    packets = rdpcap(pcap_file)

    # Track: domain → list of (time, ip, ttl, src)
    dns_responses = defaultdict(list)
    query_times   = {}   # domain → time of last query
    flagged       = []

    for pkt in packets:
        if not (pkt.haslayer(DNS) and pkt.haslayer(IP)):
            continue

        dns = pkt[DNS]
        ip  = pkt[IP]

        # Record query time
        if dns.qr == 0 and dns.qd:
            qname = dns.qd.qname.decode() if isinstance(dns.qd.qname, bytes) else dns.qd.qname
            query_times[qname] = float(pkt.time)

        # Process responses
        if dns.qr == 1 and dns.an:
            answer = dns.an
            while answer:
                if answer.type == 1:  # A record
                    rname = answer.rrname.decode() if isinstance(answer.rrname, bytes) else answer.rrname
                    rdata = answer.rdata if isinstance(answer.rdata, str) else answer.rdata
                    rdata = str(rdata)
                    ttl   = answer.ttl
                    t     = float(pkt.time)
                    src   = ip.src

                    dns_responses[rname].append({
                        "time": t,
                        "ip":   rdata,
                        "ttl":  ttl,
                        "src":  src
                    })

                    reasons = []

                    # CHECK 1 — Known spoofed IP
                    if rdata in KNOWN_SPOOFED_IPS:
                        reasons.append(f"[SPOOFED IP] {rdata} is a known attacker IP")

                    # CHECK 2 — IP not in whitelist
                    if rname in WHITELIST_IPS and not ip_in_whitelist(rdata, rname):
                        reasons.append(f"[WHITELIST] {rdata} not in allowed range for {rname}")

                    # CHECK 3 — TTL anomaly
                    if ttl < TTL_THRESHOLD:
                        reasons.append(f"[TTL ANOMALY] TTL={ttl} is suspiciously low (<{TTL_THRESHOLD})")

                    # CHECK 4 — Response from untrusted server
                    if src not in TRUSTED_DNS_SERVERS:
                        reasons.append(f"[UNTRUSTED SRC] Response from {src} — not a trusted DNS server")

                    # CHECK 5 — Timing: response too fast
                    if rname in query_times:
                        delta = t - query_times[rname]
                        if 0 <= delta < TIMING_THRESHOLD:
                            reasons.append(f"[TIMING] Response in {delta:.4f}s — suspiciously fast")

                    if reasons:
                        flagged.append({
                            "domain":   rname,
                            "resolved": rdata,
                            "ttl":      ttl,
                            "src":      src,
                            "time":     t,
                            "reasons":  reasons
                        })

                answer = answer.payload if answer.payload and answer.payload.haslayer(DNSRR) else None

    # CHECK 6 — Multiple different IPs for same domain
    for domain, entries in dns_responses.items():
        unique_ips = set(e["ip"] for e in entries)
        if len(unique_ips) > 1:
            flagged.append({
                "domain":   domain,
                "resolved": str(unique_ips),
                "ttl":      "-",
                "src":      "-",
                "time":     "-",
                "reasons":  [f"[MULTI-IP] {len(unique_ips)} different IPs returned: {unique_ips}"]
            })

    # ─── REPORT ───────────────────────────────────────────
    if not flagged:
        print("✅  No anomalies detected.\n")
        return

    print(f"🚨  {len(flagged)} FLAGGED PACKET(S):\n")
    for i, f in enumerate(flagged, 1):
        print(f"  [{i}] Domain   : {f['domain']}")
        print(f"       Resolved : {f['resolved']}")
        print(f"       TTL      : {f['ttl']}")
        print(f"       Src DNS  : {f['src']}")
        for r in f['reasons']:
            print(f"       ⚠  {r}")
        print()

    # Save log for Person 5
    with open("detector_output.log", "w") as log:
        for f in flagged:
            log.write(f"DOMAIN={f['domain']} IP={f['resolved']} TTL={f['ttl']} SRC={f['src']}\n")
            for r in f['reasons']:
                log.write(f"  REASON: {r}\n")
            log.write("\n")
    print("  📄 Log saved to detector_output.log (for Person 5)\n")

if __name__ == "__main__":
    import sys
    pcap = sys.argv[1] if len(sys.argv) > 1 else "spoofed_dns.pcap"
    analyze_pcap(pcap)

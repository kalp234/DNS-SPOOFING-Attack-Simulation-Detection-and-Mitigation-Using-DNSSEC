from scapy.all import rdpcap, DNS
from collections import defaultdict

def analyze_pcap(file):
    packets = rdpcap(file)

    total_packets = len(packets)
    dns_queries = 0
    dns_responses = 0

    # Store responses by (transaction ID, domain)
    dns_records = defaultdict(list)

    for pkt in packets:
        if pkt.haslayer(DNS):
            dns = pkt[DNS]

            # DNS Query
            if dns.qr == 0:
                dns_queries += 1

            # DNS Response
            elif dns.qr == 1:
                dns_responses += 1

                if dns.qd is not None:
                    domain = dns.qd.qname.decode(errors='ignore')
                    tid = dns.id

                    # Extract IP if available
                    if dns.an is not None:
                        try:
                            ip = dns.an.rdata
                        except:
                            ip = "N/A"
                    else:
                        ip = "N/A"

                    dns_records[(tid, domain)].append(ip)

    # Detect duplicates
    duplicate_count = 0

    print("\n--- Duplicate DNS Responses ---")
    for key, ips in dns_records.items():
        unique_ips = set(ips)
        if len(unique_ips) > 1:
            duplicate_count += 1
            print(f"\nTransaction ID: {hex(key[0])}")
            print(f"Domain: {key[1]}")
            print(f"Responses: {list(unique_ips)}")

    print("\n--- Summary ---")
    print(f"Total Packets: {total_packets}")
    print(f"DNS Queries: {dns_queries}")
    print(f"DNS Responses: {dns_responses}")
    print(f"Duplicate DNS Cases: {duplicate_count}")


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("Usage: python3 pcap_analyzer.py <file.pcap>")
    else:
        analyze_pcap(sys.argv[1])

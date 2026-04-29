# DNS Spoofing: Attack Simulation, Detection & DNSSEC Mitigation

Network Security Project — BITS Pilani, K.K. Birla Goa Campus
Faculty: Anirban Das Sir | Academic Year 2025–26

## Overview
End-to-end DNS spoofing project covering:
- ARP poisoning → MITM setup
- DNS response injection
- Multi-layer anomaly detection (Scapy)
- DNSSEC cryptographic validation

## Results
| Metric | Value |
|--------|-------|
| Accuracy | 85% |
| Precision | 89% |
| Recall | 88% |
| F1 Score | 0.88 |
| FP Rate | 12% |

## Setup
\`\`\`bash
pip install -r requirements.txt
\`\`\`

## Usage
\`\`\`bash
# Run attack (Kali, as root)
sudo python3 attack/arp_spoof.py <victim_ip> <gateway_ip>
sudo python3 attack/dns_spoof.py

# Run detection
python3 detection/dns_detector.py         # live
python3 detection/pcap_analyzer.py spoofed_dns.pcap  # on PCAP

# DNSSEC check
python3 dnssec/dnssec_check.py

# Evaluate
python3 evaluation/evaluate.py alerts.jsonl
\`\`\`

## VM Setup
| Role | OS | IP |
|------|----|----|
| Attacker | Kali Linux 2023 | 192.168.64.13 |
| Victim | Ubuntu 22.04 | 192.168.64.14 |
| Gateway | Host NAT | 192.168.64.1 |

## Disclaimer
This project is strictly for educational purposes in a controlled lab environment.
Do NOT run these tools on public/production networks.

"""
dnssec_check.py — Person 4: DNSSEC Architect
Compares DNS responses for DNSSEC-signed vs unsigned domains.
Shows: RRSIG presence, AD flag, packet size overhead, spoof resistance.
Run on Ubuntu VM with internet access.
"""

import subprocess
import sys
import json
from datetime import datetime

# ─── DOMAINS ──────────────────────────────────────────────
SIGNED_DOMAINS   = ["cloudflare.com", "google.com", "internetsociety.org"]
UNSIGNED_DOMAINS = ["example-nodnssec.com", "testphp.vulnweb.com"]
DNS_SERVER       = "8.8.8.8"   # DNSSEC-aware resolver
# ──────────────────────────────────────────────────────────

def run_dig(domain, dnssec=True, record_type="A"):
    """Run dig with or without DNSSEC flags and return output."""
    cmd = ["dig", f"@{DNS_SERVER}", domain, record_type, "+noall", "+answer", "+stats"]
    if dnssec:
        cmd += ["+dnssec", "+adflag"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.stdout

def run_dig_full(domain):
    """Full dig output for packet size measurement."""
    cmd = ["dig", f"@{DNS_SERVER}", domain, "A", "+dnssec", "+adflag"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.stdout

def parse_dig_output(output):
    """Extract key fields from dig output."""
    info = {
        "has_rrsig":    False,
        "has_ad_flag":  False,
        "answer_ips":   [],
        "msg_size":     None,
        "query_time_ms": None
    }
    for line in output.splitlines():
        line = line.strip()
        if "RRSIG" in line:
            info["has_rrsig"] = True
        if "flags:" in line and " ad" in line:
            info["has_ad_flag"] = True
        if line and not line.startswith(";") and "IN" in line and " A " in line:
            parts = line.split()
            if parts:
                info["answer_ips"].append(parts[-1])
        if "MSG SIZE" in line:
            parts = line.split()
            for i, p in enumerate(parts):
                if p == "rcvd:":
                    info["msg_size"] = int(parts[i+1])
        if "Query time:" in line:
            parts = line.split()
            info["query_time_ms"] = int(parts[3])
    return info

def spoof_simulation(domain):
    """
    Simulate what happens when attacker injects fake A record.
    With DNSSEC: validator rejects it (signature mismatch).
    Without DNSSEC: client accepts it blindly.
    """
    if domain in SIGNED_DOMAINS:
        return "❌ Spoof FAILS — RRSIG signature mismatch would be detected by resolver"
    else:
        return "✅ Spoof SUCCEEDS — No DNSSEC, client accepts forged response"

def check_domain(domain, is_signed):
    print(f"\n  {'─'*50}")
    print(f"  Domain  : {domain}")
    print(f"  DNSSEC  : {'Signed ✅' if is_signed else 'Unsigned ❌'}")

    output_with    = run_dig_full(domain)
    output_without = run_dig(domain, dnssec=False)

    info_with    = parse_dig_output(output_with)
    info_without = parse_dig_output(output_without)

    size_with    = info_with["msg_size"]    or 0
    size_without = info_without["msg_size"] or size_with  # fallback

    overhead = size_with - size_without if size_with and size_without else "N/A"

    print(f"  AD Flag         : {'✅ Present' if info_with['has_ad_flag'] else '❌ Absent'}")
    print(f"  RRSIG Present   : {'✅ Yes' if info_with['has_rrsig'] else '❌ No'}")
    print(f"  Answer IPs      : {info_with['answer_ips']}")
    print(f"  Msg Size (DNSSEC on)  : {size_with} bytes")
    print(f"  Msg Size (DNSSEC off) : {size_without} bytes")
    print(f"  Overhead        : +{overhead} bytes")
    print(f"  Query Time      : {info_with['query_time_ms']} ms")
    print(f"  Spoof Result    : {spoof_simulation(domain)}")

    return {
        "domain":          domain,
        "signed":          is_signed,
        "has_rrsig":       info_with["has_rrsig"],
        "has_ad_flag":     info_with["has_ad_flag"],
        "ips":             info_with["answer_ips"],
        "size_with_dnssec":    size_with,
        "size_without_dnssec": size_without,
        "overhead_bytes":  overhead,
        "query_time_ms":   info_with["query_time_ms"],
        "spoof_result":    spoof_simulation(domain)
    }

def main():
    print("="*60)
    print("  DNSSEC Architect — Person 4 Analysis")
    print(f"  Run at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*60)

    results = []

    print("\n📌 SIGNED DOMAINS:")
    for d in SIGNED_DOMAINS:
        r = check_domain(d, is_signed=True)
        results.append(r)

    print("\n\n📌 UNSIGNED DOMAINS:")
    for d in UNSIGNED_DOMAINS:
        r = check_domain(d, is_signed=False)
        results.append(r)

    # Summary table
    print("\n\n" + "="*60)
    print("  SUMMARY TABLE")
    print("="*60)
    print(f"  {'Domain':<30} {'RRSIG':<8} {'AD':<6} {'Overhead':<12} {'Spoof'}")
    print(f"  {'-'*30} {'-'*8} {'-'*6} {'-'*12} {'-'*30}")
    for r in results:
        rrsig    = "✅" if r["has_rrsig"]    else "❌"
        ad       = "✅" if r["has_ad_flag"]  else "❌"
        overhead = f"+{r['overhead_bytes']}B" if isinstance(r["overhead_bytes"], int) else "N/A"
        spoof    = "FAILS" if "FAILS" in r["spoof_result"] else "SUCCEEDS"
        print(f"  {r['domain']:<30} {rrsig:<8} {ad:<6} {overhead:<12} {spoof}")

    # Save JSON for Person 5
    with open("dnssec_results.json", "w") as f:
        json.dump(results, f, indent=2)
    print("\n  📄 Results saved to dnssec_results.json\n")

if __name__ == "__main__":
    main()

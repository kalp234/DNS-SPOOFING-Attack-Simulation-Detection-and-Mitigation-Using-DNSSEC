import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import json

# Read detector log
with open("detector_output.log", "r") as f:
    data = f.read()

# Count alerts
malicious = data.count("Malicious IP detected")
multi_ip = data.count("Multiple IPs detected")
ttl_warn = data.count("TTL inconsistency detected")

# Load DNSSEC data
with open("dnssec_results.json") as f:
    dnssec = json.load(f)

dnssec_enabled = sum(1 for v in dnssec.values() if "enabled" in v)
dnssec_disabled = len(dnssec) - dnssec_enabled

# Plot detection results
labels = ["Malicious IP", "Multi-IP", "TTL Anomaly"]
values = [malicious, multi_ip, ttl_warn]

plt.figure()
plt.bar(labels, values)
plt.title("DNS Spoof Detection Metrics")
plt.xlabel("Detection Type")
plt.ylabel("Count")
plt.savefig("detection_results.png")

# Plot DNSSEC results
labels2 = ["DNSSEC Enabled", "DNSSEC Disabled"]
values2 = [dnssec_enabled, dnssec_disabled]

plt.figure()
plt.bar(labels2, values2)
plt.title("DNSSEC Protection Status")
plt.xlabel("Category")
plt.ylabel("Count")
plt.savefig("dnssec_results.png")

print("Evaluation complete. Graphs saved.")

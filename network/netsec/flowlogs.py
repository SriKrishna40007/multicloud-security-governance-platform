"""Analyse AWS VPC Flow Logs (version 2 default format) for scanning, brute force, exfiltration and
traffic to threat-intel indicators."""
from collections import defaultdict
FIELDS = ["version", "account_id", "interface_id", "srcaddr", "dstaddr", "srcport", "dstport", "protocol",
          "packets", "bytes", "start", "end", "action", "log_status"]

def parse(lines):
    out = []
    for line in lines:
        parts = line.split()
        if not parts or parts[0] == "version" or len(parts) != len(FIELDS): continue
        r = dict(zip(FIELDS, parts))
        if r["log_status"] != "OK": continue
        for k in ("srcport", "dstport", "protocol", "packets", "bytes", "start", "end"): r[k] = int(r[k])
        out.append(r)
    return out

def detect(records, scan_ports=20, brute_rejects=10, exfil_bytes=50_000_000, bad_ips=frozenset(), internal_prefix="10."):
    alerts = []
    ports, rejects, sent = defaultdict(set), defaultdict(int), defaultdict(int)
    for r in records:
        ports[(r["srcaddr"], r["dstaddr"])].add(r["dstport"])
        if r["action"] == "REJECT" and r["dstport"] in (22, 3389): rejects[(r["srcaddr"], r["dstport"])] += 1
        if r["srcaddr"].startswith(internal_prefix) and not r["dstaddr"].startswith(internal_prefix): sent[(r["srcaddr"], r["dstaddr"])] += r["bytes"]
        if r["srcaddr"] in bad_ips or r["dstaddr"] in bad_ips:
            alerts.append({"type": "THREAT_INTEL_MATCH", "src": r["srcaddr"], "dst": r["dstaddr"], "port": r["dstport"]})
    for (s, d), p in ports.items():
        if len(p) >= scan_ports: alerts.append({"type": "PORT_SCAN", "src": s, "dst": d, "distinct_ports": len(p)})
    for (s, port), n in rejects.items():
        if n >= brute_rejects: alerts.append({"type": "BRUTE_FORCE", "src": s, "port": port, "rejects": n})
    for (s, d), b in sent.items():
        if b >= exfil_bytes: alerts.append({"type": "LARGE_EGRESS", "src": s, "dst": d, "bytes": b})
    seen, unique = set(), []
    for a in alerts:
        k = tuple(sorted(a.items()))
        if k not in seen: seen.add(k); unique.append(a)
    return unique

"""STIX 2.1 threat intelligence: build an indicator bundle, extract IOCs, match them against flow logs and
DNS logs, and emit STIX Sighting objects. Works with any STIX 2.1 bundle (e.g. exported from OpenCTI or MISP)."""
import re, json
import stix2

PATTERN = re.compile(r"\[(ipv4-addr:value|domain-name:value|file:hashes\.'SHA-256')\s*=\s*'([^']+)'\]")

def sample_bundle():
    ident = stix2.Identity(name="Lab Threat Intel", identity_class="organization")
    common = dict(created_by_ref=ident, pattern_type="stix", valid_from="2026-12-01T00:00:00Z")
    inds = [
        stix2.Indicator(name="Tor exit node", indicator_types=["anonymization"], pattern="[ipv4-addr:value = '185.220.101.4']", **common),
        stix2.Indicator(name="Scanner", indicator_types=["malicious-activity"], pattern="[ipv4-addr:value = '203.0.113.66']", **common),
        stix2.Indicator(name="Phishing domain", indicator_types=["malicious-activity"], pattern="[domain-name:value = 'login-micros0ft.example']", **common),
        stix2.Indicator(name="Ransomware loader", indicator_types=["malicious-activity"],
                        pattern="[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']", **common),
    ]
    return stix2.Bundle(ident, *inds)

def iocs(bundle):
    out = {"ipv4": {}, "domain": {}, "sha256": {}}
    for o in json.loads(bundle.serialize())["objects"]:
        if o["type"] != "indicator": continue
        for kind, val in PATTERN.findall(o["pattern"]):
            key = {"ipv4-addr:value": "ipv4", "domain-name:value": "domain"}.get(kind, "sha256")
            out[key][val.lower()] = o["id"]
    return out

def sightings(bundle, flow_records=(), dns_queries=()):
    ind = iocs(bundle); seen = {}
    for r in flow_records:
        for ip in (r["srcaddr"], r["dstaddr"]):
            if ip in ind["ipv4"]: seen.setdefault(ind["ipv4"][ip], set()).add(ip)
    for q in dns_queries:
        if q.lower() in ind["domain"]: seen.setdefault(ind["domain"][q.lower()], set()).add(q.lower())
    return [stix2.Sighting(sighting_of_ref=i, count=len(v), description=f"observed: {', '.join(sorted(v))}") for i, v in seen.items()]

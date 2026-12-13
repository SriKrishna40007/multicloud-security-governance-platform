"""Vendor-neutral, zone-based firewall policy analyser (the rule model used by next-generation firewalls).

Rules are evaluated top-down, first match wins. Findings:
  ANY_ANY_ALLOW, INTERNET_ADMIN_PORT, SHADOWED (later rule can never match), REDUNDANT (covered by an
  earlier rule with the same action), NO_DEFAULT_DENY, NO_LOGGING, BROAD_SOURCE (allow from a prefix wider than /8).
It analyses exported rule sets; it does not configure or operate any vendor firewall.
"""
import ipaddress
from dataclasses import dataclass

ADMIN_PORTS = {22, 23, 3389, 5985, 5986}
ANY = "any"

@dataclass(frozen=True)
class Rule:
    name: str; from_zone: str; to_zone: str; source: str; destination: str; ports: tuple; protocol: str; action: str; log: bool = True

def parse(raw):
    out = []
    for r in raw:
        ports = r.get("ports", ANY)
        ports = ANY if ports == ANY else tuple(sorted(int(p) for p in ports))
        out.append(Rule(r["name"], r["from_zone"], r["to_zone"], r["source"], r["destination"], ports,
                        r.get("protocol", "tcp"), r["action"], bool(r.get("log", True))))
    return out

def _net(x): return ipaddress.ip_network("0.0.0.0/0" if x == ANY else x, strict=False)
def _covers_val(a, b): return a == ANY or a == b
def _covers_net(a, b): return _net(b).subnet_of(_net(a))
def _covers_ports(a, b): return a == ANY or (b != ANY and set(b) <= set(a))

def covers(a: Rule, b: Rule):
    """True if every packet matching b also matches a."""
    return (_covers_val(a.from_zone, b.from_zone) and _covers_val(a.to_zone, b.to_zone) and _covers_val(a.protocol, b.protocol)
            and _covers_net(a.source, b.source) and _covers_net(a.destination, b.destination) and _covers_ports(a.ports, b.ports))

def analyse(rules):
    f = []
    for i, r in enumerate(rules):
        if r.action == "allow":
            if r.source == ANY and r.destination == ANY and r.ports == ANY:
                f.append(("ANY_ANY_ALLOW", r.name))
            internet = r.from_zone in ("untrust", "internet") or _net(r.source).prefixlen == 0
            if internet and (r.ports == ANY or ADMIN_PORTS & set(r.ports)):
                f.append(("INTERNET_ADMIN_PORT", r.name))
            if r.source != ANY and _net(r.source).prefixlen < 8:
                f.append(("BROAD_SOURCE", r.name))
        if not r.log: f.append(("NO_LOGGING", r.name))
        for prev in rules[:i]:
            if covers(prev, r):
                f.append(("REDUNDANT" if prev.action == r.action else "SHADOWED", r.name)); break
    last = rules[-1] if rules else None
    if not last or not (last.action == "deny" and last.source == ANY and last.destination == ANY and last.ports == ANY
                        and last.from_zone == ANY and last.to_zone == ANY):
        f.append(("NO_DEFAULT_DENY", last.name if last else "-"))
    return f

def decide(rules, from_zone, to_zone, src, dst, port, protocol="tcp"):
    """First-match decision for a single flow (used to test intent)."""
    for r in rules:
        if (_covers_val(r.from_zone, from_zone) and _covers_val(r.to_zone, to_zone) and _covers_val(r.protocol, protocol)
                and ipaddress.ip_address(src) in _net(r.source) and ipaddress.ip_address(dst) in _net(r.destination)
                and (r.ports == ANY or port in r.ports)):
            return r.action, r.name
    return "deny", "implicit-deny"

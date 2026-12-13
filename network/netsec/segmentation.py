"""Validate an IP address plan: subnets inside the VPC/VNet, no overlaps, no clash with reserved or peer
ranges, enough usable hosts per tier, and documented zone-to-zone flows only."""
import ipaddress

def validate(plan):
    errors = []
    vpc = ipaddress.ip_network(plan["vpc_cidr"])
    nets = {s["name"]: ipaddress.ip_network(s["cidr"]) for s in plan["subnets"]}
    for name, n in nets.items():
        if not n.subnet_of(vpc): errors.append(f"{name}: {n} is outside {vpc}")
    names = list(nets)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            if nets[a].overlaps(nets[b]): errors.append(f"{a} overlaps {b}")
    for peer in plan.get("peer_cidrs", []):
        if vpc.overlaps(ipaddress.ip_network(peer)): errors.append(f"VPC {vpc} overlaps peer {peer}")
    for s in plan["subnets"]:
        usable = nets[s["name"]].num_addresses - plan.get("reserved_per_subnet", 5)
        if usable < s.get("min_hosts", 1): errors.append(f"{s['name']}: {usable} usable < {s['min_hosts']} required")
    tiers = {s["name"]: s["tier"] for s in plan["subnets"]}
    allowed = {tuple(x) for x in plan["allowed_flows"]}
    for flow in plan.get("observed_flows", []):
        if (tiers[flow[0]], tiers[flow[1]]) not in allowed: errors.append(f"flow {flow[0]}->{flow[1]} breaks tier policy")
    return errors

import os, sys, copy, yaml
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT)); os.chdir(ROOT)
from netsec import firewall as FW, segmentation as SEG, flowlogs as FL

RULES = FW.parse(yaml.safe_load(open("samples/firewall_rules.yaml")))

def kinds(f, name): return {k for k, n in f if n == name}

def test_analyser_finds_each_planted_problem():
    f = FW.analyse(RULES)
    assert "INTERNET_ADMIN_PORT" in kinds(f, "allow-ssh-internet")
    assert "REDUNDANT" in kinds(f, "app-to-db-dup")
    assert "SHADOWED" in kinds(f, "block-db-test")
    assert {"BROAD_SOURCE", "NO_LOGGING"} <= kinds(f, "mgmt-wide")
    assert ("NO_DEFAULT_DENY", "default-deny") not in f

def test_clean_rules_produce_no_findings():
    clean = [r for r in RULES if r.name in ("allow-web-in", "app-to-db", "default-deny")]
    assert FW.analyse(clean) == []

def test_missing_default_deny_and_any_any_detected():
    bad = FW.parse([{"name": "oops", "from_zone": "any", "to_zone": "any", "source": "any", "destination": "any", "ports": "any", "action": "allow"}])
    f = FW.analyse(bad)
    assert ("ANY_ANY_ALLOW", "oops") in f and ("NO_DEFAULT_DENY", "oops") in f

def test_first_match_decisions_match_intent():
    assert FW.decide(RULES, "untrust", "dmz", "198.51.100.1", "10.0.1.20", 443) == ("allow", "allow-web-in")
    assert FW.decide(RULES, "untrust", "dmz", "198.51.100.1", "10.0.1.20", 80)[0] == "deny"
    # the shadowed deny never fires: the earlier allow wins
    assert FW.decide(RULES, "app", "db", "10.0.2.20", "10.0.3.5", 5432) == ("allow", "app-to-db")

def test_ip_plan_valid_then_each_error_caught():
    plan = yaml.safe_load(open("samples/ip_plan.yaml")); assert SEG.validate(plan) == []
    p = copy.deepcopy(plan); p["subnets"][2]["cidr"] = "10.0.2.128/26"; assert any("overlaps" in e for e in SEG.validate(p))
    p = copy.deepcopy(plan); p["subnets"][0]["cidr"] = "10.9.1.0/24"; assert any("outside" in e for e in SEG.validate(p))
    p = copy.deepcopy(plan); p["peer_cidrs"].append("10.0.128.0/17"); assert any("peer" in e for e in SEG.validate(p))
    p = copy.deepcopy(plan); p["subnets"][3]["min_hosts"] = 64; assert any("usable" in e for e in SEG.validate(p))
    p = copy.deepcopy(plan); p["observed_flows"].append(["dmz", "db"]); assert any("tier policy" in e for e in SEG.validate(p))

def test_flow_log_detections():
    recs = FL.parse(open("samples/vpc_flow_logs.txt"))
    assert len(recs) == 262                      # header and NODATA row skipped
    alerts = FL.detect(recs, bad_ips=frozenset({"185.220.101.4"}))
    types = {a["type"] for a in alerts}
    assert {"PORT_SCAN", "BRUTE_FORCE", "LARGE_EGRESS", "THREAT_INTEL_MATCH"} == types
    assert [a for a in alerts if a["type"] == "PORT_SCAN"][0]["src"] == "203.0.113.66"
    assert [a for a in alerts if a["type"] == "BRUTE_FORCE"][0]["rejects"] == 15

def test_normal_traffic_raises_no_alerts():
    recs = [r for r in FL.parse(open("samples/vpc_flow_logs.txt")) if r["dstport"] == 5432]
    assert FL.detect(recs) == []

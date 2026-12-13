import json, os, sys
from pathlib import Path
import pytest, stix2
ROOT = Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT / "scripts")); sys.path.insert(0, str(ROOT.parent / "network")); os.chdir(ROOT)
import convert, matcher, intel
from netsec import flowlogs

RULES = {f.stem: f.read_text() for f in sorted(Path("sigma").glob("*.yml"))}

POSITIVE = {
    "azure_diagnostic_settings_deleted": {"OperationNameValue": "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE", "ActivityStatusValue": "Success"},
    "azure_privileged_role_assignment": {"OperationNameValue": "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "ActivityStatusValue": "Success"},
    "azure_nsg_rule_modified": {"OperationNameValue": "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE"},
    "azure_keyvault_deleted": {"OperationNameValue": "MICROSOFT.KEYVAULT/VAULTS/DELETE"},
    "aws_cloudtrail_stopped": {"EventSource": "cloudtrail.amazonaws.com", "EventName": "StopLogging"},
    "aws_root_console_login": {"EventName": "ConsoleLogin", "UserIdentityType": "Root"},
    "aws_guardduty_disabled": {"EventSource": "guardduty.amazonaws.com", "EventName": "DeleteDetector"},
    "aws_iam_access_key_created": {"EventSource": "iam.amazonaws.com", "EventName": "CreateAccessKey", "ErrorCode": ""},
}
NEGATIVE = {
    "azure_diagnostic_settings_deleted": {"OperationNameValue": "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE", "ActivityStatusValue": "Failure"},
    "azure_privileged_role_assignment": {"OperationNameValue": "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/READ", "ActivityStatusValue": "Success"},
    "azure_nsg_rule_modified": {"OperationNameValue": "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/READ"},
    "azure_keyvault_deleted": {"OperationNameValue": "MICROSOFT.KEYVAULT/VAULTS/WRITE"},
    "aws_cloudtrail_stopped": {"EventSource": "cloudtrail.amazonaws.com", "EventName": "StartLogging"},
    "aws_root_console_login": {"EventName": "ConsoleLogin", "UserIdentityType": "IAMUser"},
    "aws_guardduty_disabled": {"EventSource": "guardduty.amazonaws.com", "EventName": "GetDetector"},
    "aws_iam_access_key_created": {"EventSource": "iam.amazonaws.com", "EventName": "CreateAccessKey", "ErrorCode": "AccessDenied"},
}

def test_every_rule_has_positive_and_negative_case():
    assert set(RULES) == set(POSITIVE) == set(NEGATIVE) and len(RULES) == 8

@pytest.mark.parametrize("name", sorted(POSITIVE))
def test_rule_fires_on_attack_and_not_on_benign(name):
    assert matcher.matches(RULES[name], POSITIVE[name]) and not matcher.matches(RULES[name], NEGATIVE[name])

def test_all_rules_convert_to_kql_for_sentinel_tables():
    out = convert.convert_all()
    assert len(out) == 8
    for name, r in out.items():
        assert r["kql"].startswith(r["table"] + "\n| where"), name
        assert any(t.startswith("attack.t") for t in r["tags"]), f"{name} has no ATT&CK technique"
    assert 'EventName in~ ("StopLogging", "DeleteTrail", "UpdateTrail")' in out["aws_cloudtrail_stopped"]["kql"]
    assert "not" in out["aws_iam_access_key_created"]["kql"]

def test_attack_coverage_spans_multiple_tactics():
    tactics = {t for r in convert.convert_all().values() for t in r["tags"] if not t.startswith("attack.t")}
    assert {"attack.defense-evasion", "attack.privilege-escalation", "attack.persistence", "attack.initial-access", "attack.impact"} <= tactics

def test_stix_bundle_is_valid_and_iocs_extracted():
    b = intel.sample_bundle()
    parsed = stix2.parse(b.serialize(), allow_custom=False)
    assert parsed.type == "bundle"
    i = intel.iocs(b)
    assert "185.220.101.4" in i["ipv4"] and "login-micros0ft.example" in i["domain"] and len(i["sha256"]) == 1

def test_sightings_from_flow_logs_and_dns():
    recs = flowlogs.parse(open(ROOT.parent / "network" / "samples" / "vpc_flow_logs.txt"))
    s = intel.sightings(intel.sample_bundle(), recs, ["intranet.example", "LOGIN-MICROS0FT.example"])
    desc = sorted(x.description for x in s)
    assert desc == ["observed: 185.220.101.4", "observed: 203.0.113.66", "observed: login-micros0ft.example"]
    for x in s: assert x.type == "sighting" and x.sighting_of_ref.startswith("indicator--")

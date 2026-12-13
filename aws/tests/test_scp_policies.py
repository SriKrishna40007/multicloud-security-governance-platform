import json, pytest
import scp_eval as E
POL = E.load_policies("scps"); TOPO = json.load(open("scps/topology.json"))
PROD, SBX, SEC = ["Workloads", "Prod"], ["Sandbox"], ["Security"]
ADMIN = "arn:aws:iam::111111111111:role/OrgSecurityAdmin"; DEV = "arn:aws:iam::111111111111:role/DeveloperRole"

def ev(path, action, **ctx):
    ctx.setdefault("aws:PrincipalArn", DEV); ctx.setdefault("aws:RequestedRegion", "ap-southeast-2")
    return E.evaluate(TOPO, POL, path, action, ctx)

def test_policies_valid_and_within_scp_size_limit():
    for name, doc in POL.items():
        assert doc["Version"] == "2012-10-17" and 0 < len(json.dumps(doc, separators=(",", ":"))) <= 5120, name
        for s in doc["Statement"]: assert s["Effect"] in ("Allow", "Deny") and "Sid" in s

def test_topology_references_existing_policies_and_ous():
    for ou, names in TOPO["attachments"].items():
        assert ou == "Root" or ou in TOPO["organization"]["ous"]
        for n in names: assert n in POL

def test_leave_organization_denied_everywhere():
    for p in (PROD, SBX, SEC): assert not ev(p, "organizations:LeaveOrganization")["allowed"]

def test_root_user_denied_role_allowed():
    assert not ev(PROD, "s3:ListAllMyBuckets", **{"aws:PrincipalArn": "arn:aws:iam::111111111111:root"})["allowed"]
    assert ev(PROD, "s3:ListAllMyBuckets")["allowed"]

@pytest.mark.parametrize("action", ["cloudtrail:StopLogging", "config:DeleteConfigurationRecorder", "guardduty:DeleteDetector", "securityhub:DisableSecurityHub"])
def test_security_services_protected_except_security_admin(action):
    assert not ev(PROD, action)["allowed"] and ev(PROD, action, **{"aws:PrincipalArn": ADMIN})["allowed"]

def test_iam_users_denied_except_break_glass():
    assert not ev(PROD, "iam:CreateUser")["allowed"]
    assert ev(PROD, "iam:CreateUser", **{"aws:PrincipalArn": "arn:aws:iam::1:role/OrgBreakGlass"})["allowed"]

def test_region_guard_applies_to_workloads_only():
    assert ev(PROD, "ec2:RunInstances", **{"aws:RequestedRegion": "ap-southeast-4"})["allowed"]
    assert ev(PROD, "ec2:RunInstances", **{"aws:RequestedRegion": "eu-west-1"})["policy"] == "region-guard"
    assert ev(SEC, "ec2:RunInstances", **{"aws:RequestedRegion": "eu-west-1"})["allowed"]

def test_region_guard_exempts_global_services():
    for a in ("iam:ListRoles", "sts:GetCallerIdentity", "wafv2:ListWebACLs"):
        assert ev(PROD, a, **{"aws:RequestedRegion": "us-east-1"})["allowed"]

def test_insecure_transport_denied_in_workloads():
    assert not ev(PROD, "s3:GetObject", **{"aws:SecureTransport": "false"})["allowed"]
    assert ev(PROD, "s3:GetObject", **{"aws:SecureTransport": "true"})["allowed"]

def test_sandbox_instance_type_guard():
    assert ev(SBX, "ec2:RunInstances", **{"ec2:InstanceType": "t3.micro"})["allowed"]
    assert ev(SBX, "ec2:RunInstances", **{"ec2:InstanceType": "m5.24xlarge"})["policy"] == "sandbox-cost-guard"

def test_missing_condition_key_semantics_and_unsupported_operator():
    assert E.condition_holds({"StringNotEquals": {"x": "a"}}, {}) and not E.condition_holds({"StringEquals": {"x": "a"}}, {})
    with pytest.raises(ValueError): E.condition_holds({"NumericLessThan": {"k": "1"}}, {"k": "0"})

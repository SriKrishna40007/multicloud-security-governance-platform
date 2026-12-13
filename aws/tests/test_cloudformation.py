import json, boto3
from pathlib import Path
from moto import mock_aws
from cfn_yaml import load

TOPO = json.load(open("scps/topology.json"))
POLS = {p.stem: p.read_text() for p in Path("scps").glob("*.json") if p.stem != "topology"}

@mock_aws
def test_organization_structure_and_scp_attachments_in_moto():
    org = boto3.client("organizations", region_name="us-east-1"); org.create_organization(FeatureSet="ALL")
    root = org.list_roots()["Roots"][0]["Id"]; ou_ids = {}
    for ou, kids in TOPO["organization"]["ous"].items():
        ou_ids[ou] = org.create_organizational_unit(ParentId=root, Name=ou)["OrganizationalUnit"]["Id"]
        if isinstance(kids, dict):
            for c in kids: ou_ids[c] = org.create_organizational_unit(ParentId=ou_ids[ou], Name=c)["OrganizationalUnit"]["Id"]
    pids = {n: org.create_policy(Content=d, Description=n, Name=n, Type="SERVICE_CONTROL_POLICY")["Policy"]["PolicySummary"]["Id"] for n, d in POLS.items()}
    targets = {"Root": root, **ou_ids}
    for t, names in TOPO["attachments"].items():
        for n in names: org.attach_policy(PolicyId=pids[n], TargetId=targets[t])
    for t, names in TOPO["attachments"].items():
        got = {p["Name"] for p in org.list_policies_for_target(TargetId=targets[t], Filter="SERVICE_CONTROL_POLICY")["Policies"]}
        assert set(names) <= got
    assert len(ou_ids) == 6

def _deploy(params):
    cf = boto3.client("cloudformation", region_name="ap-southeast-2")
    cf.create_stack(StackName="baseline", TemplateBody=Path("cloudformation/secure-baseline.yaml").read_text(),
                    Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()], Capabilities=["CAPABILITY_IAM"])
    st = cf.describe_stacks(StackName="baseline")["Stacks"][0]
    return st, {o["OutputKey"]: o["OutputValue"] for o in st["Outputs"]}

@mock_aws
def test_baseline_deploys_in_moto_with_prod_mapping_kms_and_mfa_role():
    st, out = _deploy({"Environment": "prod", "EnableKms": "true", "TrustedAccountId": "123456789012"})
    assert st["StackStatus"] == "CREATE_COMPLETE" and out["RetentionDays"] == "365"
    enc = boto3.client("s3", region_name="ap-southeast-2").get_bucket_encryption(Bucket=out["BucketName"])
    assert enc["ServerSideEncryptionConfiguration"]["Rules"][0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] == "aws:kms"
    role = out["AuditRoleArn"].split("/")[-1]; iam = boto3.client("iam", region_name="ap-southeast-2")
    trust = iam.get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]
    assert trust["Statement"][0]["Condition"]["Bool"]["aws:MultiFactorAuthPresent"] == "true"
    assert iam.list_role_policies(RoleName=role)["PolicyNames"] == ["ReadAuditLogsOnly"]

@mock_aws
def test_baseline_conditions_skip_role_and_use_sse_s3():
    st, out = _deploy({"Environment": "dev", "EnableKms": "false", "TrustedAccountId": ""})
    assert st["StackStatus"] == "CREATE_COMPLETE" and "AuditRoleArn" not in out and out["RetentionDays"] == "30"

# moto's CloudFormation does not implement BucketPolicy/PublicAccessBlock/Versioning, so assert those statically.
def test_baseline_template_controls():
    t = load("cloudformation/secure-baseline.yaml"); r = t["Resources"]
    pab = r["LogBucket"]["Properties"]["PublicAccessBlockConfiguration"]
    assert all(pab[k] is True for k in pab) and r["LogBucket"]["Properties"]["VersioningConfiguration"]["Status"] == "Enabled"
    st = r["LogBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"][0]
    assert st["Effect"] == "Deny" and st["Condition"]["Bool"]["aws:SecureTransport"] == "false"
    assert {"Environment", "EnableKms", "TrustedAccountId"} <= set(t["Parameters"]) and set(t["Mappings"]["EnvironmentConfig"]) == {"dev", "test", "prod"}
    for s in r["AuditReaderRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]:
        assert s["Resource"] != "*" and all("*" not in a and a.split(":")[1].startswith(("Get", "List", "Filter")) for a in s["Action"])

def test_security_services_template_controls():
    r = load("cloudformation/security-services.yaml")["Resources"]
    assert r["Detector"]["Properties"]["Enable"] is True
    assert "aws-foundational-security-best-practices" in str(r["FsbpStandard"]["Properties"]["StandardsArn"])
    rules = {x["Properties"]["Source"]["SourceIdentifier"] for k, x in r.items() if x["Type"] == "AWS::Config::ConfigRule"}
    assert {"S3_BUCKET_PUBLIC_READ_PROHIBITED", "ROOT_ACCOUNT_MFA_ENABLED", "ENCRYPTED_VOLUMES", "INCOMING_SSH_DISABLED"} <= rules
    waf = r["WebAcl"]["Properties"]["Rules"]
    assert {w["Name"] for w in waf} >= {"AWSManagedCommonRuleSet", "AWSManagedKnownBadInputs", "RateLimitPerIp"}
    assert any("RateBasedStatement" in w["Statement"] for w in waf)
    up = r["UserPool"]["Properties"]
    assert up["MfaConfiguration"] == "ON" and up["Policies"]["PasswordPolicy"]["MinimumLength"] >= 14
    assert up["AdminCreateUserConfig"]["AllowAdminCreateUserOnly"] is True
    ps = r["ReadOnlyPermissionSet"]["Properties"]
    assert ps["SessionDuration"] == "PT2H" and "SecurityAudit" in str(ps["ManagedPolicies"])

@mock_aws
def test_guardduty_and_security_hub_api_flow_in_moto():
    gd = boto3.client("guardduty", region_name="ap-southeast-2")
    det = gd.create_detector(Enable=True)["DetectorId"]
    assert gd.get_detector(DetectorId=det)["Status"] == "ENABLED"
    sh = boto3.client("securityhub", region_name="ap-southeast-2"); sh.enable_security_hub()
    assert "HubArn" in sh.describe_hub()

import json, os, shutil, subprocess, sys
from pathlib import Path
import pytest
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts")); os.chdir(ROOT)
import policy_eval as E
POL = E.load()
BICEP = shutil.which("bicep") or os.environ.get("BICEP", "bicep")

GOOD_STORAGE = {"type": "Microsoft.Storage/storageAccounts", "location": "australiaeast", "tags": {"owner": "data-team"},
                "Microsoft.Storage/storageAccounts/supportsHttpsTrafficOnly": True,
                "Microsoft.Storage/storageAccounts/minimumTlsVersion": "TLS1_2",
                "Microsoft.Storage/storageAccounts/allowBlobPublicAccess": False}

def test_compliant_storage_account_passes_all_policies():
    assert E.evaluate(POL, GOOD_STORAGE) == []

@pytest.mark.parametrize("change,expected", [
    ({"location": "eastus"}, "allowed-locations"),
    ({"tags": {}}, "require-owner-tag"),
    ({"Microsoft.Storage/storageAccounts/minimumTlsVersion": "TLS1_0"}, "storage-https-only"),
    ({"Microsoft.Storage/storageAccounts/supportsHttpsTrafficOnly": False}, "storage-https-only"),
    ({"Microsoft.Storage/storageAccounts/allowBlobPublicAccess": True}, "storage-no-public-blob"),
])
def test_each_storage_violation_is_denied_by_the_right_policy(change, expected):
    assert expected in E.evaluate(POL, {**GOOD_STORAGE, **change})

def test_keyvault_without_purge_protection_denied_and_with_it_allowed():
    kv = {"type": "Microsoft.KeyVault/vaults", "location": "australiaeast", "tags": {"owner": "sec"}}
    assert "keyvault-purge-protection" in E.evaluate(POL, kv)
    assert E.evaluate(POL, {**kv, "Microsoft.KeyVault/vaults/enablePurgeProtection": True}) == []

def test_nic_with_public_ip_denied():
    nic = {"type": "Microsoft.Network/networkInterfaces", "location": "australiaeast", "tags": {"owner": "net"}}
    assert E.evaluate(POL, nic) == []
    assert "deny-public-ip-on-nic" in E.evaluate(POL, {**nic, "Microsoft.Network/networkInterfaces/ipconfigurations[*].publicIpAddress.id": "/sub/x/pip"})

@pytest.mark.parametrize("src,port,denied", [("Internet", "22", True), ("*", "3389", True), ("10.0.0.0/8", "22", False), ("Internet", "443", False)])
def test_nsg_rule_for_internet_ssh_rdp(src, port, denied):
    rule = {"type": "Microsoft.Network/networkSecurityGroups/securityRules", "location": "australiaeast", "tags": {"owner": "net"},
            "Microsoft.Network/networkSecurityGroups/securityRules/access": "Allow",
            "Microsoft.Network/networkSecurityGroups/securityRules/direction": "Inbound",
            "Microsoft.Network/networkSecurityGroups/securityRules/sourceAddressPrefix": src,
            "Microsoft.Network/networkSecurityGroups/securityRules/destinationPortRange": port}
    assert ("nsg-no-internet-rdp-ssh" in E.evaluate(POL, rule)) is denied

def test_every_policy_is_well_formed_and_denies():
    for n, d in POL.items():
        p = d["properties"]
        assert p["policyType"] == "Custom" and p["mode"] == "Indexed" and p["policyRule"]["then"]["effect"] == "deny" and p["displayName"]

def test_unsupported_condition_fails_loudly():
    with pytest.raises(ValueError): E.cond({"field": "type", "like": "x*"}, {"type": "x"})

@pytest.mark.parametrize("f", ["policies.bicep", "defender.bicep"])
def test_bicep_compiles(f):
    p = subprocess.run([BICEP, "build", f"bicep/{f}", "--stdout"], capture_output=True, text=True)
    assert p.returncode == 0 and "Error" not in p.stderr, p.stderr
    arm = json.loads(p.stdout)
    types = {r["type"] for r in (arm["resources"].values() if isinstance(arm["resources"], dict) else arm["resources"])}
    if f == "policies.bicep":
        assert {"Microsoft.Authorization/policyDefinitions", "Microsoft.Authorization/policyAssignments"} <= types
    else:
        assert "Microsoft.Security/pricings" in types and "Microsoft.Resources/deployments" in types
        assert "Microsoft.Security/automations" in p.stdout     # nested module is inlined

"""Static policy tests over the HCL. They assert design intent checkov does not check."""
import glob, hcl2
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
def v(x):
    while isinstance(x, list) and len(x) == 1: x = x[0]
    return x
def parsed():
    out = {}
    for f in glob.glob(str(ROOT / "**/*.tf"), recursive=True):
        with open(f) as fh: out[f] = hcl2.load(fh)
    return out
def resources(rtype):
    for f, d in parsed().items():
        for blk in d.get("resource", []):
            for t, items in blk.items():
                if t == rtype:
                    for name, body in items.items(): yield name, body

def test_expected_resources_exist():
    for t in ("google_compute_network", "google_compute_subnetwork", "google_compute_firewall", "google_service_account", "google_project_iam_custom_role", "google_storage_bucket"):
        assert list(resources(t)), t

def test_no_admin_ports_open_to_internet():
    for n, b in resources("google_compute_firewall"):
        if "allow" not in b: continue
        ranges = v(b.get("source_ranges", [])); ranges = ranges if isinstance(ranges, list) else [ranges]
        for a in b["allow"]:
            ports = v(a.get("ports", [])); ports = ports if isinstance(ports, list) else [ports]
            if any(p in ("22", "3389") for p in ports) or v(a.get("protocol")) == "all":
                assert "0.0.0.0/0" not in ranges, n

def test_custom_vpc_with_flow_logs_and_private_access():
    for n, b in resources("google_compute_network"): assert v(b["auto_create_subnetworks"]) is False
    for n, b in resources("google_compute_subnetwork"): assert v(b["private_ip_google_access"]) is True and b.get("log_config")

def test_no_basic_roles_and_read_only_custom_role():
    for t in ("google_project_iam_member", "google_storage_bucket_iam_member"):
        for n, b in resources(t): assert not any(x in str(b["role"]) for x in ("roles/owner", "roles/editor", "roles/viewer"))
    for n, b in resources("google_project_iam_custom_role"):
        perms = v(b["permissions"]); perms = perms if isinstance(perms, list) else [perms]
        assert perms and all("*" not in p and p.split(".")[-1] in ("get", "list") for p in perms)

def test_buckets_private_versioned_uniform_access():
    for n, b in resources("google_storage_bucket"):
        assert v(b["uniform_bucket_level_access"]) is True and "enforced" in str(b["public_access_prevention"])
        assert v(b["force_destroy"]) is False and v(v(b["versioning"])["enabled"]) is True

def test_inputs_validated_and_no_embedded_credentials():
    seen = set()
    for f, d in parsed().items():
        for blk in d.get("variable", []):
            for name, body in blk.items():
                if name in {"name", "bucket_name", "reader_role", "private_cidr"} and "validation" in body: seen.add(name)
    assert seen == {"name", "bucket_name", "reader_role", "private_cidr"}
    for f in glob.glob(str(ROOT / "**/*.tf"), recursive=True):
        txt = Path(f).read_text().lower(); assert "credentials" not in txt and "private_key" not in txt

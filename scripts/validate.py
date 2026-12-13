"""One command to validate the whole platform. Writes evidence/ (JUnit per module, steps.json,
validation_evidence.json) and docs/COMPLIANCE_REPORT.md. Exit code 0 only if everything passes.

Needs on PATH (or set TOFU / BICEP / PWSH env vars): OpenTofu, Bicep CLI, PowerShell 7.
"""
import json, os, platform, re, shutil, subprocess, sys
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent; os.chdir(ROOT)
sys.path.insert(0, str(ROOT))
TOFU = shutil.which("tofu") or os.environ.get("TOFU", "tofu")
BICEP = shutil.which("bicep") or os.environ.get("BICEP", "bicep")
PWSH = shutil.which("pwsh") or os.environ.get("PWSH", "pwsh")
os.environ.setdefault("BICEP", BICEP); os.environ.setdefault("PWSH", PWSH)
EV = ROOT / "evidence"; EV.mkdir(exist_ok=True)
for f in EV.glob("junit-*.xml"): f.unlink()
steps, summary = {}, {}
# checkov findings accepted on purpose (see docs/RISK_REGISTER.md); anything else fails the build
ACCEPTED_BICEP = {"CKV_AZURE_87", "CKV_AZURE_21", "CKV_AZURE_22"}

def run(name, cmd, cwd=ROOT, ok=lambda p: p.returncode == 0):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    good = ok(p); steps[name] = good
    tail = (p.stdout + p.stderr).strip().splitlines()
    print(("PASS " if good else "FAIL ") + name + (" - " + tail[-1][:150] if tail else ""))
    if not good: print((p.stdout + p.stderr)[-2500:])
    return p

def checkov(name, d, framework, cwd, accepted=frozenset()):
    p = run(name, ["checkov", "-d", d, "--framework", framework, "--compact", "--quiet", "--skip-download"], cwd=cwd,
            ok=lambda p: set(re.findall(r"Check: (CKV2?_[A-Z]+_\d+)", p.stdout)) == set(accepted))
    m = re.search(r"Passed checks: \d+, Failed checks: \d+, Skipped checks: \d+", p.stdout)
    summary[name] = m.group(0) if m else "no output"

def pytest(module, path):
    p = run(f"pytest-{module}", [sys.executable, "-m", "pytest", "-q", path, "-p", "no:cacheprovider", f"--junitxml={EV}/junit-{module}.xml"])
    m = re.search(r"(\d+) passed", p.stdout); summary[f"pytest-{module}"] = (m.group(0) if m else "0 passed") + ("" if p.returncode == 0 else " WITH FAILURES")

aws, gcp, az = ROOT / "aws", ROOT / "gcp", ROOT / "azure"
run("aws-generate-organization-template", [sys.executable, "scripts/build_org_template.py"], cwd=aws)
run("cfn-lint", ["cfn-lint", "cloudformation/organization.yaml", "cloudformation/secure-baseline.yaml", "cloudformation/security-services.yaml"], cwd=aws)
checkov("checkov-cloudformation", "cloudformation", "cloudformation", aws)
run("tofu-fmt-aws", [TOFU, "fmt", "-check", "opentofu_equivalent"], cwd=aws)
checkov("checkov-aws-opentofu", "opentofu_equivalent", "terraform", aws)
pytest("aws", "aws/tests")
run("tofu-fmt-gcp", [TOFU, "fmt", "-check", "-recursive", "."], cwd=gcp)
checkov("checkov-gcp", ".", "terraform", gcp)
pytest("gcp", "gcp/tests")
run("azure-generate-policy-bicep", [sys.executable, "scripts/build_bicep.py"], cwd=az)
checkov("checkov-bicep-accepted-set", "bicep", "bicep", az, ACCEPTED_BICEP)
pytest("azure", "azure/tests")
pytest("identity", "identity/tests")
pytest("network", "network/tests")
run("detection-convert-sigma-to-kql", [sys.executable, "scripts/convert.py"], cwd=ROOT / "detection")
pytest("detection", "detection/tests")
pytest("grc", "grc")
(EV / "steps.json").write_text(json.dumps(steps, indent=2))

from grc.report import build
controls = build()
steps["compliance-report-all-controls-evidenced"] = all(controls.values())
print(("PASS " if all(controls.values()) else "FAIL ") + f"compliance report: {sum(controls.values())}/{len(controls)} controls evidenced")

ver = lambda cmd: (subprocess.run(cmd, capture_output=True, text=True).stdout.strip().splitlines() or ["?"])[0]
evidence = {
    "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "environment": {"python": platform.python_version(), "opentofu": ver([TOFU, "version"]), "bicep": ver([BICEP, "--version"]),
                    "powershell": ver([PWSH, "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"]),
                    **{p: version(p) for p in ("cfn-lint", "checkov", "moto", "boto3", "pysigma", "pysigma-backend-kusto", "stix2", "fastapi", "python-hcl2")}},
    "summary": summary, "steps": steps, "controls": controls, "all_passed": all(steps.values()),
    "not_validated": ["deployment to any real AWS, Azure or GCP account", "tofu validate/plan (needs provider download from the registry)",
                      "operation of vendor products (Palo Alto, CrowdStrike, SailPoint, Okta)"],
}
(EV / "validation_evidence.json").write_text(json.dumps(evidence, indent=2))
total = sum(int(re.match(r"\d+", v).group()) for k, v in summary.items() if k.startswith("pytest-"))
print(f"\n{'ALL PASSED' if evidence['all_passed'] else 'FAILED'} - {total} tests, {len(steps)} steps")
sys.exit(0 if evidence["all_passed"] else 1)

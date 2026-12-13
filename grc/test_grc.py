import yaml, re
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
CONTROLS = yaml.safe_load(open(ROOT / "grc" / "controls.yaml"))
NIST = re.compile(r"^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$")
ISO = re.compile(r"^[5-8]\.\d{1,2}$")
E8 = {"Application control", "Patch applications", "Configure Microsoft Office macro settings", "User application hardening",
      "Restrict administrative privileges", "Patch operating systems", "Multi-factor authentication", "Regular backups"}

def test_controls_unique_and_mapped():
    ids = [c["id"] for c in CONTROLS]; assert len(ids) == len(set(ids)) == 12
    for c in CONTROLS:
        assert c["nist_csf_2"] and all(NIST.match(x) for x in c["nist_csf_2"]), c["id"]
        assert c["iso27001_2022"] and all(ISO.match(x) for x in c["iso27001_2022"]), c["id"]
        assert set(c["essential_eight"]) <= E8 and c["evidence"], c["id"]

def test_evidence_references_existing_tests():
    for c in CONTROLS:
        for e in c["evidence"]:
            mod, name = e.split("::")
            if mod == "step": continue
            folder = {"aws": "aws/tests", "gcp": "gcp/tests", "azure": "azure/tests", "identity": "identity/tests", "network": "network/tests", "detection": "detection/tests"}[mod]
            assert any(f"def {name}(" in p.read_text() for p in (ROOT / folder).glob("test_*.py")), e

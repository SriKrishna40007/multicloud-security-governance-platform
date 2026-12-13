"""Build docs/COMPLIANCE_REPORT.md from controls.yaml and the latest test and validation evidence."""
import json, xml.etree.ElementTree as ET, yaml
from pathlib import Path

def load_results(evidence_dir="evidence"):
    passed, failed = set(), set()
    for xml in Path(evidence_dir).glob("junit-*.xml"):
        module = xml.stem.removeprefix("junit-")
        for tc in ET.parse(xml).getroot().iter("testcase"):
            name = tc.get("name").split("[")[0]
            (failed if tc.find("failure") is not None or tc.find("error") is not None else passed).add(f"{module}::{name}")
    steps = json.loads(Path(evidence_dir, "steps.json").read_text()) if Path(evidence_dir, "steps.json").exists() else {}
    for k, ok in steps.items(): (passed if ok else failed).add(f"step::{k}")
    return passed - failed, failed

def build(controls_file="grc/controls.yaml", out="docs/COMPLIANCE_REPORT.md", evidence_dir="evidence"):
    controls = yaml.safe_load(open(controls_file)); ok, bad = load_results(evidence_dir); status = {}
    lines = ["# Control evidence report", "", "Generated from automated test and validation results. Self-assessment of engineered controls; not an audit or certification.", "",
             "| Control | NIST CSF 2.0 | ISO/IEC 27001:2022 Annex A | Essential Eight | Evidence | Status |", "|---|---|---|---|---|---|"]
    for c in controls:
        missing = [e for e in c["evidence"] if e not in ok]
        status[c["id"]] = not missing
        lines.append(f"| {c['id']} {c['name']} | {', '.join(c['nist_csf_2'])} | {', '.join(c['iso27001_2022'])} | {', '.join(c['essential_eight']) or '-'} | {len(c['evidence'])} checks | {'PASS' if not missing else 'FAIL: ' + ', '.join(missing)} |")
    Path(out).write_text("\n".join(lines) + "\n")
    return status

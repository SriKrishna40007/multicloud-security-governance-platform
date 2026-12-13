"""Generate bicep/policies.bicep from the policy JSON files (single source of truth)."""
import json
from pathlib import Path
pols = {p.stem: json.loads(p.read_text()) for p in sorted(Path("policies").glob("*.json"))}
lines = ["// Generated from policies/*.json by scripts/build_bicep.py. Not deployed.", "targetScope = 'subscription'", ""]
for name in pols:
    sym = name.replace("-", "_")
    lines += [f"resource def_{sym} 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {{",
              f"  name: '{name}'",
              f"  properties: loadJsonContent('../policies/{name}.json').properties",
              "}", "",
              f"resource asg_{sym} 'Microsoft.Authorization/policyAssignments@2024-04-01' = {{",
              f"  name: '{name[:24]}'",
              "  properties: {",
              f"    policyDefinitionId: def_{sym}.id",
              "    enforcementMode: 'Default'",
              "  }", "}", ""]
Path("bicep/policies.bicep").write_text("\n".join(lines))
print("wrote bicep/policies.bicep with", len(pols), "definitions and assignments")

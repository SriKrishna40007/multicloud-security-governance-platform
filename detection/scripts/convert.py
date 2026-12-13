"""Convert Sigma rules to KQL for Microsoft Sentinel with pySigma (AzureActivity / AWSCloudTrail tables)."""
import json
from pathlib import Path
from sigma.collection import SigmaCollection
from sigma.backends.kusto import KustoBackend
from sigma.pipelines.azuremonitor import azure_monitor_pipeline

TABLES = {"activitylogs": "AzureActivity", "cloudtrail": "AWSCloudTrail"}

def convert_all(src="sigma", out="generated"):
    Path(out).mkdir(exist_ok=True); result = {}
    for f in sorted(Path(src).glob("*.yml")):
        coll = SigmaCollection.from_yaml(f.read_text()); rule = coll.rules[0]
        table = TABLES[rule.logsource.service]
        kql = KustoBackend(processing_pipeline=azure_monitor_pipeline(query_table=table)).convert(coll)[0]
        (Path(out) / f"{f.stem}.kql").write_text(f"// {rule.title}\n// MITRE: {', '.join(str(t) for t in rule.tags)}\n{kql}\n")
        result[f.stem] = {"title": rule.title, "table": table, "level": str(rule.level), "tags": [str(t) for t in rule.tags], "kql": kql}
    (Path(out) / "rules.json").write_text(json.dumps(result, indent=2))
    return result

if __name__ == "__main__":
    print(f"converted {len(convert_all())} rules")

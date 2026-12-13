"""Generate cloudformation/organization.yaml from the SCP files and topology (single source of truth)."""
import json, yaml
from pathlib import Path
class NoAlias(yaml.SafeDumper):
    def ignore_aliases(self, data): return True
topo = json.load(open("scps/topology.json"))
pol = {p.stem: json.loads(p.read_text()) for p in Path("scps").glob("*.json") if p.stem != "topology"}
lid = lambda s: "".join(w.capitalize() for w in s.replace("-", " ").split())
res, outputs = {}, {}
for ou, kids in topo["organization"]["ous"].items():
    res[f"Ou{ou}"] = {"Type": "AWS::Organizations::OrganizationalUnit", "Properties": {"Name": ou, "ParentId": {"Ref": "RootId"}}}
    if isinstance(kids, dict):
        for child in kids:
            res[f"Ou{child}"] = {"Type": "AWS::Organizations::OrganizationalUnit", "Properties": {"Name": child, "ParentId": {"Ref": f"Ou{ou}"}}}
targets = {"Root": {"Ref": "RootId"}, **{ou: {"Ref": f"Ou{ou}"} for ou in ["Workloads", "Sandbox"]}}
for name, doc in sorted(pol.items()):
    tg = [targets[t] for t, names in topo["attachments"].items() if name in names]
    res[f"Scp{lid(name)}"] = {"Type": "AWS::Organizations::Policy", "Properties": {"Name": name, "Type": "SERVICE_CONTROL_POLICY", "Description": f"Lab SCP: {name}", "Content": doc, "TargetIds": tg}}
for k in [r for r in res if r.startswith("Ou")]:
    outputs[f"{k}Id"] = {"Description": f"ID of {k}", "Value": {"Ref": k}}
tpl = {"AWSTemplateFormatVersion": "2010-09-09", "Description": "AWS Organizations OUs and service control policies (design artefact; not deployed).",
       "Parameters": {"RootId": {"Type": "String", "Description": "Organization root ID", "AllowedPattern": "^r-[0-9a-z]{4,32}$"}},
       "Resources": res, "Outputs": outputs}
Path("cloudformation/organization.yaml").write_text(yaml.dump(tpl, Dumper=NoAlias, sort_keys=False, width=100))
print("wrote cloudformation/organization.yaml", len(res), "resources")

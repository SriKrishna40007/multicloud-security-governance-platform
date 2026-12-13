"""Offline evaluator for a documented subset of the Azure Policy rule language.

Supports allOf, anyOf, not and the conditions equals, notEquals, in, notIn, exists on a `field` path.
Field paths are resolved against a flat sample resource where property aliases are given as keys
(e.g. "Microsoft.Storage/storageAccounts/minimumTlsVersion"). It is for testing policy logic only;
it is NOT Azure Resource Manager's policy engine (no count, value, functions or real aliases).
"""
import json
from pathlib import Path

_MISSING = object()

def resolve(resource, field):
    if field in ("type", "location", "name"): return resource.get(field, _MISSING)
    if field.startswith("tags['"): return resource.get("tags", {}).get(field[6:-2], _MISSING)
    return resource.get(field, _MISSING)

def _norm(x): return x.lower() if isinstance(x, str) else x

def cond(c, r):
    if "allOf" in c: return all(cond(x, r) for x in c["allOf"])
    if "anyOf" in c: return any(cond(x, r) for x in c["anyOf"])
    if "not" in c: return not cond(c["not"], r)
    val = resolve(r, c["field"])
    if "exists" in c:
        want = str(c["exists"]).lower() == "true"
        return (val is not _MISSING) == want
    if val is _MISSING: val = None
    if "equals" in c: return _norm(val) == _norm(c["equals"])
    if "notEquals" in c: return _norm(val) != _norm(c["notEquals"])
    if "in" in c: return _norm(val) in [_norm(x) for x in c["in"]]
    if "notIn" in c: return _norm(val) not in [_norm(x) for x in c["notIn"]]
    raise ValueError(f"unsupported condition {c}")

def load(root="policies"):
    return {p.stem: json.loads(p.read_text()) for p in sorted(Path(root).glob("*.json"))}

def evaluate(policies, resource):
    """Return the names of policies whose effect would apply (i.e. would deny) the resource."""
    return sorted(n for n, d in policies.items() if cond(d["properties"]["policyRule"]["if"], resource))

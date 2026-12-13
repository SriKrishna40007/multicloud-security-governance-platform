"""Tiny Sigma evaluator for unit-testing rules against sample events.

Supports: field equality (case-insensitive), lists as OR, the |contains modifier, and conditions of the
form 'sel' or 'sel and not filter'. It exists to test rule logic offline; Sentinel runs the generated KQL.
"""
import yaml

def _match_block(block, event):
    for key, want in block.items():
        field, _, mod = key.partition("|")
        val = str(event.get(field, "")).lower()
        wants = [str(w).lower() for w in (want if isinstance(want, list) else [want])]
        ok = any(w in val for w in wants) if mod == "contains" else val in wants
        if not ok: return False
    return True

def matches(rule_yaml, event):
    d = yaml.safe_load(rule_yaml)["detection"]; cond = d["condition"].strip()
    if cond == "sel": return _match_block(d["sel"], event)
    if cond == "sel and not filter": return _match_block(d["sel"], event) and not _match_block(d["filter"], event)
    raise ValueError(f"unsupported condition: {cond}")

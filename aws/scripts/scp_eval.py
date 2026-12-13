"""Minimal, documented SCP deny-evaluator for offline policy tests.

Evaluates explicit Deny statements from SCPs attached at the Root and along the OU path, assuming
FullAWSAccess at every level (the AWS default). Supports Action/NotAction wildcards and the condition
operators used here. It is NOT AWS's policy engine or IAM Access Analyzer.
"""
import fnmatch, json
from pathlib import Path

def _list(x): return x if isinstance(x, list) else [x]
def _match(patterns, action): return any(fnmatch.fnmatchcase(action.lower(), p.lower()) for p in _list(patterns))

OPS = {
    "StringEquals": lambda v, c: v in c, "StringNotEquals": lambda v, c: v not in c,
    "StringLike": lambda v, c: any(fnmatch.fnmatchcase(v, p) for p in c),
    "StringNotLike": lambda v, c: not any(fnmatch.fnmatchcase(v, p) for p in c),
    "ArnLike": lambda v, c: any(fnmatch.fnmatchcase(v, p) for p in c),
    "ArnNotLike": lambda v, c: not any(fnmatch.fnmatchcase(v, p) for p in c),
    "Bool": lambda v, c: str(v).lower() in [str(x).lower() for x in c],
}
NEGATED = {"StringNotEquals", "StringNotLike", "ArnNotLike"}

def condition_holds(cond, ctx):
    for op, kv in (cond or {}).items():
        if op not in OPS: raise ValueError(f"unsupported operator {op}")
        for key, vals in kv.items():
            vals = [str(v) for v in _list(vals)]
            if key not in ctx:
                if op in NEGATED: continue
                return False
            if not OPS[op](str(ctx[key]), vals): return False
    return True

def statement_denies(stmt, action, ctx):
    if stmt.get("Effect") != "Deny": return False
    hit = _match(stmt["Action"], action) if "Action" in stmt else not _match(stmt["NotAction"], action)
    return hit and condition_holds(stmt.get("Condition"), ctx)

def load_policies(root="scps"):
    return {p.stem: json.loads(p.read_text()) for p in Path(root).glob("*.json") if p.stem != "topology"}

def evaluate(topology, policies, ou_path, action, ctx):
    names = list(topology["attachments"].get("Root", []))
    for ou in ou_path: names += topology["attachments"].get(ou, [])
    for name in names:
        for stmt in policies[name]["Statement"]:
            if statement_denies(stmt, action, ctx):
                return {"allowed": False, "policy": name, "sid": stmt.get("Sid")}
    return {"allowed": True}

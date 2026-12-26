"""
CyberShark Defense — Lightweight Native Sigma YAML Rule Validator & CSQL Compiler.
Operates cleanly without heavy pySigma plugin trees, preserves safety by quarantining
unvalidated external rules in PENDING_VALIDATION state until verified, and compiles
supported Sigma detection blocks + field modifiers into executable CSQL queries.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple
import yaml

_SIGMA_FIELD_MAP = {
    "CommandLine": "process_cmd",
    "ParentCommandLine": "rawLog",
    "Image": "process",
    "OriginalFileName": "process",
    "TargetFilename": "file",
    "SourceIp": "src_ip",
    "SourceAddress": "src_ip",
    "DestinationIp": "dst_ip",
    "DestinationPort": "dst_port",
    "User": "user",
    "TargetUserName": "user",
    "SubjectUserName": "user",
    "EventID": "eventId",
    "Channel": "source",
    "HostName": "host",
    "Computer": "host",
    "Message": "rawLog",
}


def _csql_quote(val: Any) -> str:
    s = str(val).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{s}"'


def _compile_field_match(field_spec: str, raw_value: Any) -> str:
    parts = str(field_spec).split("|")
    raw_field = parts[0]
    modifiers = [m.lower() for m in parts[1:]]
    target_field = _SIGMA_FIELD_MAP.get(raw_field, raw_field)

    values = raw_value if isinstance(raw_value, list) else [raw_value]
    clauses: List[str] = []
    for val in values:
        if "re" in modifiers:
            clauses.append(f'{target_field} regex {_csql_quote(val)}')
        elif "contains" in modifiers or "startswith" in modifiers or "endswith" in modifiers:
            s = str(val)
            if "contains" in modifiers:
                clauses.append(f"{target_field}={_csql_quote(f'*{s}*')}")
            elif "startswith" in modifiers:
                clauses.append(f"{target_field}={_csql_quote(f'{s}*')}")
            else:
                clauses.append(f"{target_field}={_csql_quote(f'*{s}')}")
        else:
            if isinstance(val, (int, float)):
                clauses.append(f"{target_field}={val}")
            else:
                clauses.append(f"{target_field}={_csql_quote(val)}")

    joiner = " AND " if "all" in modifiers else " OR "
    if len(clauses) == 1:
        return clauses[0]
    return "(" + joiner.join(clauses) + ")"


def _compile_selection(sel_obj: Any) -> str:
    if isinstance(sel_obj, list):
        sub = [_compile_selection(item) for item in sel_obj]
        return sub[0] if len(sub) == 1 else "(" + " OR ".join(sub) + ")"
    if isinstance(sel_obj, dict):
        if not sel_obj:
            raise ValueError("Empty Sigma selection mapping")
        terms = [_compile_field_match(k, v) for k, v in sel_obj.items()]
        return terms[0] if len(terms) == 1 else "(" + " AND ".join(terms) + ")"
    raise ValueError("Unsupported Sigma selection block; expected mapping or list of mappings")


def validate_and_compile_sigma(yaml_text: str) -> Dict[str, Any]:
    """Validate Sigma YAML structure and compile it into canonical CSQL."""
    if not yaml_text or not yaml_text.strip():
        return {"valid": False, "error": "Sigma YAML rule is empty."}
    try:
        doc = yaml.safe_load(yaml_text)
    except Exception as exc:
        return {"valid": False, "error": f"Invalid YAML syntax: {exc}"}

    if not isinstance(doc, dict):
        return {"valid": False, "error": "Sigma document must be a YAML mapping."}
    title = str(doc.get("title") or "").strip()
    detection = doc.get("detection")
    if not title:
        return {"valid": False, "error": "Missing required Sigma field 'title'."}
    if not isinstance(detection, dict) or "condition" not in detection:
        return {"valid": False, "error": "Missing required Sigma 'detection' block with 'condition'."}

    condition_raw = str(detection["condition"]).strip()
    if not condition_raw:
        return {"valid": False, "error": "Empty Sigma detection.condition."}

    selections: Dict[str, str] = {}
    for k, v in detection.items():
        if k == "condition":
            continue
        try:
            selections[k] = _compile_selection(v)
        except Exception as exc:
            return {"valid": False, "error": f"Invalid Sigma selector '{k}': {exc}"}

    if not selections:
        return {"valid": False, "error": "No named selectors present inside detection block."}

    # Expand '1 of <prefix>*' / 'all of <prefix>*' / '1 of them' / 'all of them'
    cond_expr = condition_raw
    def _expand_quant(m: re.Match) -> str:
        quant = m.group(1).lower()
        target = m.group(2)
        if target.lower() == "them":
            matched = list(selections.values())
        elif target.endswith("*"):
            pref = target[:-1]
            matched = [v for k, v in selections.items() if k.startswith(pref)]
        else:
            matched = [selections[target]] if target in selections else []
        if not matched:
            raise ValueError(f"Condition selector '{target}' matched zero detection keys")
        op = " AND " if quant == "all" else " OR "
        return matched[0] if len(matched) == 1 else "(" + op.join(matched) + ")"

    try:
        # Validate every token in condition BEFORE macro expansion so undefined selectors fail cleanly
        cond_tokens = re.findall(r"[A-Za-z0-9_*]+", condition_raw)
        reserved_kw = {"and", "or", "not", "1", "all", "of", "them"}
        for tok in cond_tokens:
            tl = tok.lower()
            if tl in reserved_kw:
                continue
            if tok.endswith("*"):
                pref = tok[:-1]
                if not any(sk.startswith(pref) for sk in selections):
                    raise ValueError(f"Condition wildcard selector '{tok}' matched zero detection keys")
            elif tok not in selections:
                raise ValueError(f"Condition references undefined detection selector '{tok}'")

        cond_expr = re.sub(r"\b(1|all)\s+of\s+([A-Za-z0-9_*]+)(?=$|[\s)])", _expand_quant, cond_expr, flags=re.I)
        # Replace remaining named selectors with compiled CSQL clauses longest-name-first
        for name in sorted(selections.keys(), key=len, reverse=True):
            cond_expr = re.sub(rf"\b{re.escape(name)}\b", lambda _m, rep=selections[name]: rep, cond_expr)
        cond_expr = re.sub(r"\band\b", "AND", cond_expr, flags=re.I)
        cond_expr = re.sub(r"\bor\b", "OR", cond_expr, flags=re.I)
        cond_expr = re.sub(r"\bnot\b", "NOT", cond_expr, flags=re.I)
    except Exception as exc:
        return {"valid": False, "error": str(exc)}

    from backend.engine.csql_engine import csql_engine
    compiled_csql = f"search {cond_expr}"
    parsed = csql_engine.parse(compiled_csql)
    if not parsed.get("valid"):
        return {"valid": False, "error": f"Compiled Sigma expression invalid in CSQL: {parsed.get('error')}"}

    level_map = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
    severity = level_map.get(str(doc.get("level") or "medium").lower(), "medium")
    tags = [str(t) for t in (doc.get("tags") or [])]
    techniques = [t.split(".", 1)[1].upper() for t in tags if t.lower().startswith("attack.t")]
    tactics = [
        t.split(".", 1)[1].replace("_", " ").title()
        for t in tags
        if t.lower().startswith("attack.") and not t.lower().startswith("attack.t")
    ]
    return {
        "valid": True,
        "title": title,
        "description": str(doc.get("description") or f"Sigma rule: {title}"),
        "severity": severity,
        "logsource": doc.get("logsource") or {},
        "techniqueId": techniques[0] if techniques else "T1059",
        "mitreTactics": tactics or ["Execution"],
        "mitreTechniques": techniques or ["Sigma Detection"],
        "compiledCsql": compiled_csql,
        "tags": tags,
    }
